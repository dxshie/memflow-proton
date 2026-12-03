//! Parser for Wine's text registry hives (`system.reg`, `user.reg`, `userdef.reg`).
//!
//! The wineserver keeps the live registry in memory and flushes it to these
//! files periodically and on shutdown, so values can lag a few seconds behind.

use std::collections::BTreeMap;
use std::path::Path;

use crate::error::{Error, Result};

pub const REG_NONE: u32 = 0;
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;
pub const REG_MULTI_SZ: u32 = 7;
pub const REG_QWORD: u32 = 11;

/// Typed registry value data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegData {
    Sz(String),
    ExpandSz(String),
    MultiSz(Vec<String>),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
    /// Any other type, as raw bytes.
    Other {
        kind: u32,
        data: Vec<u8>,
    },
}

impl RegData {
    /// The `REG_*` type number.
    pub fn kind(&self) -> u32 {
        match self {
            RegData::Sz(_) => REG_SZ,
            RegData::ExpandSz(_) => REG_EXPAND_SZ,
            RegData::MultiSz(_) => REG_MULTI_SZ,
            RegData::Dword(_) => REG_DWORD,
            RegData::Qword(_) => REG_QWORD,
            RegData::Binary(_) => REG_BINARY,
            RegData::Other { kind, .. } => *kind,
        }
    }

    /// String content of `REG_SZ` / `REG_EXPAND_SZ` values.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            RegData::Sz(s) | RegData::ExpandSz(s) => Some(s),
            _ => None,
        }
    }

    /// Integer content of `REG_DWORD` / `REG_QWORD` values.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            RegData::Dword(v) => Some(*v as u64),
            RegData::Qword(v) => Some(*v),
            _ => None,
        }
    }

    fn from_typed_bytes(kind: u32, data: Vec<u8>) -> Self {
        let utf16 = |d: &[u8]| -> Vec<u16> {
            d.as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect()
        };
        match kind {
            REG_SZ | REG_EXPAND_SZ => {
                let units = utf16(&data);
                let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
                let s = String::from_utf16_lossy(&units[..end]);
                if kind == REG_SZ {
                    RegData::Sz(s)
                } else {
                    RegData::ExpandSz(s)
                }
            }
            REG_MULTI_SZ => RegData::MultiSz(split_multi(&String::from_utf16_lossy(&utf16(&data)))),
            REG_DWORD if data.len() == 4 => {
                RegData::Dword(u32::from_le_bytes(data.try_into().unwrap()))
            }
            REG_QWORD if data.len() == 8 => {
                RegData::Qword(u64::from_le_bytes(data.try_into().unwrap()))
            }
            REG_BINARY => RegData::Binary(data),
            _ => RegData::Other { kind, data },
        }
    }
}

impl std::fmt::Display for RegData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegData::Sz(s) => write!(f, "{s:?}"),
            RegData::ExpandSz(s) => write!(f, "expand:{s:?}"),
            RegData::MultiSz(v) => write!(f, "multi:{v:?}"),
            RegData::Dword(v) => write!(f, "dword:{v:#010x}"),
            RegData::Qword(v) => write!(f, "qword:{v:#018x}"),
            RegData::Binary(b) => write!(f, "hex:{}", hex_str(b)),
            RegData::Other { kind, data } => write!(f, "hex({kind:x}):{}", hex_str(data)),
        }
    }
}

fn hex_str(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn split_multi(s: &str) -> Vec<String> {
    s.split('\0')
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

/// A named value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegValue {
    /// Empty for the default (`@`) value.
    pub name: String,
    pub data: RegData,
}

/// A registry key with its values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegKey {
    /// Path relative to the hive root, e.g. `Software\Wine\Direct3D`.
    pub path: String,
    /// Last modification time (Unix seconds).
    pub modified: u64,
    pub class: Option<String>,
    /// Symbolic link key (`#link`).
    pub is_link: bool,
    pub values: Vec<RegValue>,
}

impl RegKey {
    /// Look up a value by name, ignoring case. `""` is the default value.
    pub fn value(&self, name: &str) -> Option<&RegData> {
        self.values
            .iter()
            .find(|v| v.name.eq_ignore_ascii_case(name))
            .map(|v| &v.data)
    }

    /// Final component of the key path.
    pub fn name(&self) -> &str {
        self.path.rsplit('\\').next().unwrap_or(&self.path)
    }
}

/// One registry file.
#[derive(Debug, Clone, Default)]
pub struct RegHive {
    /// The root the file is relative to, e.g. `REGISTRY\Machine`.
    pub root: String,
    /// Architecture tag (`win32` / `win64`).
    pub arch: Option<String>,
    keys: BTreeMap<String, RegKey>,
}

impl RegHive {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw = std::fs::read(path).map_err(|e| Error::io(path, e))?;
        Self::parse(&String::from_utf8_lossy(&raw))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut lines = text.lines().peekable();
        match lines.next() {
            Some(l) if l.starts_with("WINE REGISTRY Version") => {}
            _ => return Err(Error::Parse("missing WINE REGISTRY header".into())),
        }

        let mut hive = RegHive::default();
        let mut current: Option<RegKey> = None;

        while let Some(line) = lines.next() {
            if let Some(rest) = line.strip_prefix(";; All keys relative to ") {
                hive.root = unescape(rest.trim()).0;
                continue;
            }
            if let Some(arch) = line.strip_prefix("#arch=") {
                hive.arch = Some(arch.trim().to_string());
                continue;
            }
            if line.starts_with(';') || line.trim().is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix('[') {
                if let Some(k) = current.take() {
                    hive.insert(k);
                }
                let (path, after) = unescape_until(rest, ']');
                let modified = after.trim().parse().unwrap_or(0);
                current = Some(RegKey {
                    path,
                    modified,
                    ..Default::default()
                });
                continue;
            }
            let Some(key) = current.as_mut() else {
                continue;
            };
            if let Some(rest) = line.strip_prefix("#class=") {
                key.class = Some(unescape(rest.trim().trim_matches('"')).0);
                continue;
            }
            if line.starts_with("#link") {
                key.is_link = true;
                continue;
            }
            if line.starts_with('#') {
                continue;
            }

            // Value line: `"name"=data` or `@=data`, hex data may span lines.
            let (name, rest) = if let Some(r) = line.strip_prefix('@') {
                (String::new(), r)
            } else if let Some(r) = line.strip_prefix('"') {
                let (n, after) = unescape_until(r, '"');
                (n, after)
            } else {
                log::debug!("registry: skipping unexpected line {line:?}");
                continue;
            };
            let Some(mut data) = rest.trim_start().strip_prefix('=').map(str::to_string) else {
                continue;
            };
            while data.ends_with('\\') {
                data.pop();
                match lines.next() {
                    Some(next) => data.push_str(next.trim()),
                    None => break,
                }
            }
            match parse_data(data.trim()) {
                Some(data) => key.values.push(RegValue { name, data }),
                None => log::debug!("registry: bad value data in {}: {data:?}", key.path),
            }
        }
        if let Some(k) = current.take() {
            hive.insert(k);
        }
        Ok(hive)
    }

    fn insert(&mut self, key: RegKey) {
        self.keys.insert(key.path.to_ascii_lowercase(), key);
    }

    /// Look up a key by path (case-insensitive, relative to the hive root).
    pub fn key(&self, path: &str) -> Option<&RegKey> {
        self.keys.get(&normalize(path))
    }

    /// Look up a value.
    pub fn value(&self, key: &str, name: &str) -> Option<&RegData> {
        self.key(key)?.value(name)
    }

    /// Names of the direct subkeys of `path` (`""` for the root).
    pub fn subkeys(&self, path: &str) -> Vec<String> {
        let norm = normalize(path);
        let prefix = if norm.is_empty() {
            String::new()
        } else {
            format!("{norm}\\")
        };
        let mut out: Vec<String> = Vec::new();
        for (lower, key) in self.keys.range(prefix.clone()..) {
            if !lower.starts_with(&prefix) {
                break;
            }
            let child = key.path[prefix.len()..].split('\\').next().unwrap_or("");
            if !child.is_empty() && !out.iter().any(|c| c.eq_ignore_ascii_case(child)) {
                out.push(child.to_string());
            }
        }
        out
    }

    /// All keys in the hive.
    pub fn keys(&self) -> impl Iterator<Item = &RegKey> {
        self.keys.values()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

fn normalize(path: &str) -> String {
    path.trim_matches('\\').to_ascii_lowercase()
}

fn parse_data(s: &str) -> Option<RegData> {
    if let Some(rest) = s.strip_prefix('"') {
        return Some(RegData::Sz(unescape_until(rest, '"').0));
    }
    if let Some(rest) = s.strip_prefix("str:\"") {
        return Some(RegData::Sz(unescape_until(rest, '"').0));
    }
    if let Some(rest) = s.strip_prefix("str(") {
        let (kind, rest) = rest.split_once("):\"")?;
        let kind = u32::from_str_radix(kind, 16).ok()?;
        let text = unescape_until(rest, '"').0;
        return Some(match kind {
            REG_EXPAND_SZ => RegData::ExpandSz(text),
            REG_MULTI_SZ => RegData::MultiSz(split_multi(&text)),
            REG_SZ => RegData::Sz(text),
            _ => RegData::Other {
                kind,
                data: text.encode_utf16().flat_map(|c| c.to_le_bytes()).collect(),
            },
        });
    }
    if let Some(rest) = s.strip_prefix("dword:") {
        return u32::from_str_radix(rest.trim(), 16)
            .ok()
            .map(RegData::Dword);
    }
    if let Some(rest) = s.strip_prefix("hex:") {
        return parse_hex_bytes(rest).map(RegData::Binary);
    }
    if let Some(rest) = s.strip_prefix("hex(") {
        let (kind, bytes) = rest.split_once("):")?;
        let kind = u32::from_str_radix(kind, 16).ok()?;
        return Some(RegData::from_typed_bytes(kind, parse_hex_bytes(bytes)?));
    }
    None
}

fn parse_hex_bytes(s: &str) -> Option<Vec<u8>> {
    s.split(',')
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .map(|b| u8::from_str_radix(b, 16).ok())
        .collect()
}

fn unescape(s: &str) -> (String, &str) {
    unescape_until(s, '\0')
}

/// Decode Wine's string escapes up to the (unescaped) `end` character.
/// Returns the decoded text and the remainder after `end`.
fn unescape_until(s: &str, end: char) -> (String, &str) {
    let mut out = String::new();
    let mut units: Vec<u16> = Vec::new();
    let mut chars = s.char_indices().peekable();

    let flush = |units: &mut Vec<u16>, out: &mut String| {
        if !units.is_empty() {
            out.push_str(&String::from_utf16_lossy(units));
            units.clear();
        }
    };

    while let Some((i, c)) = chars.next() {
        if c == end {
            flush(&mut units, &mut out);
            return (out, &s[i + c.len_utf8()..]);
        }
        if c != '\\' {
            flush(&mut units, &mut out);
            out.push(c);
            continue;
        }
        let Some((_, e)) = chars.next() else { break };
        match e {
            'a' => units.push(7),
            'b' => units.push(8),
            'e' => units.push(27),
            'f' => units.push(12),
            'n' => units.push(10),
            'r' => units.push(13),
            't' => units.push(9),
            'v' => units.push(11),
            'x' => {
                let mut v: u32 = 0;
                for _ in 0..4 {
                    match chars.peek().and_then(|(_, h)| h.to_digit(16)) {
                        Some(d) => {
                            v = v * 16 + d;
                            chars.next();
                        }
                        None => break,
                    }
                }
                units.push(v as u16);
            }
            '0'..='7' => {
                let mut v = e.to_digit(8).unwrap();
                for _ in 0..2 {
                    match chars.peek().and_then(|(_, h)| h.to_digit(8)) {
                        Some(d) => {
                            v = v * 8 + d;
                            chars.next();
                        }
                        None => break,
                    }
                }
                units.push(v as u16);
            }
            other => {
                flush(&mut units, &mut out);
                out.push(other);
            }
        }
    }
    flush(&mut units, &mut out);
    (out, "")
}

/// Which predefined root a path starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootKey {
    Machine,
    CurrentUser,
    DefaultUser,
    ClassesRoot,
}

fn split_root(path: &str) -> Option<(RootKey, &str)> {
    let (head, rest) = path.split_once('\\').unwrap_or((path, ""));
    let root = match head.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => RootKey::Machine,
        "HKCU" | "HKEY_CURRENT_USER" => RootKey::CurrentUser,
        "HKCR" | "HKEY_CLASSES_ROOT" => RootKey::ClassesRoot,
        "HKU" | "HKEY_USERS" => {
            let (user, rest) = rest.split_once('\\').unwrap_or((rest, ""));
            return match user {
                ".Default" | ".DEFAULT" | ".default" => Some((RootKey::DefaultUser, rest)),
                // Wine prefixes have a single user, so any SID maps to user.reg.
                _ => Some((RootKey::CurrentUser, rest)),
            };
        }
        _ => return None,
    };
    Some((root, rest))
}

/// The registry of a Wine prefix.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    /// `HKEY_LOCAL_MACHINE` (`system.reg`).
    pub machine: RegHive,
    /// `HKEY_CURRENT_USER` (`user.reg`).
    pub user: Option<RegHive>,
    /// `HKEY_USERS\.Default` (`userdef.reg`).
    pub default_user: Option<RegHive>,
}

impl Registry {
    /// Load the hives of the prefix at `prefix_root`.
    pub fn load(prefix_root: impl AsRef<Path>) -> Result<Self> {
        let root = prefix_root.as_ref();
        let opt = |name: &str| {
            let p = root.join(name);
            p.exists().then(|| RegHive::load(&p)).transpose()
        };
        Ok(Registry {
            machine: RegHive::load(root.join("system.reg"))?,
            user: opt("user.reg")?,
            default_user: opt("userdef.reg")?,
        })
    }

    /// Look up a key by full path, e.g. `HKLM\Software\Wine` or
    /// `HKEY_CURRENT_USER\Software\Wine\DllOverrides`.
    pub fn key(&self, path: &str) -> Option<&RegKey> {
        let (root, rest) = split_root(path)?;
        match root {
            RootKey::Machine => self.machine.key(rest),
            RootKey::CurrentUser => self.user.as_ref()?.key(rest),
            RootKey::DefaultUser => self.default_user.as_ref()?.key(rest),
            RootKey::ClassesRoot => {
                let p = format!("Software\\Classes\\{rest}");
                self.user
                    .as_ref()
                    .and_then(|u| u.key(&p))
                    .or_else(|| self.machine.key(&p))
            }
        }
    }

    pub fn value(&self, key: &str, name: &str) -> Option<&RegData> {
        self.key(key)?.value(name)
    }

    /// Names of the direct subkeys of a full path.
    pub fn subkeys(&self, path: &str) -> Vec<String> {
        let Some((root, rest)) = split_root(path) else {
            return vec![];
        };
        let hive = match root {
            RootKey::Machine => Some(&self.machine),
            RootKey::CurrentUser => self.user.as_ref(),
            RootKey::DefaultUser => self.default_user.as_ref(),
            RootKey::ClassesRoot => {
                let p = format!("Software\\Classes\\{rest}");
                let mut v = self.machine.subkeys(&p);
                if let Some(u) = &self.user {
                    for k in u.subkeys(&p) {
                        if !v.iter().any(|x| x.eq_ignore_ascii_case(&k)) {
                            v.push(k);
                        }
                    }
                }
                return v;
            }
        };
        hive.map(|h| h.subkeys(rest)).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"WINE REGISTRY Version 2
;; All keys relative to REGISTRY\\Machine

#arch=win64

[Software\\Microsoft\\Windows NT\\CurrentVersion] 1796168932
#time=1dd81ee84d320ec
"CurrentBuild"="19043"
"CurrentMajorVersionNumber"=dword:0000000a
"ProductName"="Windows 10 Pro"
"SystemRoot"=str(2):"C:\\windows"
"Quote"="say \"hi\"\n"
"Unicode"="caf\x00e9"
@="default"

[Software\\Wine\\Drives] 1700000000
"c:"="hd"
"Multi"=str(7):"one\0two\0"
"Bin"=hex:01,02,ff,\
  10,20
"Q"=hex(b):01,00,00,00,00,00,00,00
"Wide"=hex(2):25,00,41,00,25,00,00,00

[Software\\Wine\\Drives\\Deep\\Er] 1700000000
#class="SomeClass"
"x"=dword:00000001
"#;

    #[test]
    fn parses_hive() {
        let h = RegHive::parse(SAMPLE).unwrap();
        assert_eq!(h.root, "REGISTRY\\Machine");
        assert_eq!(h.arch.as_deref(), Some("win64"));
        let k = h
            .key("software\\microsoft\\WINDOWS NT\\CurrentVersion")
            .unwrap();
        assert_eq!(k.modified, 1796168932);
        assert_eq!(k.name(), "CurrentVersion");
        assert_eq!(k.value("currentbuild").unwrap().as_str(), Some("19043"));
        assert_eq!(
            k.value("CurrentMajorVersionNumber").unwrap().as_u64(),
            Some(10)
        );
        assert_eq!(
            k.value("SystemRoot"),
            Some(&RegData::ExpandSz("C:\\windows".into()))
        );
        assert_eq!(k.value("Quote").unwrap().as_str(), Some("say \"hi\"\n"));
        assert_eq!(k.value("Unicode").unwrap().as_str(), Some("café"));
        assert_eq!(k.value("").unwrap().as_str(), Some("default"));

        let d = h.key("Software\\Wine\\Drives").unwrap();
        assert_eq!(
            d.value("Multi"),
            Some(&RegData::MultiSz(vec!["one".into(), "two".into()]))
        );
        assert_eq!(
            d.value("Bin"),
            Some(&RegData::Binary(vec![1, 2, 0xff, 0x10, 0x20]))
        );
        assert_eq!(d.value("Q"), Some(&RegData::Qword(1)));
        assert_eq!(d.value("Wide"), Some(&RegData::ExpandSz("%A%".into())));

        let deep = h.key("Software\\Wine\\Drives\\Deep\\Er").unwrap();
        assert_eq!(deep.class.as_deref(), Some("SomeClass"));

        assert_eq!(h.subkeys("Software"), vec!["Microsoft", "Wine"]);
        assert_eq!(h.subkeys("Software\\Wine\\Drives"), vec!["Deep"]);
        assert_eq!(h.subkeys(""), vec!["Software"]);
    }

    #[test]
    fn registry_roots() {
        let reg = Registry {
            machine: RegHive::parse(SAMPLE).unwrap(),
            user: Some(
                RegHive::parse(
                    "WINE REGISTRY Version 2\n[Software\\\\Wine\\\\DllOverrides] 1\n\"d3d11\"=\"native,builtin\"\n",
                )
                .unwrap(),
            ),
            default_user: None,
        };
        assert_eq!(
            reg.value("HKCU\\Software\\Wine\\DllOverrides", "d3d11")
                .and_then(RegData::as_str),
            Some("native,builtin")
        );
        assert!(
            reg.key("HKEY_LOCAL_MACHINE\\Software\\Wine\\Drives")
                .is_some()
        );
        assert!(
            reg.key("HKU\\S-1-5-21-0-0-0-1000\\Software\\Wine\\DllOverrides")
                .is_some()
        );
        assert!(reg.key("HKU\\.Default\\Software").is_none());
        assert!(reg.key("BOGUS\\x").is_none());
        assert_eq!(reg.subkeys("HKLM\\Software\\Wine"), vec!["Drives"]);
    }

    #[test]
    fn rejects_garbage() {
        assert!(RegHive::parse("hello").is_err());
    }
}
