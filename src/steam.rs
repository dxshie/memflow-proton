//! Steam and Proton discovery: libraries, compatibility tools and per-game prefixes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::prefix::{WinePrefix, read_trimmed};

/// A value in Valve's text KeyValues (VDF) format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Vdf {
    Str(String),
    Map(Vec<(String, Vdf)>),
}

impl Vdf {
    /// Parse a VDF document into a map of its top-level entries.
    pub fn parse(text: &str) -> Result<Vdf> {
        let tokens = tokenize(text)?;
        let mut pos = 0;
        let map = parse_map(&tokens, &mut pos)?;
        Ok(Vdf::Map(map))
    }

    /// Case-insensitive child lookup.
    pub fn get(&self, key: &str) -> Option<&Vdf> {
        match self {
            Vdf::Map(m) => m
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v),
            Vdf::Str(_) => None,
        }
    }

    /// Follow a path of keys.
    pub fn path(&self, keys: &[&str]) -> Option<&Vdf> {
        keys.iter().try_fold(self, |v, k| v.get(k))
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Vdf::Str(s) => Some(s),
            Vdf::Map(_) => None,
        }
    }

    pub fn entries(&self) -> &[(String, Vdf)] {
        match self {
            Vdf::Map(m) => m,
            Vdf::Str(_) => &[],
        }
    }
}

#[derive(Debug, PartialEq)]
enum Tok {
    Str(String),
    Open,
    Close,
}

fn tokenize(text: &str) -> Result<Vec<Tok>> {
    let mut out = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' => out.push(Tok::Open),
            '}' => out.push(Tok::Close),
            '"' => {
                let mut s = String::new();
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some('n') => s.push('\n'),
                            Some('t') => s.push('\t'),
                            Some(o) => s.push(o),
                            None => break,
                        },
                        Some(o) => s.push(o),
                        None => return Err(Error::Parse("unterminated VDF string".into())),
                    }
                }
                out.push(Tok::Str(s));
            }
            '/' if chars.peek() == Some(&'/') => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        break;
                    }
                }
            }
            c if c.is_whitespace() => {}
            c => {
                // Unquoted token.
                let mut s = String::from(c);
                while let Some(&n) = chars.peek() {
                    if n.is_whitespace() || n == '{' || n == '}' || n == '"' {
                        break;
                    }
                    s.push(n);
                    chars.next();
                }
                out.push(Tok::Str(s));
            }
        }
    }
    Ok(out)
}

fn parse_map(toks: &[Tok], pos: &mut usize) -> Result<Vec<(String, Vdf)>> {
    let mut map = Vec::new();
    while *pos < toks.len() {
        let key = match &toks[*pos] {
            Tok::Close => {
                *pos += 1;
                return Ok(map);
            }
            Tok::Str(s) => s.clone(),
            Tok::Open => return Err(Error::Parse("unexpected '{' in VDF".into())),
        };
        *pos += 1;
        match toks.get(*pos) {
            Some(Tok::Str(v)) => {
                map.push((key, Vdf::Str(v.clone())));
                *pos += 1;
            }
            Some(Tok::Open) => {
                *pos += 1;
                map.push((key, Vdf::Map(parse_map(toks, pos)?)));
            }
            _ => return Err(Error::Parse(format!("VDF key {key:?} has no value"))),
        }
    }
    Ok(map)
}

/// A Proton (or other compatibility tool) installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtonInstall {
    /// Directory name, e.g. `Proton 10.0` or `GE-Proton10-25`.
    pub name: String,
    pub path: PathBuf,
    /// Content of the `version` file.
    pub version: Option<String>,
}

impl ProtonInstall {
    /// Inspect a directory; it must contain a `proton` script.
    pub fn open(path: impl Into<PathBuf>) -> Option<Self> {
        let path = path.into();
        if !path.join("proton").is_file() {
            return None;
        }
        Some(ProtonInstall {
            name: path.file_name()?.to_string_lossy().into_owned(),
            version: read_trimmed(&path.join("version")),
            path,
        })
    }

    /// The bundled Wine tree (`files/` or `dist/` in older releases).
    pub fn wine_dir(&self) -> PathBuf {
        let files = self.path.join("files");
        if files.is_dir() {
            files
        } else {
            self.path.join("dist")
        }
    }
}

/// A Proton prefix of a Steam game.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatPrefix {
    pub app_id: u32,
    /// The `compatdata/<appid>` directory.
    pub compat_data_path: PathBuf,
    /// Steam library the prefix lives in.
    pub library: PathBuf,
}

impl CompatPrefix {
    /// The Wine prefix (`pfx/`).
    pub fn prefix(&self) -> Result<WinePrefix> {
        WinePrefix::open(self.compat_data_path.join("pfx"))
    }

    pub fn version(&self) -> Option<String> {
        read_trimmed(&self.compat_data_path.join("version"))
    }
}

/// An app manifest (`appmanifest_<id>.acf`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteamApp {
    pub app_id: u32,
    pub name: String,
    pub install_dir: PathBuf,
    pub library: PathBuf,
}

/// A Steam installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteamInstall {
    pub root: PathBuf,
}

impl SteamInstall {
    /// Locate Steam in the usual places (`~/.steam/steam`, `~/.local/share/Steam`, Flatpak).
    pub fn locate() -> Option<Self> {
        let home = PathBuf::from(std::env::var_os("HOME")?);
        Self::locate_in(&home)
    }

    /// Locate Steam relative to a given home directory.
    pub fn locate_in(home: &Path) -> Option<Self> {
        [
            ".steam/steam",
            ".steam/root",
            ".local/share/Steam",
            ".var/app/com.valvesoftware.Steam/data/Steam",
        ]
        .iter()
        .map(|p| home.join(p))
        .find(|p| p.join("steamapps").is_dir())
        .map(|p| SteamInstall {
            root: std::fs::canonicalize(&p).unwrap_or(p),
        })
    }

    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        SteamInstall { root: root.into() }
    }

    /// Library folders from `libraryfolders.vdf` (always including the root).
    pub fn libraries(&self) -> Vec<PathBuf> {
        let mut libs = vec![self.root.clone()];
        let vdf_path = self.root.join("steamapps/libraryfolders.vdf");
        if let Ok(text) = std::fs::read_to_string(&vdf_path)
            && let Ok(vdf) = Vdf::parse(&text)
            && let Some(folders) = vdf.get("libraryfolders")
        {
            for (_, entry) in folders.entries() {
                // New format: { "path" "..." }, old format: "1" "/path".
                let path = entry
                    .get("path")
                    .and_then(Vdf::as_str)
                    .or_else(|| entry.as_str().filter(|s| s.starts_with('/')));
                if let Some(p) = path {
                    let p = PathBuf::from(p);
                    let canon = std::fs::canonicalize(&p).unwrap_or(p);
                    if !libs.contains(&canon) {
                        libs.push(canon);
                    }
                }
            }
        }
        libs
    }

    /// All Proton prefixes (`steamapps/compatdata/<appid>`).
    pub fn compat_prefixes(&self) -> Vec<CompatPrefix> {
        let mut out = Vec::new();
        for lib in self.libraries() {
            let Ok(dir) = std::fs::read_dir(lib.join("steamapps/compatdata")) else {
                continue;
            };
            for e in dir.filter_map(|e| e.ok()) {
                let Some(app_id) = e.file_name().to_str().and_then(|n| n.parse().ok()) else {
                    continue;
                };
                out.push(CompatPrefix {
                    app_id,
                    compat_data_path: e.path(),
                    library: lib.clone(),
                });
            }
        }
        out.sort_by_key(|p| p.app_id);
        out
    }

    /// The prefix of one app.
    pub fn compat_prefix(&self, app_id: u32) -> Option<CompatPrefix> {
        self.compat_prefixes()
            .into_iter()
            .find(|p| p.app_id == app_id)
    }

    /// Official Proton builds (`steamapps/common/Proton*`) and custom tools
    /// (`compatibilitytools.d/*`).
    pub fn proton_installs(&self) -> Vec<ProtonInstall> {
        let mut dirs: Vec<PathBuf> = Vec::new();
        for lib in self.libraries() {
            if let Ok(rd) = std::fs::read_dir(lib.join("steamapps/common")) {
                dirs.extend(rd.filter_map(|e| e.ok()).map(|e| e.path()));
            }
        }
        if let Ok(rd) = std::fs::read_dir(self.root.join("compatibilitytools.d")) {
            dirs.extend(rd.filter_map(|e| e.ok()).map(|e| e.path()));
        }
        let mut out: Vec<ProtonInstall> =
            dirs.into_iter().filter_map(ProtonInstall::open).collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Installed apps from the library manifests.
    pub fn apps(&self) -> Vec<SteamApp> {
        let mut out = Vec::new();
        for lib in self.libraries() {
            let steamapps = lib.join("steamapps");
            let Ok(rd) = std::fs::read_dir(&steamapps) else {
                continue;
            };
            for e in rd.filter_map(|e| e.ok()) {
                let name = e.file_name().to_string_lossy().into_owned();
                if !name.starts_with("appmanifest_") || !name.ends_with(".acf") {
                    continue;
                }
                let Ok(text) = std::fs::read_to_string(e.path()) else {
                    continue;
                };
                let Ok(vdf) = Vdf::parse(&text) else { continue };
                let Some(state) = vdf.get("AppState") else {
                    continue;
                };
                let get = |k| state.get(k).and_then(Vdf::as_str);
                let (Some(id), Some(name), Some(dir)) =
                    (get("appid"), get("name"), get("installdir"))
                else {
                    continue;
                };
                let Ok(app_id) = id.parse() else { continue };
                out.push(SteamApp {
                    app_id,
                    name: name.to_string(),
                    install_dir: steamapps.join("common").join(dir),
                    library: lib.clone(),
                });
            }
        }
        out.sort_by_key(|a| a.app_id);
        out
    }

    pub fn app(&self, app_id: u32) -> Option<SteamApp> {
        self.apps().into_iter().find(|a| a.app_id == app_id)
    }

    /// Per-app compatibility tool selection from `config/config.vdf`
    /// (`CompatToolMapping`), app id → tool name.
    pub fn compat_tool_mapping(&self) -> BTreeMap<u32, String> {
        let mut out = BTreeMap::new();
        let Ok(text) = std::fs::read_to_string(self.root.join("config/config.vdf")) else {
            return out;
        };
        let Ok(vdf) = Vdf::parse(&text) else {
            return out;
        };
        let Some(map) = vdf.path(&[
            "InstallConfigStore",
            "Software",
            "Valve",
            "Steam",
            "CompatToolMapping",
        ]) else {
            return out;
        };
        for (id, entry) in map.entries() {
            if let (Ok(id), Some(name)) = (id.parse(), entry.get("name").and_then(Vdf::as_str))
                && !name.is_empty()
            {
                out.insert(id, name.to_string());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vdf() {
        let text = r#"
"libraryfolders"
{
	"0"
	{
		"path"		"/home/u/.local/share/Steam"
		"apps"
		{
			"228980"		"128606066"
		}
	}
	// comment
	"1" { "path" "/mnt/games" label "quoted \"x\"" }
}
"#;
        let v = Vdf::parse(text).unwrap();
        let f = v.get("LibraryFolders").unwrap();
        assert_eq!(f.entries().len(), 2);
        assert_eq!(
            v.path(&["libraryfolders", "0", "path"])
                .and_then(Vdf::as_str),
            Some("/home/u/.local/share/Steam")
        );
        assert_eq!(
            v.path(&["libraryfolders", "0", "apps", "228980"])
                .and_then(Vdf::as_str),
            Some("128606066")
        );
        assert_eq!(
            v.path(&["libraryfolders", "1", "label"])
                .and_then(Vdf::as_str),
            Some("quoted \"x\"")
        );
        assert!(Vdf::parse("\"a\" { \"b\"").is_err());
        assert!(Vdf::parse("\"a\" \"unterminated").is_err());
    }

    #[test]
    fn steam_layout() {
        let root =
            std::env::temp_dir().join(format!("memflow-proton-steam-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let steam = root.join("steam");
        std::fs::create_dir_all(steam.join("steamapps/compatdata/4242/pfx/drive_c")).unwrap();
        std::fs::create_dir_all(steam.join("steamapps/compatdata/notanumber")).unwrap();
        std::fs::create_dir_all(steam.join("steamapps/common/Proton 10.0")).unwrap();
        std::fs::create_dir_all(steam.join("config")).unwrap();
        std::fs::write(steam.join("steamapps/common/Proton 10.0/proton"), "").unwrap();
        std::fs::write(
            steam.join("steamapps/common/Proton 10.0/version"),
            "1 proton-10.0-4b\n",
        )
        .unwrap();
        std::fs::write(
            steam.join("steamapps/compatdata/4242/version"),
            "proton-10.0-4b",
        )
        .unwrap();
        std::fs::write(
            steam.join("steamapps/appmanifest_4242.acf"),
            "\"AppState\" { \"appid\" \"4242\" \"name\" \"Test Game\" \"installdir\" \"TestGame\" }",
        )
        .unwrap();
        std::fs::write(
            steam.join("config/config.vdf"),
            "\"InstallConfigStore\" { \"Software\" { \"Valve\" { \"Steam\" { \"CompatToolMapping\" { \
             \"4242\" { \"name\" \"proton_10\" \"config\" \"\" \"priority\" \"250\" } \
             \"0\" { \"name\" \"GE-Proton10-1\" } \"7\" { \"name\" \"\" } } } } } }",
        )
        .unwrap();

        let s = SteamInstall::from_root(&steam);
        assert_eq!(s.libraries(), vec![steam.clone()]);
        let prefixes = s.compat_prefixes();
        assert_eq!(prefixes.len(), 1);
        assert_eq!(prefixes[0].app_id, 4242);
        assert_eq!(prefixes[0].version().as_deref(), Some("proton-10.0-4b"));
        assert!(prefixes[0].prefix().is_ok());
        let protons = s.proton_installs();
        assert_eq!(protons.len(), 1);
        assert_eq!(protons[0].version.as_deref(), Some("1 proton-10.0-4b"));
        let app = s.app(4242).unwrap();
        assert_eq!(app.name, "Test Game");
        assert!(app.install_dir.ends_with("common/TestGame"));
        let mapping = s.compat_tool_mapping();
        assert_eq!(mapping.get(&4242).map(String::as_str), Some("proton_10"));
        assert_eq!(mapping.get(&0).map(String::as_str), Some("GE-Proton10-1"));
        assert!(!mapping.contains_key(&7));
        let _ = std::fs::remove_dir_all(&root);
    }
}
