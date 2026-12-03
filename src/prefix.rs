//! Wine prefixes on the host filesystem: drives, path translation, registry
//! and Proton metadata.

use std::path::{Component, Path, PathBuf};

use crate::error::{Error, Result};
use crate::registry::{RegData, Registry};

/// A DOS drive mapping from `dosdevices/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveMapping {
    /// Upper case drive letter.
    pub letter: char,
    /// Symlink target as stored (may be relative to `dosdevices/`).
    pub target: PathBuf,
    /// Absolute target path.
    pub resolved: PathBuf,
}

/// Proton metadata stored next to a prefix (`compatdata/<appid>/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtonPrefixInfo {
    /// The `compatdata/<appid>` directory.
    pub compat_data_path: PathBuf,
    /// Steam app id, if the directory name is numeric.
    pub app_id: Option<u32>,
    /// Content of the `version` file, e.g. `1785139158 proton-10.0-4b` or `GE-Proton10-1`.
    pub version: Option<String>,
    /// First line of `config_info` (the Proton version that last set the prefix up).
    pub config_version: Option<String>,
    /// Proton `files/` directory recorded in `config_info`.
    pub proton_files_dir: Option<PathBuf>,
}

/// Version information from the prefix registry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsVersionInfo {
    pub product_name: Option<String>,
    pub current_version: Option<String>,
    pub current_build: Option<String>,
    pub major: Option<u64>,
    pub minor: Option<u64>,
    pub csd_version: Option<String>,
}

/// An installed program from the `Uninstall` registry keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledProgram {
    pub key: String,
    pub display_name: String,
    pub display_version: Option<String>,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
}

/// A Wine prefix directory (`WINEPREFIX`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinePrefix {
    root: PathBuf,
}

impl WinePrefix {
    /// Open a prefix. The directory must contain `drive_c` or `system.reg`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        if !root.join("drive_c").is_dir() && !root.join("system.reg").is_file() {
            return Err(Error::NotFound(format!(
                "wine prefix at {}",
                root.display()
            )));
        }
        Ok(WinePrefix { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn drive_c(&self) -> PathBuf {
        self.root.join("drive_c")
    }

    /// `#arch=` of `system.reg` (`win32` or `win64`).
    pub fn arch(&self) -> Option<String> {
        let text = std::fs::read_to_string(self.root.join("system.reg")).ok()?;
        text.lines()
            .take(10)
            .find_map(|l| l.strip_prefix("#arch=").map(|a| a.trim().to_string()))
    }

    /// Drive letters from `dosdevices/` (only `x:` links, not raw `x::` devices).
    pub fn drives(&self) -> Vec<DriveMapping> {
        let dir = self.root.join("dosdevices");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return vec![];
        };
        let mut drives: Vec<DriveMapping> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let b = name.as_bytes();
                if b.len() != 2 || b[1] != b':' || !b[0].is_ascii_alphabetic() {
                    return None;
                }
                let target = std::fs::read_link(e.path()).ok()?;
                let resolved = lexical_normalize(&dir.join(&target));
                Some(DriveMapping {
                    letter: (b[0] as char).to_ascii_uppercase(),
                    target,
                    resolved,
                })
            })
            .collect();
        drives.sort_by_key(|d| d.letter);
        drives
    }

    /// Translate a Windows path (`C:\users\steamuser`, `\??\Z:\tmp`) to a host path.
    ///
    /// Components are matched case-insensitively against existing entries,
    /// mirroring Wine's own lookup; missing trailing components are kept as-is.
    pub fn to_unix_path(&self, windows_path: &str) -> Option<PathBuf> {
        let p = windows_path
            .strip_prefix("\\??\\")
            .or_else(|| windows_path.strip_prefix("\\\\?\\"))
            .unwrap_or(windows_path);
        let b = p.as_bytes();
        if b.len() < 2 || b[1] != b':' || !b[0].is_ascii_alphabetic() {
            return None;
        }
        let letter = (b[0] as char).to_ascii_uppercase();
        let drive = self.drives().into_iter().find(|d| d.letter == letter)?;
        let mut out = drive.resolved;
        for comp in p[2..]
            .split(['\\', '/'])
            .filter(|c| !c.is_empty() && *c != ".")
        {
            if comp == ".." {
                out.pop();
                continue;
            }
            out = match find_case_insensitive(&out, comp) {
                Some(found) => out.join(found),
                None => out.join(comp),
            };
        }
        Some(out)
    }

    /// Translate a host path to a Windows path, using the most specific drive.
    pub fn to_windows_path(&self, unix_path: impl AsRef<Path>) -> Option<String> {
        let path = lexical_normalize(unix_path.as_ref());
        let canon = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        let mut best: Option<(usize, char, PathBuf)> = None;
        for d in self.drives() {
            let roots = [
                d.resolved.clone(),
                std::fs::canonicalize(&d.resolved).unwrap_or_else(|_| d.resolved.clone()),
            ];
            for root in roots {
                for candidate in [&path, &canon] {
                    if let Ok(rel) = candidate.strip_prefix(&root) {
                        let depth = root.components().count();
                        if best.as_ref().is_none_or(|b| depth > b.0) {
                            best = Some((depth, d.letter, rel.to_path_buf()));
                        }
                    }
                }
            }
        }
        let (_, letter, rel) = best?;
        let mut s = format!("{letter}:");
        for c in rel.components() {
            s.push('\\');
            s.push_str(&c.as_os_str().to_string_lossy());
        }
        if s.len() == 2 {
            s.push('\\');
        }
        Some(s)
    }

    /// Load the registry hives of the prefix.
    pub fn registry(&self) -> Result<Registry> {
        Registry::load(&self.root)
    }

    /// Windows version as configured in the prefix registry.
    pub fn windows_version(&self) -> Result<WindowsVersionInfo> {
        let reg = self.registry()?;
        let key = reg
            .key("HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion")
            .ok_or_else(|| Error::NotFound("CurrentVersion key".into()))?;
        let s = |n: &str| key.value(n).and_then(RegData::as_str).map(str::to_string);
        let n = |n: &str| key.value(n).and_then(RegData::as_u64);
        Ok(WindowsVersionInfo {
            product_name: s("ProductName"),
            current_version: s("CurrentVersion"),
            current_build: s("CurrentBuild").or_else(|| s("CurrentBuildNumber")),
            major: n("CurrentMajorVersionNumber"),
            minor: n("CurrentMinorVersionNumber"),
            csd_version: s("CSDVersion"),
        })
    }

    /// DLL overrides configured in `HKCU\Software\Wine\DllOverrides`.
    pub fn dll_overrides(&self) -> Result<Vec<(String, String)>> {
        let reg = self.registry()?;
        Ok(reg
            .key("HKCU\\Software\\Wine\\DllOverrides")
            .map(|k| {
                k.values
                    .iter()
                    .filter_map(|v| Some((v.name.clone(), v.data.as_str()?.to_string())))
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Programs registered under the `Uninstall` keys (both registry views).
    pub fn installed_programs(&self) -> Result<Vec<InstalledProgram>> {
        let reg = self.registry()?;
        let mut out = Vec::new();
        for base in [
            "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            "HKLM\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ] {
            for sub in reg.subkeys(base) {
                let path = format!("{base}\\{sub}");
                let Some(key) = reg.key(&path) else { continue };
                let s = |n: &str| key.value(n).and_then(RegData::as_str).map(str::to_string);
                let Some(display_name) = s("DisplayName") else {
                    continue;
                };
                out.push(InstalledProgram {
                    key: path,
                    display_name,
                    display_version: s("DisplayVersion"),
                    publisher: s("Publisher"),
                    install_location: s("InstallLocation"),
                });
            }
        }
        Ok(out)
    }

    /// Proton metadata, if this prefix lives at `compatdata/<appid>/pfx`.
    pub fn proton(&self) -> Option<ProtonPrefixInfo> {
        let parent = self.root.parent()?;
        let version = read_trimmed(&parent.join("version"));
        let config = std::fs::read_to_string(parent.join("config_info")).ok();
        if version.is_none() && config.is_none() {
            return None;
        }
        let mut config_lines = config.as_deref().unwrap_or("").lines();
        let config_version = config_lines.next().map(|l| l.trim().to_string());
        let proton_files_dir = config_lines
            .filter_map(|l| l.trim().strip_suffix("/share/fonts/"))
            .map(PathBuf::from)
            .next();
        Some(ProtonPrefixInfo {
            compat_data_path: parent.to_path_buf(),
            app_id: parent
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.parse().ok()),
            version,
            config_version,
            proton_files_dir,
        })
    }
}

pub(crate) fn read_trimmed(p: &Path) -> Option<String> {
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn find_case_insensitive(dir: &Path, name: &str) -> Option<String> {
    if dir.join(name).exists() {
        return Some(name.to_string());
    }
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .find(|n| n.eq_ignore_ascii_case(name))
}

/// Resolve `.` and `..` without touching the filesystem.
pub(crate) fn lexical_normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_prefix(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("memflow-proton-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let pfx = root.join("compat/4242/pfx");
        std::fs::create_dir_all(pfx.join("drive_c/Program Files/Game")).unwrap();
        std::fs::create_dir_all(pfx.join("dosdevices")).unwrap();
        std::os::unix::fs::symlink("../drive_c", pfx.join("dosdevices/c:")).unwrap();
        std::os::unix::fs::symlink("/", pfx.join("dosdevices/z:")).unwrap();
        std::os::unix::fs::symlink("/dev/sda1", pfx.join("dosdevices/d::")).unwrap();
        std::fs::write(
            pfx.join("system.reg"),
            "WINE REGISTRY Version 2\n;; All keys relative to REGISTRY\\\\Machine\n\n#arch=win64\n\n\
             [Software\\\\Microsoft\\\\Windows NT\\\\CurrentVersion] 1\n\
             \"CurrentBuild\"=\"19045\"\n\"ProductName\"=\"Windows 10 Pro\"\n\
             \"CurrentMajorVersionNumber\"=dword:0000000a\n\n\
             [Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\Game] 1\n\
             \"DisplayName\"=\"Some Game\"\n\"Publisher\"=\"ACME\"\n",
        )
        .unwrap();
        std::fs::write(
            pfx.join("user.reg"),
            "WINE REGISTRY Version 2\n[Software\\\\Wine\\\\DllOverrides] 1\n\"dxgi\"=\"native\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("compat/4242/version"),
            "1785139158 proton-10.0-4b\n",
        )
        .unwrap();
        std::fs::write(
            root.join("compat/4242/config_info"),
            "proton-10.0-4b\n/opt/proton/files/share/fonts/\n/opt/proton/files/lib/\n",
        )
        .unwrap();
        pfx
    }

    #[test]
    fn prefix_paths_and_metadata() {
        let pfx_dir = temp_prefix("paths");
        let pfx = WinePrefix::open(&pfx_dir).unwrap();
        assert_eq!(pfx.arch().as_deref(), Some("win64"));

        let drives = pfx.drives();
        assert_eq!(drives.iter().map(|d| d.letter).collect::<String>(), "CZ");
        assert_eq!(drives[0].resolved, pfx_dir.join("drive_c"));

        assert_eq!(
            pfx.to_unix_path("c:\\PROGRAM FILES\\game\\new.txt")
                .unwrap(),
            pfx_dir.join("drive_c/Program Files/Game/new.txt")
        );
        assert_eq!(
            pfx.to_unix_path("\\??\\Z:\\etc").unwrap(),
            PathBuf::from("/etc")
        );
        assert!(pfx.to_unix_path("Q:\\nope").is_none());
        assert!(pfx.to_unix_path("relative").is_none());

        assert_eq!(
            pfx.to_windows_path(pfx_dir.join("drive_c/Program Files/Game"))
                .unwrap(),
            "C:\\Program Files\\Game"
        );
        assert_eq!(pfx.to_windows_path("/usr/bin").unwrap(), "Z:\\usr\\bin");
        assert_eq!(
            pfx.to_windows_path(pfx_dir.join("drive_c")).unwrap(),
            "C:\\"
        );

        let v = pfx.windows_version().unwrap();
        assert_eq!(v.current_build.as_deref(), Some("19045"));
        assert_eq!(v.major, Some(10));
        assert_eq!(v.product_name.as_deref(), Some("Windows 10 Pro"));

        assert_eq!(
            pfx.dll_overrides().unwrap(),
            vec![("dxgi".to_string(), "native".to_string())]
        );
        let progs = pfx.installed_programs().unwrap();
        assert_eq!(progs.len(), 1);
        assert_eq!(progs[0].display_name, "Some Game");
        assert_eq!(progs[0].publisher.as_deref(), Some("ACME"));

        let proton = pfx.proton().unwrap();
        assert_eq!(proton.app_id, Some(4242));
        assert_eq!(proton.version.as_deref(), Some("1785139158 proton-10.0-4b"));
        assert_eq!(proton.config_version.as_deref(), Some("proton-10.0-4b"));
        assert_eq!(
            proton.proton_files_dir.as_deref(),
            Some(Path::new("/opt/proton/files"))
        );

        assert!(WinePrefix::open(pfx_dir.join("drive_c/Program Files")).is_err());
        let _ = std::fs::remove_dir_all(
            pfx_dir
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .parent()
                .unwrap(),
        );
    }
}
