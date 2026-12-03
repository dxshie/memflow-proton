//! Host side (Linux `/proc`) introspection of Wine processes: environment,
//! prefix, Proton/Steam context, Wine installation, threads, and a forced
//! write path for read-only pages.
//!
//! These helpers need the target to be on the local machine. Memory access
//! itself goes through memflow and works with any backend.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use memflow::prelude::v1::Os;

use crate::detect::WineProcessKind;
use crate::error::{Error, Result};
use crate::os::WineOs;
use crate::prefix::WinePrefix;
use crate::steam::ProtonInstall;

fn proc_path(pid: u32, rest: &str) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/{rest}"))
}

/// Resolve a path as seen by process `pid`.
///
/// Processes in a container (Steam Linux Runtime / pressure-vessel, Flatpak)
/// may see paths that do not exist on the host; those are reached through
/// `/proc/<pid>/root`.
pub fn resolve_path(pid: u32, path: &Path) -> PathBuf {
    if path.exists() || !path.is_absolute() {
        return path.to_path_buf();
    }
    let via_root = proc_path(pid, "root").join(path.strip_prefix("/").unwrap_or(path));
    if via_root.exists() {
        via_root
    } else {
        path.to_path_buf()
    }
}

/// The Linux side view of a Wine process.
#[derive(Debug, Clone)]
pub struct WineEnv {
    pub pid: u32,
    /// Environment variables of the process (from `/proc/<pid>/environ`).
    pub vars: BTreeMap<String, String>,
    /// The executable (usually `wine64-preloader` / `wine-preloader`).
    pub exe: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
}

impl WineEnv {
    pub fn from_pid(pid: u32) -> Result<Self> {
        let env_path = proc_path(pid, "environ");
        let raw = std::fs::read(&env_path).map_err(|e| Error::io(&env_path, e))?;
        Ok(WineEnv {
            pid,
            vars: parse_environ(&raw),
            exe: std::fs::read_link(proc_path(pid, "exe")).ok(),
            cwd: std::fs::read_link(proc_path(pid, "cwd")).ok(),
        })
    }

    pub fn var(&self, name: &str) -> Option<&str> {
        self.vars.get(name).map(String::as_str)
    }

    /// Resolve a path as the process sees it.
    pub fn resolve(&self, p: impl AsRef<Path>) -> PathBuf {
        resolve_path(self.pid, p.as_ref())
    }

    /// Steam app id (`SteamAppId`, `SteamGameId` or `STEAM_COMPAT_APP_ID`).
    pub fn steam_app_id(&self) -> Option<u32> {
        ["SteamAppId", "SteamGameId", "STEAM_COMPAT_APP_ID"]
            .iter()
            .filter_map(|k| self.var(k))
            .filter_map(|v| v.parse().ok())
            .find(|&id| id != 0)
    }

    /// Proton's `compatdata/<appid>` directory.
    pub fn compat_data_path(&self) -> Option<PathBuf> {
        self.var("STEAM_COMPAT_DATA_PATH").map(|p| self.resolve(p))
    }

    /// The prefix path: `WINEPREFIX`, else Proton's `compatdata/pfx`, else `~/.wine`.
    pub fn prefix_path(&self) -> Option<PathBuf> {
        if let Some(p) = self.var("WINEPREFIX") {
            return Some(self.resolve(p));
        }
        if let Some(c) = self.compat_data_path() {
            return Some(c.join("pfx"));
        }
        self.var("HOME")
            .map(|h| self.resolve(Path::new(h).join(".wine")))
    }

    pub fn prefix(&self) -> Result<WinePrefix> {
        let p = self
            .prefix_path()
            .ok_or_else(|| Error::NotFound("WINEPREFIX".into()))?;
        WinePrefix::open(p)
    }

    /// Parsed `WINEDLLOVERRIDES` (`dll`, `mode`) pairs.
    pub fn dll_overrides(&self) -> Vec<(String, String)> {
        self.var("WINEDLLOVERRIDES")
            .map(parse_dll_overrides)
            .unwrap_or_default()
    }

    /// Variables that tune Proton, DXVK, VKD3D and Wine (`PROTON_*`, `DXVK_*`, `WINE*`, ...).
    pub fn tuning_vars(&self) -> Vec<(&str, &str)> {
        const PREFIXES: &[&str] = &[
            "PROTON_",
            "DXVK_",
            "VKD3D_",
            "WINE",
            "STEAM_COMPAT_",
            "WINEESYNC",
            "WINEFSYNC",
            "MESA_",
            "RADV_",
            "__GL_",
        ];
        self.vars
            .iter()
            .filter(|(k, _)| PREFIXES.iter().any(|p| k.starts_with(p)))
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    /// The Wine installation running the process.
    pub fn wine_install(&self) -> Option<WineInstall> {
        let bin = self
            .var("WINELOADER")
            .map(PathBuf::from)
            .or_else(|| self.exe.clone())?;
        WineInstall::from_binary(&self.resolve(bin))
    }
}

/// Parse a NUL separated `environ` buffer.
pub fn parse_environ(raw: &[u8]) -> BTreeMap<String, String> {
    raw.split(|&b| b == 0)
        .filter(|e| !e.is_empty())
        .filter_map(|e| {
            let s = String::from_utf8_lossy(e);
            let (k, v) = s.split_once('=')?;
            Some((k.to_string(), v.to_string()))
        })
        .collect()
}

/// Parse `WINEDLLOVERRIDES` (`"d3d11,dxgi=n,b;winemenubuilder.exe="`).
pub fn parse_dll_overrides(s: &str) -> Vec<(String, String)> {
    s.split(';')
        .filter(|e| !e.trim().is_empty())
        .flat_map(|entry| {
            let (dlls, mode) = entry.split_once('=').unwrap_or((entry, ""));
            let mode = mode.trim().to_string();
            dlls.split(',')
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .map(move |d| (d.to_string(), mode.clone()))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// A Wine build on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WineInstall {
    /// Root of the tree (contains `bin/`, `lib/`, `share/`).
    pub root: PathBuf,
    /// The Wine version string embedded in `ntdll.so`, e.g. `wine-10.0`.
    pub version: Option<String>,
    /// The enclosing Proton install, if any.
    pub proton: Option<ProtonInstall>,
}

impl WineInstall {
    /// From a binary inside `<root>/bin/` (`wine`, `wine64-preloader`, `wineserver`, ...).
    pub fn from_binary(bin: &Path) -> Option<Self> {
        let root = bin.parent()?.parent()?;
        Self::from_root(root)
    }

    /// From Wine's library directory (`<root>/lib/wine` or `<root>/lib64/wine`).
    pub fn from_lib_dir(lib_dir: &Path) -> Option<Self> {
        Self::from_root(lib_dir.parent()?.parent()?)
    }

    pub fn from_root(root: &Path) -> Option<Self> {
        let ntdll = find_ntdll_so(root);
        if ntdll.is_none() && !root.join("bin").is_dir() {
            return None;
        }
        let version = ntdll.as_deref().and_then(wine_version_from_ntdll);
        let proton = root.parent().and_then(ProtonInstall::open);
        Some(WineInstall {
            root: root.to_path_buf(),
            version,
            proton,
        })
    }
}

fn find_ntdll_so(root: &Path) -> Option<PathBuf> {
    [
        "lib/wine",
        "lib64/wine",
        "lib/x86_64-linux-gnu/wine",
        "lib32/wine",
    ]
    .iter()
    .flat_map(|lib| {
        ["x86_64-unix", "i386-unix"]
            .iter()
            .map(move |arch| root.join(lib).join(arch).join("ntdll.so"))
    })
    .find(|p| p.is_file())
}

/// Extract `wine-X.Y...` from an `ntdll.so` binary.
pub fn wine_version_from_ntdll(path: &Path) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    find_wine_version(&data)
}

pub(crate) fn find_wine_version(data: &[u8]) -> Option<String> {
    let needle = b"wine-";
    let mut i = 0;
    while let Some(p) = data[i..].windows(needle.len()).position(|w| w == needle) {
        let start = i + p;
        let after = start + needle.len();
        let preceded_ok = start == 0
            || !(data[start - 1].is_ascii_alphanumeric() || matches!(data[start - 1], b'_' | b'-'));
        if preceded_ok && data.get(after).is_some_and(u8::is_ascii_digit) {
            let end = data[start..].iter().position(|&b| b == 0)? + start;
            if let Ok(s) = std::str::from_utf8(&data[start..end])
                && s.len() < 128
            {
                return Some(s.to_string());
            }
        }
        i = after;
    }
    None
}

/// A Linux thread of a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxThread {
    pub tid: u32,
    /// Thread name (`comm`); Wine forwards `SetThreadDescription` here.
    pub name: String,
}

/// Linux threads of `pid` from `/proc/<pid>/task`.
pub fn linux_threads(pid: u32) -> Result<Vec<LinuxThread>> {
    let dir = proc_path(pid, "task");
    let mut out: Vec<LinuxThread> = std::fs::read_dir(&dir)
        .map_err(|e| Error::io(&dir, e))?
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let tid = e.file_name().to_str()?.parse().ok()?;
            let name = std::fs::read_to_string(e.path().join("comm"))
                .map(|s| s.trim_end().to_string())
                .unwrap_or_default();
            Some(LinuxThread { tid, name })
        })
        .collect();
    out.sort_by_key(|t| t.tid);
    Ok(out)
}

/// Write to read-only pages (e.g. code) the way a debugger does.
///
/// `process_vm_writev` (used by memflow-native) honours page protections.
/// Writes through `/proc/<pid>/mem` can bypass them, but kernels built with
/// `CONFIG_PROC_MEM_FORCE_PTRACE` (or booted with `proc_mem.force_override=ptrace`)
/// only allow that for an attached tracer. If the direct write is refused,
/// this briefly attaches with `PTRACE_SEIZE`, stops the main thread, writes,
/// and detaches again. Fails if another debugger is already attached.
pub fn force_write(pid: u32, addr: u64, data: &[u8]) -> Result<()> {
    match write_proc_mem(pid, addr, data) {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EIO | libc::EPERM | libc::EFAULT)
            ) =>
        {
            write_proc_mem_traced(pid, addr, data)
        }
        Err(e) => Err(Error::io(proc_path(pid, "mem"), e)),
    }
}

fn write_proc_mem(pid: u32, addr: u64, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(proc_path(pid, "mem"))?;
    f.write_all_at(data, addr)
}

fn write_proc_mem_traced(pid: u32, addr: u64, data: &[u8]) -> Result<()> {
    use std::ptr::null_mut;

    let path = proc_path(pid, "mem");
    let os_err = |what: &str| {
        let e = std::io::Error::last_os_error();
        Error::io(&path, std::io::Error::new(e.kind(), format!("{what}: {e}")))
    };
    let p = pid as libc::pid_t;

    /// Detaches on drop so the target never stays stopped.
    struct Detach(libc::pid_t);
    impl Drop for Detach {
        fn drop(&mut self) {
            // SAFETY: plain ptrace request on a pid we attached to.
            unsafe {
                libc::ptrace(
                    libc::PTRACE_DETACH,
                    self.0,
                    null_mut::<libc::c_void>(),
                    null_mut::<libc::c_void>(),
                );
            }
        }
    }

    // SAFETY: ptrace/waitpid are called with valid arguments; the tracee is
    // detached by the guard on every path after a successful seize.
    unsafe {
        if libc::ptrace(
            libc::PTRACE_SEIZE,
            p,
            null_mut::<libc::c_void>(),
            null_mut::<libc::c_void>(),
        ) != 0
        {
            return Err(os_err("PTRACE_SEIZE"));
        }
        let _guard = Detach(p);
        if libc::ptrace(
            libc::PTRACE_INTERRUPT,
            p,
            null_mut::<libc::c_void>(),
            null_mut::<libc::c_void>(),
        ) != 0
        {
            return Err(os_err("PTRACE_INTERRUPT"));
        }
        let mut status = 0;
        if libc::waitpid(p, &mut status, libc::__WALL) < 0 {
            return Err(os_err("waitpid"));
        }
        write_proc_mem(pid, addr, data).map_err(|e| Error::io(&path, e))
    }
}

/// All processes sharing one wineserver.
///
/// A session is identified by its prefix and mount namespace: the wineserver
/// socket lives under `/tmp`, so containers with a private `/tmp` (Steam
/// Linux Runtime, `steam-run`, Flatpak) get their own server even when they
/// share a prefix.
#[derive(Debug, Clone)]
pub struct WineSession {
    pub prefix: PathBuf,
    /// Mount namespace (`mnt:[inode]`) the session runs in.
    pub mount_namespace: Option<String>,
    pub server_pid: Option<u32>,
    /// Linux pids of the application processes, with their Windows names.
    pub processes: Vec<(u32, String)>,
    pub steam_app_id: Option<u32>,
}

/// Mount namespace identifier of a process (`mnt:[inode]`).
pub fn mount_namespace(pid: u32) -> Option<String> {
    std::fs::read_link(proc_path(pid, "ns/mnt"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Group the Wine processes of the host into sessions.
pub fn sessions<O: Os>(os: &mut WineOs<O>) -> Result<Vec<WineSession>> {
    let mut sessions: Vec<WineSession> = Vec::new();
    for s in os.wine_processes()? {
        let pid = s.linux_info.pid;
        let Ok(env) = WineEnv::from_pid(pid) else {
            continue;
        };
        let Some(prefix) = env.prefix_path() else {
            continue;
        };
        let prefix = std::fs::canonicalize(&prefix).unwrap_or(prefix);
        let mount_namespace = mount_namespace(pid);
        let idx = match sessions
            .iter()
            .position(|x| x.prefix == prefix && x.mount_namespace == mount_namespace)
        {
            Some(i) => i,
            None => {
                sessions.push(WineSession {
                    prefix,
                    mount_namespace,
                    server_pid: None,
                    processes: vec![],
                    steam_app_id: None,
                });
                sessions.len() - 1
            }
        };
        let session = &mut sessions[idx];
        match s.kind {
            WineProcessKind::Server => session.server_pid = Some(pid),
            WineProcessKind::Application => {
                session.processes.push((pid, s.info.name.to_string()));
                session.steam_app_id = session.steam_app_id.or(env.steam_app_id());
            }
        }
    }
    Ok(sessions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environ_and_overrides() {
        let env = parse_environ(b"A=1\0WINEPREFIX=/p\0EMPTY=\0weird\0X=a=b\0");
        assert_eq!(env.get("A").map(String::as_str), Some("1"));
        assert_eq!(env.get("EMPTY").map(String::as_str), Some(""));
        assert_eq!(env.get("X").map(String::as_str), Some("a=b"));
        assert!(!env.contains_key("weird"));

        assert_eq!(
            parse_dll_overrides("d3d11,dxgi=n,b;winemenubuilder.exe=;  ;nvapi=n"),
            vec![
                ("d3d11".into(), "n,b".into()),
                ("dxgi".into(), "n,b".into()),
                ("winemenubuilder.exe".into(), "".into()),
                ("nvapi".into(), "n".into()),
            ]
        );
    }

    #[test]
    fn version_string() {
        assert_eq!(
            find_wine_version(b"xxwine-dbg\0\0wine-10.0 (Proton)\0rest"),
            Some("wine-10.0 (Proton)".into())
        );
        assert_eq!(find_wine_version(b"nothing here"), None);
    }

    #[test]
    fn resolves_existing_paths() {
        assert_eq!(resolve_path(1, Path::new("/")), PathBuf::from("/"));
        assert_eq!(resolve_path(1, Path::new("rel")), PathBuf::from("rel"));
    }

    #[test]
    fn env_prefix_fallbacks() {
        let mut e = WineEnv {
            pid: std::process::id(),
            vars: BTreeMap::new(),
            exe: None,
            cwd: None,
        };
        e.vars.insert("HOME".into(), "/home/u".into());
        assert_eq!(e.prefix_path(), Some(PathBuf::from("/home/u/.wine")));
        e.vars
            .insert("STEAM_COMPAT_DATA_PATH".into(), "/c/42".into());
        assert_eq!(e.prefix_path(), Some(PathBuf::from("/c/42/pfx")));
        e.vars.insert("WINEPREFIX".into(), "/w".into());
        assert_eq!(e.prefix_path(), Some(PathBuf::from("/w")));
        e.vars.insert("SteamAppId".into(), "0".into());
        e.vars.insert("SteamGameId".into(), "250820".into());
        assert_eq!(e.steam_app_id(), Some(250820));
    }
}
