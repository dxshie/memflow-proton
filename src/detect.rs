//! Recognising Wine processes from their (Linux) memory mappings.

use memflow::prelude::v1::*;

use crate::mem::Bitness;
use crate::pe::{self, PeHeader};

/// What role a Wine related Linux process plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WineProcessKind {
    /// A process running Windows code (has Wine's `ntdll` loaded).
    Application,
    /// The `wineserver` of a prefix.
    Server,
}

/// A PE image mapped from a file into the process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedImage {
    pub base: Address,
    /// Host path of the mapped file.
    pub unix_path: String,
    /// File name of the mapped file.
    pub name: String,
    pub header: PeHeader,
}

impl MappedImage {
    pub fn bitness(&self) -> Option<Bitness> {
        self.header.bitness()
    }

    pub fn size(&self) -> u64 {
        self.header.size_of_image as u64
    }

    pub fn contains(&self, addr: Address) -> bool {
        addr >= self.base && addr < self.base + self.header.size_of_image as umem
    }
}

/// Result of inspecting a process' mappings for Wine.
#[derive(Debug, Clone)]
pub struct WineDetection {
    pub kind: WineProcessKind,
    /// PE images mapped from files, ordered by address.
    pub images: Vec<MappedImage>,
    /// Host path of Wine's Unix side `ntdll.so`, if mapped.
    pub ntdll_so: Option<String>,
    /// Host path of the `wineserver` binary (for [`WineProcessKind::Server`]).
    pub server_binary: Option<String>,
}

impl WineDetection {
    /// The PE `ntdll.dll` of the given bitness.
    pub fn ntdll(&self, bits: Bitness) -> Option<&MappedImage> {
        self.images
            .iter()
            .find(|i| i.name.eq_ignore_ascii_case("ntdll.dll") && i.bitness() == Some(bits))
    }

    /// Bitness of the Windows application code.
    ///
    /// A 32-bit `ntdll.dll` means 32-bit code, whether the process is a
    /// classic 32-bit Wine process or a 64-bit WoW64 host.
    pub fn app_bitness(&self) -> Option<Bitness> {
        if self.ntdll(Bitness::X86).is_some() {
            Some(Bitness::X86)
        } else if self.ntdll(Bitness::X64).is_some() {
            Some(Bitness::X64)
        } else {
            None
        }
    }

    /// Bitness of the Linux process itself.
    pub fn sys_bitness(&self) -> Option<Bitness> {
        if self.ntdll(Bitness::X64).is_some() {
            Some(Bitness::X64)
        } else {
            self.app_bitness()
        }
    }

    /// Both a 64-bit and a 32-bit `ntdll.dll` are mapped (new WoW64 mode).
    pub fn is_wow64(&self) -> bool {
        self.ntdll(Bitness::X86).is_some() && self.ntdll(Bitness::X64).is_some()
    }

    /// The main executable image, i.e. the first non-DLL image of the app bitness.
    pub fn main_image(&self) -> Option<&MappedImage> {
        let bits = self.app_bitness();
        self.images
            .iter()
            .find(|i| !i.header.is_dll() && i.bitness() == bits)
    }

    /// The image containing `addr`.
    pub fn image_at(&self, addr: Address) -> Option<&MappedImage> {
        self.images.iter().find(|i| i.contains(addr))
    }

    /// Wine's library directory (the one holding `x86_64-unix`, `i386-windows`, ...).
    pub fn wine_lib_dir(&self) -> Option<String> {
        let so = self.ntdll_so.as_deref()?;
        let arch_dir = so.rsplit_once('/')?.0;
        Some(arch_dir.rsplit_once('/')?.0.to_string())
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Inspect the mappings of `proc` and decide whether it is a Wine process.
pub fn detect<P: Process + MemoryView>(proc: &mut P) -> Option<WineDetection> {
    let modules = proc.module_list().ok()?;

    let mut ntdll_so = None;
    let mut server_binary = None;
    let mut images: Vec<MappedImage> = Vec::new();

    for m in &modules {
        let path = m.path.as_ref();
        let name = file_name(path);
        if name == "ntdll.so" {
            ntdll_so.get_or_insert_with(|| path.to_string());
            continue;
        }
        if name.starts_with("wineserver") {
            server_binary.get_or_insert_with(|| path.to_string());
            continue;
        }
        if name.ends_with(".so") || name.contains(".so.") || name.ends_with(".nls") {
            continue;
        }
        if images.iter().any(|i| i.base == m.base) {
            continue;
        }
        if let Ok(header) = pe::read_headers(proc, m.base) {
            images.push(MappedImage {
                base: m.base,
                unix_path: path.to_string(),
                name: name.to_string(),
                header,
            });
        }
    }
    images.sort_by_key(|i| i.base);

    let has_ntdll_dll = images
        .iter()
        .any(|i| i.name.eq_ignore_ascii_case("ntdll.dll"));
    let kind = if server_binary.is_some() && !has_ntdll_dll {
        WineProcessKind::Server
    } else if has_ntdll_dll || ntdll_so.is_some() {
        WineProcessKind::Application
    } else {
        return None;
    };

    Some(WineDetection {
        kind,
        images,
        ntdll_so,
        server_binary,
    })
}

/// Cheap pre-filter on process metadata: does this look like it could be Wine?
///
/// Wine rewrites `argv` to the Windows command line, so application processes
/// show up with a path like `C:\windows\system32\ping.exe`.
pub fn looks_like_wine(info: &ProcessInfo) -> bool {
    let path = info.path.as_ref();
    let name = info.name.as_ref();
    is_windows_path(path)
        || path.to_ascii_lowercase().contains("wine")
        || name.to_ascii_lowercase().contains("wine")
        || name.to_ascii_lowercase().ends_with(".exe")
}

/// `X:\...`, `\\?\...` or `\??\...`.
pub fn is_windows_path(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
        || s.starts_with("\\\\?\\")
        || s.starts_with("\\??\\")
}

/// Final path component of a Windows or Unix path.
pub fn path_file_name(s: &str) -> &str {
    s.rsplit(['\\', '/']).next().unwrap_or(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_paths() {
        assert!(is_windows_path("C:\\windows\\system32\\ping.exe"));
        assert!(is_windows_path("\\??\\Z:\\tmp"));
        assert!(!is_windows_path("/usr/bin/wine"));
        assert!(!is_windows_path("C:"));
        assert_eq!(path_file_name("C:\\a\\b.exe"), "b.exe");
        assert_eq!(path_file_name("/a/b"), "b");
        assert_eq!(path_file_name("plain"), "plain");
    }
}
