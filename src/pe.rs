//! Minimal PE header parsing for images mapped in a Wine process.
//!
//! Full import/export parsing is delegated to memflow's goblin based helpers;
//! this module only extracts what is needed to identify and lay out images.

use memflow::prelude::v1::{Address, MemoryView};

use crate::error::{Error, Result};
use crate::mem::{Bitness, read_exact, u16_at, u32_at, u64_at};

pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;

pub const IMAGE_FILE_DLL: u16 = 0x2000;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Number of bytes read from the start of an image to parse its headers.
pub const HEADER_READ_SIZE: usize = 0x1000;

/// A section header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeSection {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub characteristics: u32,
}

impl PeSection {
    pub fn is_writable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_WRITE != 0
    }
    pub fn is_executable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
    }
}

/// The interesting parts of the DOS/NT headers of a PE image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeHeader {
    pub machine: u16,
    pub characteristics: u16,
    pub timestamp: u32,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub size_of_image: u32,
    pub subsystem: u16,
    pub sections: Vec<PeSection>,
    /// `(rva, size)` of each data directory.
    pub data_directories: Vec<(u32, u32)>,
}

pub const DIR_EXPORT: usize = 0;
pub const DIR_IMPORT: usize = 1;

impl PeHeader {
    /// `(rva, size)` of data directory `index`, if present and non-empty.
    pub fn data_directory(&self, index: usize) -> Option<(u32, u32)> {
        self.data_directories
            .get(index)
            .copied()
            .filter(|&(rva, size)| rva != 0 && size != 0)
    }

    /// Bitness of the image, if the machine type is an x86 flavour.
    pub fn bitness(&self) -> Option<Bitness> {
        match self.machine {
            IMAGE_FILE_MACHINE_I386 => Some(Bitness::X86),
            IMAGE_FILE_MACHINE_AMD64 => Some(Bitness::X64),
            _ => None,
        }
    }

    pub fn is_dll(&self) -> bool {
        self.characteristics & IMAGE_FILE_DLL != 0
    }

    pub fn section(&self, name: &str) -> Option<&PeSection> {
        self.sections.iter().find(|s| s.name == name)
    }
}

/// Parse PE headers from the first bytes of an image (file or memory layout).
pub fn parse_headers(buf: &[u8]) -> Option<PeHeader> {
    if buf.get(0..2)? != b"MZ" {
        return None;
    }
    let nt = u32_at(buf, 0x3c) as usize;
    if buf.get(nt..nt + 4)? != b"PE\0\0" {
        return None;
    }
    let fh = nt + 4;
    let machine = u16_at(buf, fh);
    let num_sections = u16_at(buf, fh + 2) as usize;
    let timestamp = u32_at(buf, fh + 4);
    let opt_size = u16_at(buf, fh + 16) as usize;
    let characteristics = u16_at(buf, fh + 18);

    let opt = fh + 20;
    let magic = u16_at(buf, opt);
    let (image_base, size_of_image, subsystem) = match magic {
        0x10b => (
            u32_at(buf, opt + 28) as u64,
            u32_at(buf, opt + 56),
            u16_at(buf, opt + 68),
        ),
        0x20b => (
            u64_at(buf, opt + 24),
            u32_at(buf, opt + 56),
            u16_at(buf, opt + 68),
        ),
        _ => return None,
    };
    let entry_point_rva = u32_at(buf, opt + 16);
    let (num_dirs_off, dirs_off) = if magic == 0x10b { (92, 96) } else { (108, 112) };
    let num_dirs = (u32_at(buf, opt + num_dirs_off) as usize).min(16);
    let data_directories = (0..num_dirs)
        .map(|i| {
            let d = opt + dirs_off + i * 8;
            (u32_at(buf, d), u32_at(buf, d + 4))
        })
        .collect();

    let sec_start = opt + opt_size;
    let mut sections = Vec::with_capacity(num_sections.min(96));
    for i in 0..num_sections.min(96) {
        let s = sec_start + i * 40;
        let Some(raw) = buf.get(s..s + 40) else { break };
        let name_end = raw[..8].iter().position(|&c| c == 0).unwrap_or(8);
        sections.push(PeSection {
            name: String::from_utf8_lossy(&raw[..name_end]).into_owned(),
            virtual_size: u32_at(raw, 8),
            virtual_address: u32_at(raw, 12),
            characteristics: u32_at(raw, 36),
        });
    }

    Some(PeHeader {
        machine,
        characteristics,
        timestamp,
        entry_point_rva,
        image_base,
        size_of_image,
        subsystem,
        sections,
        data_directories,
    })
}

/// An exported symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeExport {
    /// `None` for ordinal-only exports.
    pub name: Option<String>,
    pub ordinal: u32,
    /// RVA of the symbol (meaningless for forwarders).
    pub rva: u32,
    /// `"dll.Symbol"` when the export forwards to another module.
    pub forwarder: Option<String>,
}

/// An imported symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeImport {
    /// Imported module, as named in the import table.
    pub module: String,
    /// `None` for imports by ordinal.
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    /// RVA of the IAT slot; reading it yields the resolved address.
    pub iat_rva: u32,
}

/// A view of a mapped image, read once into a local buffer.
struct ImageView {
    data: Vec<u8>,
}

impl ImageView {
    fn read(mem: &mut impl MemoryView, base: Address, size: u32) -> Self {
        let mut data = vec![0u8; (size as usize).min(512 << 20)];
        // Unmapped pages inside the image read as zeroes.
        let _ = mem.read_raw_into(base, &mut data);
        ImageView { data }
    }

    fn cstr(&self, rva: u32) -> Option<String> {
        let start = rva as usize;
        let rest = self.data.get(start..)?;
        let end = rest.iter().take(4096).position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    }
}

/// Parse the export directory of the image mapped at `base`.
pub fn read_exports(
    mem: &mut impl MemoryView,
    base: Address,
    header: &PeHeader,
) -> Result<Vec<PeExport>> {
    let Some((dir_rva, dir_size)) = header.data_directory(DIR_EXPORT) else {
        return Ok(vec![]);
    };
    let img = ImageView::read(mem, base, header.size_of_image);
    parse_exports(&img, dir_rva, dir_size)
}

fn parse_exports(img: &ImageView, dir_rva: u32, dir_size: u32) -> Result<Vec<PeExport>> {
    let d = dir_rva as usize;
    let b = &img.data;
    if d + 40 > b.len() {
        return Err(Error::Invalid("export directory outside image".into()));
    }
    let ordinal_base = u32_at(b, d + 16);
    let num_funcs = (u32_at(b, d + 20) as usize).min(0x10000);
    let num_names = (u32_at(b, d + 24) as usize).min(0x10000);
    let funcs = u32_at(b, d + 28) as usize;
    let names = u32_at(b, d + 32) as usize;
    let ords = u32_at(b, d + 36) as usize;

    let mut by_index: Vec<Option<String>> = vec![None; num_funcs];
    for i in 0..num_names {
        let idx = u16_at(b, ords + i * 2) as usize;
        if let Some(slot) = by_index.get_mut(idx) {
            *slot = img.cstr(u32_at(b, names + i * 4));
        }
    }

    let dir_range = dir_rva..dir_rva.saturating_add(dir_size);
    Ok((0..num_funcs)
        .filter_map(|i| {
            let rva = u32_at(b, funcs + i * 4);
            if rva == 0 {
                return None;
            }
            let forwarder = dir_range.contains(&rva).then(|| img.cstr(rva)).flatten();
            Some(PeExport {
                name: by_index[i].take(),
                ordinal: ordinal_base + i as u32,
                rva,
                forwarder,
            })
        })
        .collect())
}

/// Parse the import directory of the image mapped at `base`.
pub fn read_imports(
    mem: &mut impl MemoryView,
    base: Address,
    header: &PeHeader,
) -> Result<Vec<PeImport>> {
    let Some((dir_rva, _)) = header.data_directory(DIR_IMPORT) else {
        return Ok(vec![]);
    };
    let bits = header
        .bitness()
        .ok_or_else(|| Error::Invalid(format!("unsupported machine {:#x}", header.machine)))?;
    let img = ImageView::read(mem, base, header.size_of_image);
    Ok(parse_imports(&img, dir_rva, bits))
}

fn parse_imports(img: &ImageView, dir_rva: u32, bits: Bitness) -> Vec<PeImport> {
    let b = &img.data;
    let ps = bits.ptr_size();
    let ordinal_flag: u64 = match bits {
        Bitness::X86 => 1 << 31,
        Bitness::X64 => 1 << 63,
    };
    let mut out = Vec::new();
    for desc in (dir_rva as usize..).step_by(20).take(4096) {
        if desc + 20 > b.len() {
            break;
        }
        let oft = u32_at(b, desc);
        let name_rva = u32_at(b, desc + 12);
        let ft = u32_at(b, desc + 16);
        if name_rva == 0 && ft == 0 {
            break;
        }
        let module = img.cstr(name_rva).unwrap_or_default();
        // The import name table survives binding; the IAT itself is overwritten.
        let lookup = if oft != 0 { oft } else { ft };
        for i in 0..0x10000usize {
            let slot = lookup as usize + i * ps;
            if slot + ps > b.len() {
                break;
            }
            let thunk = bits.ptr_at(b, slot);
            if thunk == 0 {
                break;
            }
            let iat_rva = ft + (i * ps) as u32;
            let (name, ordinal) = if thunk & ordinal_flag != 0 {
                (None, Some(thunk as u16))
            } else {
                (img.cstr(thunk as u32 + 2), None)
            };
            out.push(PeImport {
                module: module.clone(),
                name,
                ordinal,
                iat_rva,
            });
        }
    }
    out
}

/// Read and parse the PE headers of the image mapped at `base`.
pub fn read_headers(mem: &mut impl MemoryView, base: Address) -> Result<PeHeader> {
    let buf = read_exact(mem, base, HEADER_READ_SIZE)?;
    parse_headers(&buf)
        .ok_or_else(|| Error::Invalid(format!("no PE image at {:#x}", base.to_umem())))
}

/// A byte pattern with wildcards, e.g. `"48 8B 05 ?? ?? ?? ?? C3"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern(Vec<Option<u8>>);

impl Pattern {
    /// Parse an IDA-style pattern. `?` and `??` are wildcards.
    pub fn parse(s: &str) -> Result<Self> {
        let bytes = s
            .split_whitespace()
            .map(|tok| match tok {
                "?" | "??" => Ok(None),
                hex => u8::from_str_radix(hex, 16)
                    .map(Some)
                    .map_err(|_| Error::Parse(format!("bad pattern byte {hex:?}"))),
            })
            .collect::<Result<Vec<_>>>()?;
        if bytes.is_empty() {
            return Err(Error::Parse("empty pattern".into()));
        }
        Ok(Pattern(bytes))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Offsets of all matches inside `haystack`.
    pub fn find_all(&self, haystack: &[u8]) -> Vec<usize> {
        let n = self.0.len();
        if haystack.len() < n {
            return vec![];
        }
        // Anchor on the first concrete byte to skip quickly.
        let anchor = self.0.iter().position(|b| b.is_some());
        let mut out = vec![];
        let mut i = 0;
        while i + n <= haystack.len() {
            if let Some(a) = anchor {
                let want = self.0[a].unwrap();
                match haystack[i + a..=haystack.len() - n + a]
                    .iter()
                    .position(|&b| b == want)
                {
                    Some(p) => i += p,
                    None => break,
                }
            }
            if self
                .0
                .iter()
                .zip(&haystack[i..i + n])
                .all(|(p, &h)| p.is_none_or(|p| p == h))
            {
                out.push(i);
            }
            i += 1;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_pe64() -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        let fh = 0x84;
        b[fh..fh + 2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        b[fh + 2..fh + 4].copy_from_slice(&2u16.to_le_bytes());
        b[fh + 16..fh + 18].copy_from_slice(&0xf0u16.to_le_bytes());
        b[fh + 18..fh + 20].copy_from_slice(&IMAGE_FILE_DLL.to_le_bytes());
        let opt = fh + 20;
        b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        b[opt + 16..opt + 20].copy_from_slice(&0x1234u32.to_le_bytes());
        b[opt + 24..opt + 32].copy_from_slice(&0x1_8000_0000u64.to_le_bytes());
        b[opt + 56..opt + 60].copy_from_slice(&0x5000u32.to_le_bytes());
        let s = opt + 0xf0;
        b[s..s + 5].copy_from_slice(b".text");
        b[s + 8..s + 12].copy_from_slice(&0x100u32.to_le_bytes());
        b[s + 12..s + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        b[s + 36..s + 40]
            .copy_from_slice(&(IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ).to_le_bytes());
        let s = s + 40;
        b[s..s + 5].copy_from_slice(b".data");
        b[s + 8..s + 12].copy_from_slice(&0x200u32.to_le_bytes());
        b[s + 12..s + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        b[s + 36..s + 40]
            .copy_from_slice(&(IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_READ).to_le_bytes());
        b
    }

    #[test]
    fn parses_pe64_headers() {
        let h = parse_headers(&fake_pe64()).unwrap();
        assert_eq!(h.bitness(), Some(Bitness::X64));
        assert!(h.is_dll());
        assert_eq!(h.entry_point_rva, 0x1234);
        assert_eq!(h.image_base, 0x1_8000_0000);
        assert_eq!(h.size_of_image, 0x5000);
        assert_eq!(h.sections.len(), 2);
        assert!(h.section(".data").unwrap().is_writable());
        assert!(h.section(".text").unwrap().is_executable());
    }

    #[test]
    fn rejects_non_pe() {
        assert!(parse_headers(b"\x7fELF").is_none());
        let mut b = fake_pe64();
        b[0x80] = b'X';
        assert!(parse_headers(&b).is_none());
    }

    #[test]
    fn exports_and_imports() {
        let mut data = vec![0u8; 0x3000];
        let put32 =
            |d: &mut Vec<u8>, off: usize, v: u32| d[off..off + 4].copy_from_slice(&v.to_le_bytes());
        let put_str = |d: &mut Vec<u8>, off: usize, s: &str| {
            d[off..off + s.len()].copy_from_slice(s.as_bytes())
        };

        // Export directory at 0x1000 (size 0x400): 3 functions, 2 names.
        put32(&mut data, 0x1000 + 16, 1); // ordinal base
        put32(&mut data, 0x1000 + 20, 3);
        put32(&mut data, 0x1000 + 24, 2);
        put32(&mut data, 0x1000 + 28, 0x1100);
        put32(&mut data, 0x1000 + 32, 0x1200);
        put32(&mut data, 0x1000 + 36, 0x1300);
        put32(&mut data, 0x1100, 0x2000);
        put32(&mut data, 0x1104, 0); // hole
        put32(&mut data, 0x1108, 0x1050); // forwarder (inside the directory)
        put_str(&mut data, 0x1050, "k32.Thing");
        put32(&mut data, 0x1200, 0x1400);
        put32(&mut data, 0x1204, 0x1410);
        data[0x1300..0x1302].copy_from_slice(&0u16.to_le_bytes());
        data[0x1302..0x1304].copy_from_slice(&2u16.to_le_bytes());
        put_str(&mut data, 0x1400, "Alpha");
        put_str(&mut data, 0x1410, "Fwd");

        // Import directory at 0x2800, 64-bit thunks.
        put32(&mut data, 0x2800, 0x2900); // OriginalFirstThunk
        put32(&mut data, 0x2800 + 12, 0x2a00); // Name
        put32(&mut data, 0x2800 + 16, 0x2950); // FirstThunk
        put_str(&mut data, 0x2a00, "KERNEL32.dll");
        data[0x2900..0x2908].copy_from_slice(&0x2b00u64.to_le_bytes());
        data[0x2908..0x2910].copy_from_slice(&((1u64 << 63) | 5).to_le_bytes());
        put_str(&mut data, 0x2b02, "Sleep");

        let img = ImageView { data };
        let exports = parse_exports(&img, 0x1000, 0x400).unwrap();
        assert_eq!(exports.len(), 2);
        assert_eq!(exports[0].name.as_deref(), Some("Alpha"));
        assert_eq!((exports[0].ordinal, exports[0].rva), (1, 0x2000));
        assert_eq!(exports[1].name.as_deref(), Some("Fwd"));
        assert_eq!(exports[1].ordinal, 3);
        assert_eq!(exports[1].forwarder.as_deref(), Some("k32.Thing"));

        let imports = parse_imports(&img, 0x2800, Bitness::X64);
        assert_eq!(imports.len(), 2);
        assert_eq!(imports[0].module, "KERNEL32.dll");
        assert_eq!(imports[0].name.as_deref(), Some("Sleep"));
        assert_eq!(imports[0].iat_rva, 0x2950);
        assert_eq!(imports[1].ordinal, Some(5));
        assert_eq!(imports[1].iat_rva, 0x2958);
    }

    #[test]
    fn pattern_matching() {
        let p = Pattern::parse("48 ?? 05 ? C3").unwrap();
        let hay = [
            0x00, 0x48, 0x8b, 0x05, 0x11, 0xc3, 0x48, 0x00, 0x05, 0x22, 0xc3, 0x48,
        ];
        assert_eq!(p.find_all(&hay), vec![1, 6]);
        assert!(Pattern::parse("zz").is_err());
        assert!(Pattern::parse("").is_err());
        let wild = Pattern::parse("?? ??").unwrap();
        assert_eq!(wild.find_all(&[1, 2, 3]), vec![0, 1]);
    }
}
