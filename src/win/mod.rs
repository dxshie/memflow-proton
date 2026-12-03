//! Windows user-mode structures (PEB, TEB, loader data, process parameters,
//! `KUSER_SHARED_DATA`) as maintained by Wine inside a Linux process, and
//! the heuristics used to locate them from the outside.

pub mod kuser;
pub(crate) mod layout;

use memflow::prelude::v1::*;

use crate::error::{Error, Result};
use crate::mem::{
    Bitness, add, decode_unicode_string, plausible_user_ptr, read_exact, read_ptr, read_utf16,
    u16_at, u32_at, utf16_lossy,
};
use crate::pe;
use layout::layout;

pub use kuser::{KUSER_SHARED_DATA_ADDRESS, KUserSharedData};

/// `RTL_USER_PROCESS_PARAMETERS.Flags` bit set when pointers are absolute.
const PROCESS_PARAMS_FLAG_NORMALIZED: u32 = 1;
const PAGE_SIZE: u64 = 0x1000;
/// Upper bound on the number of loader entries walked, to survive corrupted lists.
const MAX_LDR_ENTRIES: usize = 8192;

/// Process Environment Block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peb {
    pub address: Address,
    pub bitness: Bitness,
    pub being_debugged: bool,
    pub image_base: Address,
    pub ldr: Address,
    pub process_parameters: Address,
    pub process_heap: Address,
    pub number_of_processors: u32,
    pub nt_global_flag: u32,
    /// The Windows version reported to the application (set by `winecfg`).
    pub os_major: u32,
    pub os_minor: u32,
    pub os_build: u16,
    pub os_platform_id: u32,
    pub session_id: u32,
}

impl Peb {
    pub fn read(mem: &mut impl MemoryView, bits: Bitness, address: Address) -> Result<Self> {
        let l = layout(bits);
        let b = read_exact(mem, address, l.peb_read_size)?;
        let p = |off| Address::from(bits.ptr_at(&b, off));
        Ok(Peb {
            address,
            bitness: bits,
            being_debugged: b[l.peb_being_debugged] != 0,
            image_base: p(l.peb_image_base),
            ldr: p(l.peb_ldr),
            process_parameters: p(l.peb_process_parameters),
            process_heap: p(l.peb_process_heap),
            number_of_processors: u32_at(&b, l.peb_number_of_processors),
            nt_global_flag: u32_at(&b, l.peb_nt_global_flag),
            os_major: u32_at(&b, l.peb_os_major),
            os_minor: u32_at(&b, l.peb_os_minor),
            os_build: u16_at(&b, l.peb_os_build),
            os_platform_id: u32_at(&b, l.peb_os_platform_id),
            session_id: u32_at(&b, l.peb_session_id),
        })
    }

    /// Address of the `BeingDebugged` byte, e.g. for clearing it.
    pub fn being_debugged_address(&self) -> Address {
        add(self.address, layout(self.bitness).peb_being_debugged)
    }
}

/// `RTL_USER_PROCESS_PARAMETERS`: the Windows view of how the process was started.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessParameters {
    pub address: Address,
    pub current_directory: String,
    pub dll_path: String,
    pub image_path: String,
    pub command_line: String,
    pub window_title: String,
    pub desktop_info: String,
    /// The Windows environment block, in order (`NAME`, `value`).
    pub environment: Vec<(String, String)>,
}

impl ProcessParameters {
    pub fn read(mem: &mut impl MemoryView, bits: Bitness, address: Address) -> Result<Self> {
        let l = layout(bits);
        let b = read_exact(mem, address, l.params_read_size)?;
        let normalized = u32_at(&b, 8) & PROCESS_PARAMS_FLAG_NORMALIZED != 0;
        let fix = |ptr: Address| {
            if normalized || ptr.is_null() {
                ptr
            } else {
                address + ptr.to_umem()
            }
        };

        let mut s = |off: usize| -> Result<String> {
            let (len, buf) = decode_unicode_string(bits, &b, off);
            read_utf16(mem, fix(buf), len as usize)
        };
        let current_directory = s(l.params_current_directory)?;
        let dll_path = s(l.params_dll_path)?;
        let image_path = s(l.params_image_path)?;
        let command_line = s(l.params_command_line)?;
        let window_title = s(l.params_window_title).unwrap_or_default();
        let desktop_info = s(l.params_desktop_info).unwrap_or_default();

        let env_ptr = fix(Address::from(bits.ptr_at(&b, l.params_environment)));
        let env_size = bits.ptr_at(&b, l.params_environment_size) as usize;
        let environment = read_environment_block(mem, env_ptr, env_size).unwrap_or_default();

        Ok(ProcessParameters {
            address,
            current_directory,
            dll_path,
            image_path,
            command_line,
            window_title,
            desktop_info,
            environment,
        })
    }

    /// Case-insensitive environment lookup (Windows semantics).
    pub fn env(&self, name: &str) -> Option<&str> {
        self.environment
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Read a UTF-16 `NAME=value\0...\0\0` environment block.
fn read_environment_block(
    mem: &mut impl MemoryView,
    addr: Address,
    size_hint: usize,
) -> Result<Vec<(String, String)>> {
    const MAX: usize = 1 << 20;
    if addr.is_null() {
        return Ok(vec![]);
    }
    let mut raw = Vec::new();
    if size_hint > 0 && size_hint <= MAX {
        raw = read_exact(mem, addr, size_hint)?;
    } else {
        // Size unknown: read page sized chunks until the double NUL terminator.
        while raw.len() < MAX {
            let chunk_addr = addr + raw.len() as umem;
            let to_boundary = (PAGE_SIZE - chunk_addr.to_umem() as u64 % PAGE_SIZE) as usize;
            let mut chunk = vec![0u8; to_boundary];
            if mem.read_raw_into(chunk_addr, &mut chunk).is_err() {
                break;
            }
            raw.extend_from_slice(&chunk);
            if find_double_nul(&raw).is_some() {
                break;
            }
        }
    }
    if let Some(end) = find_double_nul(&raw) {
        raw.truncate(end);
    }
    Ok(parse_environment_block(&raw))
}

fn find_double_nul(raw: &[u8]) -> Option<usize> {
    raw.as_chunks::<2>()
        .0
        .windows(2)
        .position(|w| w[0] == [0, 0] && w[1] == [0, 0])
        .map(|i| i * 2 + 2)
}

/// Split a UTF-16 environment block into `(name, value)` pairs.
pub(crate) fn parse_environment_block(raw: &[u8]) -> Vec<(String, String)> {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    units
        .split(|&c| c == 0)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let entry = String::from_utf16_lossy(s);
            // Entries like "=C:=C:\\foo" start with '=', so search from index 1.
            match entry[1..].find('=') {
                Some(i) => (entry[..i + 1].to_string(), entry[i + 2..].to_string()),
                None => (entry, String::new()),
            }
        })
        .collect()
}

/// Thread Environment Block of one Windows thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Teb {
    pub address: Address,
    pub bitness: Bitness,
    pub stack_base: Address,
    pub stack_limit: Address,
    pub peb: Address,
    /// Windows process id (`ClientId.UniqueProcess`), distinct from the Linux pid.
    pub process_id: u64,
    /// Windows thread id (`ClientId.UniqueThread`).
    pub thread_id: u64,
    pub tls_pointer: Address,
    pub last_error: u32,
}

impl Teb {
    pub fn read(mem: &mut impl MemoryView, bits: Bitness, address: Address) -> Result<Self> {
        let l = layout(bits);
        let b = read_exact(mem, address, l.teb_read_size)?;
        Ok(Self::decode(bits, address, &b))
    }

    fn decode(bits: Bitness, address: Address, b: &[u8]) -> Self {
        let l = layout(bits);
        let p = |off| bits.ptr_at(b, off);
        Teb {
            address,
            bitness: bits,
            stack_base: p(l.teb_stack_base).into(),
            stack_limit: p(l.teb_stack_limit).into(),
            peb: p(l.teb_peb).into(),
            process_id: p(l.teb_client_id),
            thread_id: p(l.teb_client_id + bits.ptr_size()),
            tls_pointer: p(l.teb_tls_pointer).into(),
            last_error: u32_at(b, l.teb_last_error),
        }
    }
}

/// One entry of the loader's module list (`LDR_DATA_TABLE_ENTRY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdrEntry {
    /// Address of the entry itself.
    pub address: Address,
    pub bitness: Bitness,
    pub base: Address,
    pub entry_point: Address,
    pub size_of_image: u32,
    /// Windows path, e.g. `C:\windows\system32\kernel32.dll`.
    pub full_name: String,
    /// File name, e.g. `kernel32.dll`.
    pub base_name: String,
    pub flags: u32,
    pub load_count: u16,
    pub tls_index: u16,
}

impl LdrEntry {
    pub fn read(mem: &mut impl MemoryView, bits: Bitness, address: Address) -> Result<Self> {
        let l = layout(bits);
        let b = read_exact(mem, address, l.entry_read_size)?;
        let (flen, fbuf) = decode_unicode_string(bits, &b, l.entry_full_name);
        let (blen, bbuf) = decode_unicode_string(bits, &b, l.entry_base_name);
        Ok(LdrEntry {
            address,
            bitness: bits,
            base: bits.ptr_at(&b, l.entry_dll_base).into(),
            entry_point: bits.ptr_at(&b, l.entry_entry_point).into(),
            size_of_image: u32_at(&b, l.entry_size_of_image),
            full_name: read_utf16(mem, fbuf, flen as usize)?,
            base_name: read_utf16(mem, bbuf, blen as usize)?,
            flags: u32_at(&b, l.entry_flags),
            load_count: u16_at(&b, l.entry_load_count),
            tls_index: u16_at(&b, l.entry_tls_index),
        })
    }

    /// Convert into memflow's module description.
    pub fn to_module_info(&self, parent_process: Address) -> ModuleInfo {
        ModuleInfo {
            address: self.address,
            parent_process,
            base: self.base,
            size: self.size_of_image as umem,
            name: self.base_name.as_str().into(),
            path: self.full_name.as_str().into(),
            arch: self.bitness.arch(),
        }
    }
}

/// Walk the `InLoadOrderModuleList` of a `PEB_LDR_DATA` and return entry addresses.
pub fn walk_ldr_list(
    mem: &mut impl MemoryView,
    bits: Bitness,
    ldr: Address,
) -> Result<Vec<Address>> {
    let head = add(ldr, layout(bits).ldr_in_load_order);
    let mut cur = read_ptr(mem, bits, head)?;
    let mut out = Vec::new();
    while cur != head && !cur.is_null() {
        if out.len() >= MAX_LDR_ENTRIES || out.contains(&cur) {
            log::warn!("loader list at {ldr:x} is cyclic or too long, stopping");
            break;
        }
        out.push(cur);
        cur = read_ptr(mem, bits, cur)?;
    }
    Ok(out)
}

/// Check that `ldr` points to an initialized `PEB_LDR_DATA` with a sane module list.
fn validate_ldr(mem: &mut impl MemoryView, bits: Bitness, ldr: Address) -> bool {
    let l = layout(bits);
    let ps = bits.ptr_size();
    let Ok(b) = read_exact(mem, ldr, l.ldr_in_load_order + 2 * ps) else {
        return false;
    };
    if u32_at(&b, 0) != l.ldr_size || b[4] != 1 {
        return false;
    }
    let head = add(ldr, l.ldr_in_load_order);
    let flink = bits.ptr_at(&b, l.ldr_in_load_order);
    let blink = bits.ptr_at(&b, l.ldr_in_load_order + ps);
    if !plausible_user_ptr(bits, flink) || !plausible_user_ptr(bits, blink) {
        return false;
    }
    if flink == head.to_umem() as u64 {
        // An empty list is valid but useless to us.
        return false;
    }
    // The first entry must link back to the head and describe a PE image.
    let Ok(e) = read_exact(mem, Address::from(flink), layout(bits).entry_read_size) else {
        return false;
    };
    if bits.ptr_at(&e, ps) != head.to_umem() as u64 {
        return false;
    }
    let base = Address::from(bits.ptr_at(&e, l.entry_dll_base));
    matches!(read_exact(mem, base, 2).as_deref(), Ok(b"MZ"))
}

/// Locate ntdll's static `PEB_LDR_DATA` by scanning its writable sections.
///
/// Wine's loader keeps the module list in a static variable inside the PE
/// `ntdll.dll`, which is far cheaper to find than scanning the heap.
pub fn find_ldr_in_ntdll(
    mem: &mut impl MemoryView,
    bits: Bitness,
    ntdll_base: Address,
) -> Result<Address> {
    let hdr = pe::read_headers(mem, ntdll_base)?;
    let l = layout(bits);
    let step = bits.ptr_size();
    for sec in hdr.sections.iter().filter(|s| s.is_writable()) {
        let start = ntdll_base + sec.virtual_address as umem;
        let size = (sec.virtual_size as usize).min(16 << 20);
        let mut buf = vec![0u8; size];
        // Some pages of .bss may be unreadable; zero filled data is fine here.
        let _ = mem.read_raw_into(start, &mut buf);
        let mut off = 0;
        while off + l.ldr_in_load_order + 2 * step <= size {
            if u32_at(&buf, off) == l.ldr_size && buf[off + 4] == 1 {
                let cand = start + off as umem;
                if validate_ldr(mem, bits, cand) {
                    return Ok(cand);
                }
            }
            off += step;
        }
    }
    Err(Error::NotFound(format!(
        "PEB_LDR_DATA in ntdll.dll at {:#x}",
        ntdll_base.to_umem()
    )))
}

/// Result of scanning low memory for the PEB and TEBs.
#[derive(Debug, Clone, Default)]
pub struct ScanResult {
    pub peb: Option<Address>,
    pub tebs: Vec<Address>,
}

/// What the PEB scan should match against.
#[derive(Debug, Clone, Copy)]
pub enum PebHint {
    /// The address of the `PEB_LDR_DATA` (exact match on `PEB.Ldr`).
    Ldr(Address),
    /// The base of the main executable (match on `PEB.ImageBaseAddress`, then validate `Ldr`).
    ImageBase(Address),
}

/// Scan writable mappings page by page for the PEB and all TEBs.
///
/// Wine allocates both page aligned and (for 32-bit compatibility) inside the
/// low 4 GiB, top-down. The scan therefore only covers ranges below `limit`.
pub fn scan_peb_and_tebs<P: Process + MemoryView>(
    proc: &mut P,
    bits: Bitness,
    hint: PebHint,
    limit: u64,
) -> ScanResult {
    let l = layout(bits);
    let read_len = l.teb_read_size.max(l.peb_ldr + bits.ptr_size());

    let mut ranges: Vec<(u64, u64)> = proc
        .mapped_mem_vec(-1)
        .into_iter()
        .filter(|r| r.2.contains(PageType::WRITEABLE))
        .map(|r| (r.0.to_umem() as u64, r.1 as u64))
        .filter(|&(start, _)| start < limit)
        .map(|(start, size)| (start, size.min(limit - start)))
        .collect();
    // Top-down: Wine puts the PEB right below KUSER_SHARED_DATA.
    ranges.sort_by_key(|r| std::cmp::Reverse(r.0));

    let mut peb_candidates = Vec::new();
    let mut teb_candidates: Vec<(Address, Address)> = Vec::new();
    let mut pages: Vec<u64> = Vec::new();
    let mut bufs: Vec<u8> = Vec::new();

    for (start, size) in ranges {
        let first = start.div_ceil(PAGE_SIZE) * PAGE_SIZE;
        let mut page = first;
        while page + read_len as u64 <= start + size {
            pages.push(page);
            page += PAGE_SIZE;
        }
    }

    for chunk in pages.chunks(1024) {
        bufs.clear();
        bufs.resize(chunk.len() * read_len, 0);
        {
            let mut ops: Vec<ReadData> = chunk
                .iter()
                .zip(bufs.chunks_mut(read_len))
                .map(|(&a, b)| CTup2(Address::from(a), b.into()))
                .collect();
            // Unreadable pages come back zeroed, which never matches.
            let _ = proc.read_raw_list(&mut ops);
        }
        for (&page, b) in chunk.iter().zip(bufs.chunks(read_len)) {
            let ldr = bits.ptr_at(b, l.peb_ldr);
            let image = bits.ptr_at(b, l.peb_image_base);
            let is_peb = match hint {
                PebHint::Ldr(want) => {
                    ldr == want.to_umem() as u64 && plausible_user_ptr(bits, image)
                }
                PebHint::ImageBase(want) => {
                    image == want.to_umem() as u64 && plausible_user_ptr(bits, ldr)
                }
            };
            if is_peb {
                peb_candidates.push((Address::from(page), Address::from(ldr)));
            }
            if bits.ptr_at(b, l.teb_self) == page {
                let peb = bits.ptr_at(b, l.teb_peb);
                if plausible_user_ptr(bits, peb) {
                    teb_candidates.push((Address::from(page), Address::from(peb)));
                }
            }
        }
    }

    let peb = match hint {
        PebHint::Ldr(_) => peb_candidates.first().map(|c| c.0),
        PebHint::ImageBase(_) => peb_candidates
            .into_iter()
            .find(|&(_, ldr)| validate_ldr(proc, bits, ldr))
            .map(|c| c.0),
    };

    let mut tebs: Vec<Address> = match peb {
        Some(peb) => teb_candidates
            .into_iter()
            .filter(|&(_, p)| p == peb)
            .map(|(t, _)| t)
            .collect(),
        None => vec![],
    };
    tebs.sort();

    ScanResult { peb, tebs }
}

/// Decode a UTF-16LE buffer, stopping at the first NUL.
pub fn decode_utf16(bytes: &[u8]) -> String {
    utf16_lossy(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(|c| c.to_le_bytes())
            .collect()
    }

    #[test]
    fn environment_block() {
        let mut raw = Vec::new();
        for e in [
            "=C:=C:\\users",
            "PATH=C:\\windows;C:\\x",
            "EMPTY=",
            "WINEDEBUG=-all",
        ] {
            raw.extend(utf16z(e));
        }
        raw.extend([0, 0]);
        let end = find_double_nul(&raw).unwrap();
        let env = parse_environment_block(&raw[..end]);
        assert_eq!(
            env,
            vec![
                ("=C:".to_string(), "C:\\users".to_string()),
                ("PATH".to_string(), "C:\\windows;C:\\x".to_string()),
                ("EMPTY".to_string(), String::new()),
                ("WINEDEBUG".to_string(), "-all".to_string()),
            ]
        );
        let params = ProcessParameters {
            environment: env,
            ..Default::default()
        };
        assert_eq!(params.env("winedebug"), Some("-all"));
    }

    #[test]
    fn teb_decode_64() {
        let l = layout(Bitness::X64);
        let mut b = vec![0u8; l.teb_read_size];
        b[l.teb_self..l.teb_self + 8].copy_from_slice(&0x7ffd_0000u64.to_le_bytes());
        b[l.teb_peb..l.teb_peb + 8].copy_from_slice(&0x7ffd_f000u64.to_le_bytes());
        b[l.teb_client_id..l.teb_client_id + 8].copy_from_slice(&0x20u64.to_le_bytes());
        b[l.teb_client_id + 8..l.teb_client_id + 16].copy_from_slice(&0x24u64.to_le_bytes());
        let t = Teb::decode(Bitness::X64, Address::from(0x7ffd_0000u64), &b);
        assert_eq!(t.peb, Address::from(0x7ffd_f000u64));
        assert_eq!((t.process_id, t.thread_id), (0x20, 0x24));
    }
}
