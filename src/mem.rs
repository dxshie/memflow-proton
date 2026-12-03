//! Small memory helpers shared by the Windows structure readers.

use memflow::prelude::v1::{Address, ArchitectureIdent, MemoryView, umem};

use crate::error::{Error, Result};

/// Pointer width of the Windows code running inside a Wine process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bitness {
    /// 32-bit (i386) code: either a classic 32-bit Wine process or a WoW64 guest.
    X86,
    /// 64-bit (x86_64) code.
    X64,
}

impl Bitness {
    #[inline]
    pub fn ptr_size(self) -> usize {
        match self {
            Bitness::X86 => 4,
            Bitness::X64 => 8,
        }
    }

    #[inline]
    pub fn bits(self) -> u8 {
        match self {
            Bitness::X86 => 32,
            Bitness::X64 => 64,
        }
    }

    pub fn arch(self) -> ArchitectureIdent {
        match self {
            Bitness::X86 => ArchitectureIdent::X86(32, false),
            Bitness::X64 => ArchitectureIdent::X86(64, false),
        }
    }

    pub fn from_arch(arch: &ArchitectureIdent) -> Option<Self> {
        match arch {
            ArchitectureIdent::X86(32, _) => Some(Bitness::X86),
            ArchitectureIdent::X86(64, _) => Some(Bitness::X64),
            _ => None,
        }
    }

    /// Decode a pointer of this width from `buf[off..]`.
    #[inline]
    pub fn ptr_at(self, buf: &[u8], off: usize) -> u64 {
        match self {
            Bitness::X86 => u32_at(buf, off) as u64,
            Bitness::X64 => u64_at(buf, off),
        }
    }
}

impl std::fmt::Display for Bitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Bitness::X86 => "x86",
            Bitness::X64 => "x64",
        })
    }
}

#[inline]
pub(crate) fn u16_at(buf: &[u8], off: usize) -> u16 {
    buf.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .unwrap_or(0)
}

#[inline]
pub(crate) fn u32_at(buf: &[u8], off: usize) -> u32 {
    buf.get(off..off + 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .unwrap_or(0)
}

#[inline]
pub(crate) fn u64_at(buf: &[u8], off: usize) -> u64 {
    buf.get(off..off + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        .unwrap_or(0)
}

/// Read exactly `len` bytes; a partial read is an error.
pub(crate) fn read_exact(mem: &mut impl MemoryView, addr: Address, len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    mem.read_raw_into(addr, &mut buf)
        .map_err(|_| Error::Partial(addr.to_umem() as u64))?;
    Ok(buf)
}

/// Read a pointer of the given width.
pub(crate) fn read_ptr(mem: &mut impl MemoryView, bits: Bitness, addr: Address) -> Result<Address> {
    let buf = read_exact(mem, addr, bits.ptr_size())?;
    Ok(Address::from(bits.ptr_at(&buf, 0)))
}

/// Decode UTF-16LE bytes (stopping at the first NUL).
pub(crate) fn utf16_lossy(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&c| c != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// Read a UTF-16 string of `len_bytes` bytes at `addr`.
pub(crate) fn read_utf16(
    mem: &mut impl MemoryView,
    addr: Address,
    len_bytes: usize,
) -> Result<String> {
    if len_bytes == 0 || addr.is_null() {
        return Ok(String::new());
    }
    let buf = read_exact(mem, addr, len_bytes.min(0x10000))?;
    Ok(utf16_lossy(&buf))
}

/// Decode the `(Length, Buffer)` pair of a `UNICODE_STRING` embedded at `buf[off..]`.
pub(crate) fn decode_unicode_string(bits: Bitness, buf: &[u8], off: usize) -> (u16, Address) {
    let len = u16_at(buf, off);
    let ptr = match bits {
        Bitness::X64 => u64_at(buf, off + 8),
        Bitness::X86 => u32_at(buf, off + 4) as u64,
    };
    (len, Address::from(ptr))
}

/// Whether `addr` looks like a plausible user-space pointer for the given bitness.
#[inline]
pub(crate) fn plausible_user_ptr(bits: Bitness, addr: u64) -> bool {
    let max: u64 = match bits {
        Bitness::X86 => 0xffff_ffff,
        Bitness::X64 => 0x0000_7fff_ffff_ffff,
    };
    addr >= 0x10000 && addr <= max && addr.is_multiple_of(bits.ptr_size() as u64)
}

pub(crate) fn add(addr: Address, off: usize) -> Address {
    addr + off as umem
}
