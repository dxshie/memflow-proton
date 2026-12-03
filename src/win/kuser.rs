//! `KUSER_SHARED_DATA`: the page Windows (and Wine) maps read-only at
//! `0x7ffe0000` in every process, exposing system version, time and CPU info.

use memflow::prelude::v1::*;

use crate::error::Result;
use crate::mem::{read_exact, u16_at, u32_at, u64_at, utf16_lossy};

/// Fixed address of `KUSER_SHARED_DATA` in both 32-bit and 64-bit processes.
pub const KUSER_SHARED_DATA_ADDRESS: u64 = 0x7ffe_0000;
const SIZE: usize = 0x3c8;

/// Difference between the Windows (1601) and Unix (1970) epochs in 100ns ticks.
const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;

/// The subset of `KUSER_SHARED_DATA` that Wine fills in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KUserSharedData {
    pub nt_major_version: u32,
    pub nt_minor_version: u32,
    pub nt_build_number: u32,
    /// 1 = workstation, 2 = domain controller, 3 = server.
    pub nt_product_type: u32,
    pub native_processor_architecture: u16,
    /// `%SystemRoot%`, usually `C:\windows`.
    pub nt_system_root: String,
    pub tick_count_multiplier: u32,
    /// Raw `TickCount` (`KSYSTEM_TIME`).
    pub tick_count: u64,
    /// Interrupt time in 100ns units since boot.
    pub interrupt_time: u64,
    /// System time as a Windows `FILETIME` (100ns since 1601-01-01 UTC).
    pub system_time: u64,
    /// Time zone bias in 100ns units (UTC = local + bias).
    pub time_zone_bias: i64,
    pub time_zone_id: u32,
    pub suite_mask: u32,
    pub kd_debugger_enabled: bool,
    pub number_of_physical_pages: u32,
    pub active_processor_count: u32,
    pub qpc_frequency: u64,
    /// `PF_*` processor feature flags, indexed by feature number.
    pub processor_features: [u8; 64],
}

fn ksystem_time(b: &[u8], off: usize) -> u64 {
    // LowPart (u32) followed by High1Time (i32); High2Time is a tear check.
    (u32_at(b, off + 4) as u64) << 32 | u32_at(b, off) as u64
}

impl KUserSharedData {
    pub fn read(mem: &mut impl MemoryView) -> Result<Self> {
        let b = read_exact(mem, Address::from(KUSER_SHARED_DATA_ADDRESS), SIZE)?;
        Ok(Self::decode(&b))
    }

    pub(crate) fn decode(b: &[u8]) -> Self {
        let mut processor_features = [0u8; 64];
        processor_features.copy_from_slice(&b[0x274..0x2b4]);
        KUserSharedData {
            nt_major_version: u32_at(b, 0x26c),
            nt_minor_version: u32_at(b, 0x270),
            nt_build_number: u32_at(b, 0x260),
            nt_product_type: u32_at(b, 0x264),
            native_processor_architecture: u16_at(b, 0x26a),
            nt_system_root: utf16_lossy(&b[0x30..0x238]),
            tick_count_multiplier: u32_at(b, 0x4),
            tick_count: ksystem_time(b, 0x320),
            interrupt_time: ksystem_time(b, 0x8),
            system_time: ksystem_time(b, 0x14),
            time_zone_bias: ksystem_time(b, 0x20) as i64,
            time_zone_id: u32_at(b, 0x240),
            suite_mask: u32_at(b, 0x2d0),
            kd_debugger_enabled: b[0x2d4] != 0,
            number_of_physical_pages: u32_at(b, 0x2e8),
            active_processor_count: u32_at(b, 0x3c0),
            qpc_frequency: u64_at(b, 0x300),
            processor_features,
        }
    }

    /// Milliseconds since "boot" as `GetTickCount64` would report them.
    pub fn tick_count_ms(&self) -> u64 {
        ((self.tick_count as u128 * self.tick_count_multiplier as u128) >> 24) as u64
    }

    /// System time as seconds since the Unix epoch.
    pub fn system_time_unix(&self) -> Option<u64> {
        self.system_time
            .checked_sub(EPOCH_DIFF_100NS)
            .map(|t| t / 10_000_000)
    }

    /// Whether processor feature `PF_*` number `feature` is present.
    pub fn has_processor_feature(&self, feature: usize) -> bool {
        self.processor_features
            .get(feature)
            .is_some_and(|&f| f != 0)
    }

    /// Physical memory size as reported to Windows programs.
    pub fn physical_memory_bytes(&self) -> u64 {
        self.number_of_physical_pages as u64 * 0x1000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_fields() {
        let mut b = vec![0u8; SIZE];
        b[0x26c..0x270].copy_from_slice(&10u32.to_le_bytes());
        b[0x260..0x264].copy_from_slice(&19045u32.to_le_bytes());
        let root: Vec<u8> = "C:\\windows"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        b[0x30..0x30 + root.len()].copy_from_slice(&root);
        b[0x4..0x8].copy_from_slice(&(1u32 << 24).to_le_bytes());
        b[0x320..0x324].copy_from_slice(&1234u32.to_le_bytes());
        let t = EPOCH_DIFF_100NS + 10_000_000 * 42;
        b[0x14..0x18].copy_from_slice(&(t as u32).to_le_bytes());
        b[0x18..0x1c].copy_from_slice(&((t >> 32) as u32).to_le_bytes());
        b[0x274 + 10] = 1;

        let k = KUserSharedData::decode(&b);
        assert_eq!(k.nt_major_version, 10);
        assert_eq!(k.nt_build_number, 19045);
        assert_eq!(k.nt_system_root, "C:\\windows");
        assert_eq!(k.tick_count_ms(), 1234);
        assert_eq!(k.system_time_unix(), Some(42));
        assert!(k.has_processor_feature(10));
        assert!(!k.has_processor_feature(11));
    }
}
