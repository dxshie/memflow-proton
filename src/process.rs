//! [`WineProcess`]: a memflow process giving the Windows view of a Wine process.

use memflow::prelude::v1::*;

use crate::detect::{self, MappedImage, WineDetection, WineProcessKind};
use crate::error::{Error, Result};
use crate::mem::{Bitness, read_exact, read_ptr};
use crate::pe::{self, Pattern};
use crate::win::{
    self, KUserSharedData, LdrEntry, Peb, PebHint, ProcessParameters, Teb, walk_ldr_list,
};

/// Below this address Wine allocates the PEB and TEBs (they must be reachable from 32-bit code).
const LOW_SCAN_LIMIT: u64 = 0x1_0000_0000;

/// Loader state discovered for one bitness of a process.
#[derive(Debug, Clone)]
struct Loader {
    bits: Bitness,
    ldr: Option<Address>,
    peb: Option<Address>,
    tebs: Vec<Address>,
}

/// A Wine process seen through memflow.
///
/// Wraps the underlying Linux process `P` (typically memflow-native's
/// `LinuxProcess`) and implements memflow's [`Process`] trait with the Windows
/// view: modules come from the loader's `PEB_LDR_DATA` list, names and paths
/// are Windows names, and imports/exports/sections are parsed from PE images.
///
/// Memory reads and writes go straight to the inner process, so everything
/// in memflow's [`MemoryView`] works as usual.
#[derive(Debug, Clone)]
pub struct WineProcess<P> {
    inner: P,
    info: ProcessInfo,
    linux_info: ProcessInfo,
    detection: WineDetection,
    bitness: Bitness,
    sys_bitness: Bitness,
    loaders: Vec<Loader>,
}

impl<P: Process + MemoryView> WineProcess<P> {
    /// Wrap a Linux process. Fails if the process is not a Wine application.
    pub fn new(mut inner: P) -> Result<Self> {
        let linux_info = inner.info().clone();
        let detection = detect::detect(&mut inner)
            .ok_or_else(|| Error::NotWine(format!("pid {}", linux_info.pid)))?;
        if detection.kind != WineProcessKind::Application {
            return Err(Error::NotWine(format!(
                "pid {} is a wineserver",
                linux_info.pid
            )));
        }
        let bitness = detection.app_bitness().ok_or_else(|| {
            Error::NotWine(format!("pid {}: no ntdll.dll mapped yet", linux_info.pid))
        })?;
        let sys_bitness = detection.sys_bitness().unwrap_or(bitness);

        let mut this = WineProcess {
            info: linux_info.clone(),
            linux_info,
            detection,
            bitness,
            sys_bitness,
            loaders: vec![],
            inner,
        };
        this.discover_loaders();
        this.update_info();
        Ok(this)
    }

    /// Re-read mappings and re-locate loader structures.
    ///
    /// Useful right after a process was spawned, before the loader finished.
    pub fn refresh(&mut self) -> Result<()> {
        self.detection = detect::detect(&mut self.inner)
            .ok_or_else(|| Error::NotWine(format!("pid {}", self.linux_info.pid)))?;
        self.discover_loaders();
        self.update_info();
        Ok(())
    }

    fn discover_loaders(&mut self) {
        let mut bitnesses = vec![self.bitness];
        if self.sys_bitness != self.bitness {
            bitnesses.push(self.sys_bitness);
        }
        self.loaders = bitnesses
            .into_iter()
            .filter_map(|bits| self.discover_loader(bits))
            .collect();
    }

    fn discover_loader(&mut self, bits: Bitness) -> Option<Loader> {
        let ldr = self.detection.ntdll(bits).map(|n| n.base).and_then(|base| {
            win::find_ldr_in_ntdll(&mut self.inner, bits, base)
                .map_err(|e| log::debug!("pid {}: {e}", self.linux_info.pid))
                .ok()
        });

        let hint = match ldr {
            Some(ldr) => PebHint::Ldr(ldr),
            None => {
                let main = self
                    .detection
                    .images
                    .iter()
                    .find(|i| !i.header.is_dll() && i.bitness() == Some(bits))?;
                PebHint::ImageBase(main.base)
            }
        };

        let mut scan = win::scan_peb_and_tebs(&mut self.inner, bits, hint, LOW_SCAN_LIMIT);
        if scan.peb.is_none() {
            log::debug!(
                "pid {}: PEB not below 4GiB, scanning everything",
                self.linux_info.pid
            );
            scan = win::scan_peb_and_tebs(&mut self.inner, bits, hint, u64::MAX);
        }

        let ldr = match (ldr, scan.peb) {
            (Some(ldr), _) => Some(ldr),
            (None, Some(peb)) => Peb::read(&mut self.inner, bits, peb).ok().map(|p| p.ldr),
            (None, None) => None,
        };
        if ldr.is_none() && scan.peb.is_none() {
            return None;
        }
        Some(Loader {
            bits,
            ldr,
            peb: scan.peb,
            tebs: scan.tebs,
        })
    }

    fn loader(&self, bits: Bitness) -> Option<&Loader> {
        self.loaders.iter().find(|l| l.bits == bits)
    }

    fn update_info(&mut self) {
        let mut info = self.linux_info.clone();
        info.proc_arch = self.bitness.arch();
        info.sys_arch = self.sys_bitness.arch();

        if let Ok(params) = self.process_parameters() {
            if !params.image_path.is_empty() {
                info.path = params.image_path.as_str().into();
                info.name = detect::path_file_name(&params.image_path).into();
            }
            if !params.command_line.is_empty() {
                info.command_line = params.command_line.as_str().into();
            }
        } else if let Some(main) = self.detection.main_image() {
            info.name = main.name.as_str().into();
            if !detect::is_windows_path(info.path.as_ref()) {
                info.path = main.unix_path.as_str().into();
            }
        }
        self.info = info;
    }

    // ----- accessors ---------------------------------------------------------

    /// The wrapped Linux process.
    pub fn inner(&self) -> &P {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut P {
        &mut self.inner
    }

    pub fn into_inner(self) -> P {
        self.inner
    }

    /// Process info as reported by the underlying (Linux) OS layer.
    pub fn linux_info(&self) -> &ProcessInfo {
        &self.linux_info
    }

    /// Mapping based detection data (mapped PE images, Wine library paths).
    pub fn detection(&self) -> &WineDetection {
        &self.detection
    }

    /// Bitness of the Windows application code.
    pub fn bitness(&self) -> Bitness {
        self.bitness
    }

    /// Bitness of the Linux process hosting it.
    pub fn sys_bitness(&self) -> Bitness {
        self.sys_bitness
    }

    /// 32-bit Windows code running in a 64-bit Linux process.
    pub fn is_wow64(&self) -> bool {
        self.bitness == Bitness::X86 && self.sys_bitness == Bitness::X64
    }

    /// PE images mapped from files (independent of the loader list).
    pub fn mapped_images(&self) -> &[MappedImage] {
        &self.detection.images
    }

    /// Host (Unix) path of the file backing the image at `base`.
    pub fn unix_path_of(&self, base: Address) -> Option<&str> {
        self.detection
            .images
            .iter()
            .find(|i| i.base == base)
            .map(|i| i.unix_path.as_str())
    }

    // ----- Windows structures ------------------------------------------------

    /// Address of the PEB for the given bitness, if it was found.
    pub fn peb_address(&self, bits: Bitness) -> Option<Address> {
        self.loader(bits).and_then(|l| l.peb)
    }

    /// The application's PEB.
    pub fn peb(&mut self) -> Result<Peb> {
        self.peb_for(self.bitness)
    }

    /// The PEB of the given bitness (WoW64 processes have both).
    pub fn peb_for(&mut self, bits: Bitness) -> Result<Peb> {
        let addr = self
            .peb_address(bits)
            .ok_or_else(|| Error::NotFound(format!("{bits} PEB")))?;
        Peb::read(&mut self.inner, bits, addr)
    }

    /// Image path, command line, current directory and Windows environment.
    pub fn process_parameters(&mut self) -> Result<ProcessParameters> {
        let peb = self.peb()?;
        if peb.process_parameters.is_null() {
            return Err(Error::NotFound("process parameters".into()));
        }
        ProcessParameters::read(&mut self.inner, self.bitness, peb.process_parameters)
    }

    /// The Windows environment block of the process.
    pub fn environment(&mut self) -> Result<Vec<(String, String)>> {
        Ok(self.process_parameters()?.environment)
    }

    /// `KUSER_SHARED_DATA`: Windows version, system time, CPU features.
    pub fn kuser_shared_data(&mut self) -> Result<KUserSharedData> {
        KUserSharedData::read(&mut self.inner)
    }

    /// Re-scan memory for TEBs and return all Windows threads of the process.
    pub fn threads(&mut self) -> Result<Vec<Teb>> {
        self.threads_for(self.bitness)
    }

    pub fn threads_for(&mut self, bits: Bitness) -> Result<Vec<Teb>> {
        let peb = self
            .peb_address(bits)
            .ok_or_else(|| Error::NotFound(format!("{bits} PEB")))?;
        let hint = match self.loader(bits).and_then(|l| l.ldr) {
            Some(ldr) => PebHint::Ldr(ldr),
            None => PebHint::ImageBase(self.peb_for(bits)?.image_base),
        };
        let mut scan = win::scan_peb_and_tebs(&mut self.inner, bits, hint, LOW_SCAN_LIMIT);
        if scan.peb != Some(peb) {
            scan = win::scan_peb_and_tebs(&mut self.inner, bits, hint, u64::MAX);
        }
        if let Some(l) = self.loaders.iter_mut().find(|l| l.bits == bits) {
            l.tebs = scan.tebs.clone();
        }
        scan.tebs
            .into_iter()
            .map(|t| Teb::read(&mut self.inner, bits, t))
            .collect()
    }

    /// The Windows process id Wine assigned (differs from the Linux pid).
    pub fn windows_pid(&mut self) -> Option<u64> {
        let teb = *self.loader(self.bitness)?.tebs.first()?;
        Teb::read(&mut self.inner, self.bitness, teb)
            .ok()
            .map(|t| t.process_id)
    }

    /// Loader entries (in load order) for the application bitness.
    pub fn ldr_entries(&mut self) -> Result<Vec<LdrEntry>> {
        self.ldr_entries_for(self.bitness)
    }

    pub fn ldr_entries_for(&mut self, bits: Bitness) -> Result<Vec<LdrEntry>> {
        let ldr = self
            .loader(bits)
            .and_then(|l| l.ldr)
            .ok_or_else(|| Error::NotFound(format!("{bits} loader data")))?;
        walk_ldr_list(&mut self.inner, bits, ldr)?
            .into_iter()
            .map(|e| LdrEntry::read(&mut self.inner, bits, e))
            .collect()
    }

    // ----- convenience -------------------------------------------------------

    /// Find a module by name, ignoring ASCII case (Windows semantics).
    pub fn find_module(&mut self, name: &str) -> Result<ModuleInfo> {
        self.module_by_name_ignore_ascii_case(name)
            .map_err(|_| Error::NotFound(format!("module {name}")))
    }

    /// Address of an exported symbol, e.g. `("kernel32.dll", "CreateFileW")`.
    pub fn export_address(&mut self, module: &str, export: &str) -> Result<Address> {
        let m = self.find_module(module)?;
        let e = self
            .module_export_by_name(&m, export)
            .map_err(|_| Error::NotFound(format!("export {module}!{export}")))?;
        Ok(m.base + e.offset)
    }

    /// PE headers of a loaded module.
    pub fn pe_header(&mut self, module: &ModuleInfo) -> Result<pe::PeHeader> {
        pe::read_headers(&mut self.inner, module.base)
    }

    /// All exports of a module, including ordinal-only exports and forwarders.
    pub fn exports(&mut self, module: &ModuleInfo) -> Result<Vec<pe::PeExport>> {
        let header = self.pe_header(module)?;
        pe::read_exports(&mut self.inner, module.base, &header)
    }

    /// All imports of a module, with the importing DLL names.
    pub fn imports(&mut self, module: &ModuleInfo) -> Result<Vec<pe::PeImport>> {
        let header = self.pe_header(module)?;
        pe::read_imports(&mut self.inner, module.base, &header)
    }

    /// Search a module's image for an IDA-style byte pattern.
    pub fn scan_module(&mut self, module: &ModuleInfo, pattern: &str) -> Result<Vec<Address>> {
        let pat = Pattern::parse(pattern)?;
        let mut buf = vec![0u8; module.size as usize];
        // Unmapped gaps read as zeroes, which is acceptable for a scan.
        let _ = self.inner.read_raw_into(module.base, &mut buf);
        Ok(pat
            .find_all(&buf)
            .into_iter()
            .map(|off| module.base + off as umem)
            .collect())
    }

    /// Read a pointer using the application's pointer width.
    pub fn read_ptr(&mut self, addr: Address) -> Result<Address> {
        read_ptr(&mut self.inner, self.bitness, addr)
    }

    /// Follow a pointer chain: `[[base] + o1] + o2 ...`, returning the final address.
    pub fn resolve_pointer_chain(&mut self, base: Address, offsets: &[i64]) -> Result<Address> {
        let mut addr = base;
        for &off in offsets {
            addr = self.read_ptr(addr)?;
            if addr.is_null() {
                return Err(Error::Invalid("null pointer in chain".into()));
            }
            addr = Address::from((addr.to_umem() as i64).wrapping_add(off) as u64);
        }
        Ok(addr)
    }

    /// Read `len` bytes, failing on partial reads.
    pub fn read_bytes(&mut self, addr: Address, len: usize) -> Result<Vec<u8>> {
        read_exact(&mut self.inner, addr, len)
    }

    /// Write bytes, failing on partial writes.
    ///
    /// With the native backend this uses `process_vm_writev`, which cannot
    /// write to read-only pages; see [`crate::host::force_write`] for that.
    pub fn write_bytes(&mut self, addr: Address, data: &[u8]) -> Result<()> {
        self.inner
            .write_raw(addr, data)
            .map_err(|_| Error::Partial(addr.to_umem() as u64))
    }

    fn mapped_image_module(&self, base: Address, bits: Bitness) -> Option<ModuleInfo> {
        let img = self
            .detection
            .images
            .iter()
            .find(|i| i.base == base && i.bitness() == Some(bits))?;
        Some(ModuleInfo {
            address: img.base,
            parent_process: self.info.address,
            base: img.base,
            size: img.header.size_of_image as umem,
            name: img.name.as_str().into(),
            path: img.unix_path.as_str().into(),
            arch: bits.arch(),
        })
    }
}

impl<P: Process + MemoryView> Process for WineProcess<P> {
    fn state(&mut self) -> ProcessState {
        self.inner.state()
    }

    fn set_dtb(&mut self, dtb1: Address, dtb2: Address) -> memflow::error::Result<()> {
        self.inner.set_dtb(dtb1, dtb2)
    }

    fn module_address_list_callback(
        &mut self,
        target_arch: Option<&ArchitectureIdent>,
        mut callback: ModuleAddressCallback,
    ) -> memflow::error::Result<()> {
        let mut bitnesses = vec![self.bitness];
        if self.sys_bitness != self.bitness {
            bitnesses.push(self.sys_bitness);
        }
        for bits in bitnesses {
            if target_arch.is_some_and(|a| Bitness::from_arch(a) != Some(bits)) {
                continue;
            }
            let arch = bits.arch();
            let addrs = match self.loader(bits).and_then(|l| l.ldr) {
                Some(ldr) => walk_ldr_list(&mut self.inner, bits, ldr)?,
                // No loader data: fall back to file mapped PE images.
                None => self
                    .detection
                    .images
                    .iter()
                    .filter(|i| i.bitness() == Some(bits))
                    .map(|i| i.base)
                    .collect(),
            };
            for address in addrs {
                if !callback.call(ModuleAddressInfo { address, arch }) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn module_by_address(
        &mut self,
        address: Address,
        architecture: ArchitectureIdent,
    ) -> memflow::error::Result<ModuleInfo> {
        let bits = Bitness::from_arch(&architecture).ok_or(memflow::error::Error(
            ErrorOrigin::OsLayer,
            ErrorKind::InvalidArchitecture,
        ))?;
        if self.loader(bits).and_then(|l| l.ldr).is_some() {
            let e = LdrEntry::read(&mut self.inner, bits, address)?;
            Ok(e.to_module_info(self.info.address))
        } else {
            self.mapped_image_module(address, bits)
                .ok_or(memflow::error::Error(
                    ErrorOrigin::OsLayer,
                    ErrorKind::ModuleNotFound,
                ))
        }
    }

    fn primary_module_address(&mut self) -> memflow::error::Result<Address> {
        let bits = self.bitness;
        if let Some(ldr) = self.loader(bits).and_then(|l| l.ldr)
            && let Some(first) = walk_ldr_list(&mut self.inner, bits, ldr)?.first()
        {
            return Ok(*first);
        }
        self.detection
            .main_image()
            .map(|i| i.base)
            .ok_or(memflow::error::Error(
                ErrorOrigin::OsLayer,
                ErrorKind::ModuleNotFound,
            ))
    }

    /// Imports by name; `offset` is the RVA of the IAT slot holding the resolved address.
    fn module_import_list_callback(
        &mut self,
        info: &ModuleInfo,
        callback: ImportCallback,
    ) -> memflow::error::Result<()> {
        self.imports(info)?
            .into_iter()
            .filter_map(|i| {
                Some(ImportInfo {
                    name: i.name?.into(),
                    offset: i.iat_rva as umem,
                })
            })
            .feed_into(callback);
        Ok(())
    }

    /// Named exports; `offset` is the RVA of the symbol. Forwarders are skipped.
    fn module_export_list_callback(
        &mut self,
        info: &ModuleInfo,
        callback: ExportCallback,
    ) -> memflow::error::Result<()> {
        self.exports(info)?
            .into_iter()
            .filter(|e| e.forwarder.is_none())
            .filter_map(|e| {
                Some(ExportInfo {
                    name: e.name?.into(),
                    offset: e.rva as umem,
                })
            })
            .feed_into(callback);
        Ok(())
    }

    fn module_section_list_callback(
        &mut self,
        info: &ModuleInfo,
        callback: SectionCallback,
    ) -> memflow::error::Result<()> {
        let header = pe::read_headers(&mut self.inner, info.base)?;
        header
            .sections
            .into_iter()
            .map(|s| SectionInfo {
                name: s.name.into(),
                base: info.base + s.virtual_address as umem,
                size: s.virtual_size as umem,
            })
            .feed_into(callback);
        Ok(())
    }

    fn info(&self) -> &ProcessInfo {
        &self.info
    }

    fn mapped_mem_range(
        &mut self,
        gap_size: imem,
        start: Address,
        end: Address,
        out: MemoryRangeCallback,
    ) {
        self.inner.mapped_mem_range(gap_size, start, end, out)
    }
}

impl<P: MemoryView> MemoryView for WineProcess<P> {
    fn read_raw_iter(&mut self, data: ReadRawMemOps) -> memflow::error::Result<()> {
        self.inner.read_raw_iter(data)
    }

    fn write_raw_iter(&mut self, data: WriteRawMemOps) -> memflow::error::Result<()> {
        self.inner.write_raw_iter(data)
    }

    fn metadata(&self) -> MemoryViewMetadata {
        MemoryViewMetadata {
            arch_bits: self.bitness.bits(),
            ..self.inner.metadata()
        }
    }
}

/// The section of a module image containing `addr`, if any.
pub fn section_of(header: &pe::PeHeader, base: Address, addr: Address) -> Option<&pe::PeSection> {
    let rva = addr.to_umem().checked_sub(base.to_umem())? as u32;
    header
        .sections
        .iter()
        .find(|s| rva >= s.virtual_address && rva < s.virtual_address + s.virtual_size)
}
