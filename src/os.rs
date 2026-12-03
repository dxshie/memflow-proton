//! [`WineOs`]: a memflow OS layer exposing only the Wine processes of a host.

use memflow::prelude::v1::*;

use crate::detect::{self, WineDetection, WineProcessKind};
use crate::error::{Error, Result};
use crate::mem::Bitness;
use crate::process::WineProcess;

/// Summary of one Wine related process (application or wineserver).
#[derive(Debug, Clone)]
pub struct WineProcessSummary {
    /// Process info with Windows names (cheap: derived from mappings and argv).
    pub info: ProcessInfo,
    /// Process info as reported by the inner OS layer.
    pub linux_info: ProcessInfo,
    pub kind: WineProcessKind,
    /// Bitness of the Windows code (`None` for wineservers).
    pub bitness: Option<Bitness>,
    pub detection: WineDetection,
}

/// A memflow [`Os`] that wraps a host OS layer and only lists Wine applications.
///
/// Processes returned by it are [`WineProcess`]es, so module lists, names and
/// paths are the Windows view. Kernel module queries are passed through to
/// the inner OS (they describe the host kernel).
#[derive(Clone)]
pub struct WineOs<O> {
    inner: O,
    prefilter: bool,
}

#[cfg(all(feature = "native", target_os = "linux"))]
impl WineOs<memflow_native::NativeOs> {
    /// Wine processes of the local machine, via memflow-native.
    pub fn native() -> Result<Self> {
        let os = memflow_native::NativeOs::new(&OsArgs::default())?;
        Ok(WineOs::new(os))
    }
}

impl<O: Os> WineOs<O> {
    pub fn new(inner: O) -> Self {
        WineOs {
            inner,
            prefilter: true,
        }
    }

    /// Enable/disable the metadata pre-filter (on by default).
    ///
    /// With the pre-filter on, only processes whose name/path looks like Wine
    /// (Windows path, `*.exe`, `wine*`) have their mappings inspected. Turn it
    /// off when the inner OS reports unusual process names.
    pub fn with_prefilter(mut self, on: bool) -> Self {
        self.prefilter = on;
        self
    }

    pub fn inner(&self) -> &O {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut O {
        &mut self.inner
    }

    pub fn into_inner(self) -> O {
        self.inner
    }

    /// Process infos of the inner OS, skipping processes that vanish mid-listing.
    fn inner_infos(&mut self) -> memflow::error::Result<Vec<ProcessInfo>> {
        let addrs = self.inner.process_address_list()?;
        Ok(addrs
            .into_iter()
            .filter_map(|a| self.inner.process_info_by_address(a).ok())
            .collect())
    }

    fn classify(&mut self, info: &ProcessInfo) -> Option<WineDetection> {
        if self.prefilter && !detect::looks_like_wine(info) {
            return None;
        }
        let mut proc = self.inner.process_by_info(info.clone()).ok()?;
        detect::detect(&mut proc)
    }

    fn summarize(&mut self, linux_info: ProcessInfo) -> Option<WineProcessSummary> {
        let detection = self.classify(&linux_info)?;
        let bitness = match detection.kind {
            WineProcessKind::Application => detection.app_bitness(),
            WineProcessKind::Server => None,
        };
        let info = windowsify_info(&linux_info, &detection);
        Some(WineProcessSummary {
            info,
            linux_info,
            kind: detection.kind,
            bitness,
            detection,
        })
    }

    /// All Wine related processes, including wineservers.
    pub fn wine_processes(&mut self) -> Result<Vec<WineProcessSummary>> {
        let infos = self.inner_infos()?;
        Ok(infos
            .into_iter()
            .filter_map(|i| self.summarize(i))
            .collect())
    }

    /// Wrap a process of the inner OS by pid, without listing everything.
    pub fn wine_process_by_pid(&mut self, pid: Pid) -> Result<WineProcess<O::ProcessType<'_>>> {
        let info = self.inner.process_info_by_pid(pid)?;
        let proc = self.inner.process_by_info(info)?;
        WineProcess::new(proc)
    }

    /// Find a Wine application by (Windows) executable name, ignoring case.
    pub fn wine_process_by_name(&mut self, name: &str) -> Result<WineProcess<O::ProcessType<'_>>> {
        let found = self
            .wine_processes()?
            .into_iter()
            .find(|s| {
                s.kind == WineProcessKind::Application
                    && s.info.name.as_ref().eq_ignore_ascii_case(name)
            })
            .ok_or_else(|| Error::NotFound(format!("wine process {name}")))?;
        let proc = self.inner.process_by_info(found.linux_info)?;
        WineProcess::new(proc)
    }

    fn app_info(&mut self, linux_info: ProcessInfo) -> memflow::error::Result<ProcessInfo> {
        match self.summarize(linux_info) {
            Some(s) if s.kind == WineProcessKind::Application => Ok(s.info),
            _ => Err(memflow::error::Error(
                ErrorOrigin::OsLayer,
                ErrorKind::ProcessNotFound,
            )),
        }
    }
}

/// Derive a Windows flavoured [`ProcessInfo`] without touching the PEB.
fn windowsify_info(linux: &ProcessInfo, det: &WineDetection) -> ProcessInfo {
    let mut info = linux.clone();
    if let Some(bits) = det.app_bitness() {
        info.proc_arch = bits.arch();
    }
    if let Some(bits) = det.sys_bitness() {
        info.sys_arch = bits.arch();
    }
    if det.kind == WineProcessKind::Application {
        let path = linux.path.as_ref();
        if detect::is_windows_path(path) {
            info.name = detect::path_file_name(path).into();
        } else if let Some(main) = det.main_image() {
            info.name = main.name.as_str().into();
        }
    }
    info
}

impl<O: Os> Os for WineOs<O> {
    type ProcessType<'a>
        = WineProcess<O::ProcessType<'a>>
    where
        Self: 'a;
    type IntoProcessType = WineProcess<O::IntoProcessType>;

    fn process_address_list_callback(
        &mut self,
        mut callback: AddressCallback,
    ) -> memflow::error::Result<()> {
        let infos = self.inner_infos()?;
        for info in infos {
            let address = info.address;
            if matches!(self.summarize(info), Some(s) if s.kind == WineProcessKind::Application)
                && !callback.call(address)
            {
                break;
            }
        }
        Ok(())
    }

    fn process_info_list_callback(
        &mut self,
        mut callback: ProcessInfoCallback,
    ) -> memflow::error::Result<()> {
        // Unlike the default, keep going when a process vanished mid-iteration.
        let infos = self.inner_infos()?;
        for info in infos {
            if let Some(s) = self.summarize(info)
                && s.kind == WineProcessKind::Application
                && !callback.call(s.info)
            {
                break;
            }
        }
        Ok(())
    }

    fn process_info_by_address(&mut self, address: Address) -> memflow::error::Result<ProcessInfo> {
        let linux = self.inner.process_info_by_address(address)?;
        self.app_info(linux)
    }

    fn process_info_by_pid(&mut self, pid: Pid) -> memflow::error::Result<ProcessInfo> {
        let linux = self.inner.process_info_by_pid(pid)?;
        self.app_info(linux)
    }

    fn process_by_info(
        &mut self,
        info: ProcessInfo,
    ) -> memflow::error::Result<Self::ProcessType<'_>> {
        let linux = self.inner.process_info_by_address(info.address)?;
        let proc = self.inner.process_by_info(linux)?;
        Ok(WineProcess::new(proc)?)
    }

    fn into_process_by_info(
        mut self,
        info: ProcessInfo,
    ) -> memflow::error::Result<Self::IntoProcessType> {
        let linux = self.inner.process_info_by_address(info.address)?;
        let proc = self.inner.into_process_by_info(linux)?;
        Ok(WineProcess::new(proc)?)
    }

    fn module_address_list_callback(
        &mut self,
        callback: AddressCallback,
    ) -> memflow::error::Result<()> {
        self.inner.module_address_list_callback(callback)
    }

    fn module_by_address(&mut self, address: Address) -> memflow::error::Result<ModuleInfo> {
        self.inner.module_by_address(address)
    }

    fn primary_module_address(&mut self) -> memflow::error::Result<Address> {
        self.inner.primary_module_address()
    }

    fn module_import_list_callback(
        &mut self,
        info: &ModuleInfo,
        callback: ImportCallback,
    ) -> memflow::error::Result<()> {
        self.inner.module_import_list_callback(info, callback)
    }

    fn module_export_list_callback(
        &mut self,
        info: &ModuleInfo,
        callback: ExportCallback,
    ) -> memflow::error::Result<()> {
        self.inner.module_export_list_callback(info, callback)
    }

    fn module_section_list_callback(
        &mut self,
        info: &ModuleInfo,
        callback: SectionCallback,
    ) -> memflow::error::Result<()> {
        self.inner.module_section_list_callback(info, callback)
    }

    fn info(&self) -> &OsInfo {
        self.inner.info()
    }
}
