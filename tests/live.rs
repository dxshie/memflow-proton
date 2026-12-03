//! Tests against a live Wine process.
//!
//! These modify the target's memory (and restore it), so they only run when
//! pointed at a disposable process explicitly:
//!
//! ```sh
//! # e.g. a long running `wine ping -n 100000 127.0.0.1`
//! MEMFLOW_PROTON_TEST_PID=<pid> cargo test --test live -- --ignored
//! ```

#![cfg(all(feature = "native", target_os = "linux"))]

use memflow::prelude::v1::*;
use memflow_proton::host::{self, WineEnv};
use memflow_proton::{Bitness, WineOs};

fn test_pid() -> Option<u32> {
    match std::env::var("MEMFLOW_PROTON_TEST_PID") {
        Ok(v) => Some(v.parse().expect("MEMFLOW_PROTON_TEST_PID must be a pid")),
        Err(_) => {
            eprintln!("MEMFLOW_PROTON_TEST_PID not set, skipping");
            None
        }
    }
}

#[test]
#[ignore = "needs MEMFLOW_PROTON_TEST_PID"]
fn os_lists_target() {
    let Some(pid) = test_pid() else { return };
    let mut os = WineOs::native().unwrap();
    let info = os.process_info_by_pid(pid).unwrap();
    assert_eq!(info.pid, pid);
    assert!(os.process_info_list().unwrap().iter().any(|p| p.pid == pid));
    // Through the generic memflow Os trait.
    let mut proc = os.process_by_info(info).unwrap();
    assert!(!proc.module_list().unwrap().is_empty());
}

#[test]
#[ignore = "needs MEMFLOW_PROTON_TEST_PID"]
fn windows_view() {
    let Some(pid) = test_pid() else { return };
    let mut os = WineOs::native().unwrap();
    let mut proc = os.wine_process_by_pid(pid).unwrap();

    let peb = proc.peb().unwrap();
    let primary = proc.primary_module().unwrap();
    assert_eq!(peb.image_base, primary.base);
    assert!(primary.name.as_ref().to_ascii_lowercase().ends_with(".exe"));

    let modules = proc.module_list().unwrap();
    for name in ["ntdll.dll", "kernel32.dll", "kernelbase.dll"] {
        assert!(
            modules
                .iter()
                .any(|m| m.name.as_ref().eq_ignore_ascii_case(name)),
            "{name} missing"
        );
    }
    // Every loader entry is a PE image with the bitness the loader claims.
    let bits = proc.bitness();
    for m in modules
        .iter()
        .filter(|m| Bitness::from_arch(&m.arch) == Some(bits))
    {
        let h = proc.pe_header(m).unwrap();
        assert_eq!(h.bitness(), Some(bits), "{}", m.name);
        assert_eq!(h.size_of_image as umem, m.size, "{}", m.name);
    }

    let params = proc.process_parameters().unwrap();
    assert_eq!(params.image_path, proc.info().path.as_ref());
    assert!(params.env("WINDIR").is_some());

    let k = proc.kuser_shared_data().unwrap();
    assert!(k.nt_major_version >= 5);
    assert!(k.nt_system_root.to_ascii_lowercase().ends_with("windows"));

    let threads = proc.threads().unwrap();
    assert!(!threads.is_empty());
    let wpid = proc.windows_pid().unwrap();
    for t in &threads {
        assert_eq!(t.peb, peb.address);
        assert_eq!(t.process_id, wpid);
        assert!(t.stack_limit < t.stack_base);
    }

    let gtc = proc.export_address("kernel32.dll", "GetTickCount").unwrap();
    let k32 = proc.find_module("KERNEL32.DLL").unwrap();
    assert!(gtc > k32.base && gtc < k32.base + k32.size);

    let imports = proc.imports(&primary).unwrap();
    assert!(!imports.is_empty());
    // Resolved IAT slots point into loaded modules.
    let first = &imports[0];
    let resolved = proc.read_ptr(primary.base + first.iat_rva as umem).unwrap();
    assert!(
        modules
            .iter()
            .any(|m| resolved >= m.base && resolved < m.base + m.size),
        "IAT entry {}!{:?} -> {resolved:x} not inside a module",
        first.module,
        first.name
    );

    let hits = proc.scan_module(&primary, "4D 5A ?? 00").unwrap();
    assert_eq!(hits.first(), Some(&primary.base));
}

#[test]
#[ignore = "needs MEMFLOW_PROTON_TEST_PID"]
fn read_write_roundtrip() {
    let Some(pid) = test_pid() else { return };
    let mut os = WineOs::native().unwrap();
    let mut proc = os.wine_process_by_pid(pid).unwrap();

    // Toggle PEB.BeingDebugged and restore it.
    let peb = proc.peb().unwrap();
    let addr = peb.being_debugged_address();
    let orig: u8 = proc.read(addr).data().unwrap();
    proc.write(addr, &(orig ^ 1)).data().unwrap();
    assert_eq!(proc.peb().unwrap().being_debugged, orig == 0);
    proc.write(addr, &orig).data().unwrap();
    assert_eq!(proc.read::<u8>(addr).data().unwrap(), orig);

    // Code pages are read-only: process_vm_writev fails, /proc/pid/mem works.
    let primary = proc.primary_module().unwrap();
    let text = proc
        .module_section_list(&primary)
        .unwrap()
        .into_iter()
        .find(|s| s.name.as_ref() == ".text")
        .unwrap();
    let bytes = proc.read_bytes(text.base, 16).unwrap();
    assert!(proc.write_bytes(text.base, &bytes).is_err());
    host::force_write(pid, text.base.to_umem(), &bytes).unwrap();
    assert_eq!(proc.read_bytes(text.base, 16).unwrap(), bytes);
}

#[test]
#[ignore = "needs MEMFLOW_PROTON_TEST_PID"]
fn host_environment() {
    let Some(pid) = test_pid() else { return };
    let env = WineEnv::from_pid(pid).unwrap();
    let prefix = env.prefix().unwrap();
    assert!(prefix.drive_c().is_dir());
    assert!(prefix.registry().unwrap().machine.len() > 100);
    let install = env.wine_install().unwrap();
    assert!(install.version.unwrap().starts_with("wine-"));

    let mut os = WineOs::native().unwrap();
    let mut proc = os.wine_process_by_pid(pid).unwrap();
    let path = proc.info().path.to_string();
    let unix = prefix.to_unix_path(&path).unwrap();
    assert!(unix.exists(), "{} -> {}", path, unix.display());
    assert!(
        host::linux_threads(pid)
            .unwrap()
            .iter()
            .any(|t| t.tid == pid)
    );
    let _ = proc.threads().unwrap();
}
