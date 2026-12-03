//! Dump everything memflow-proton knows about one Wine process.
//!
//! cargo run --example wine_inspect -- <pid | exe name>

use memflow::prelude::v1::*;
use memflow_proton::host::{self, WineEnv};
use memflow_proton::{Bitness, WineOs};

fn main() -> memflow_proton::Result<()> {
    env_logger::init();
    let target = std::env::args()
        .nth(1)
        .expect("usage: wine_inspect <pid | exe name>");

    let mut os = WineOs::native()?;
    let mut proc = match target.parse::<u32>() {
        Ok(pid) => os.wine_process_by_pid(pid)?,
        Err(_) => os.wine_process_by_name(&target)?,
    };
    let pid = proc.linux_info().pid;

    let info = proc.info().clone();
    println!("== process");
    println!("linux pid     {pid}");
    println!("windows pid   {:?}", proc.windows_pid());
    println!("name          {}", info.name);
    println!("path          {}", info.path);
    println!("command line  {}", info.command_line);
    println!(
        "arch          {} code in a {} process{}",
        proc.bitness(),
        proc.sys_bitness(),
        if proc.is_wow64() { " (wow64)" } else { "" }
    );

    println!("\n== PEB");
    match proc.peb() {
        Ok(peb) => {
            println!("address       {:#x}", peb.address);
            println!("image base    {:#x}", peb.image_base);
            println!("ldr           {:#x}", peb.ldr);
            println!("heap          {:#x}", peb.process_heap);
            println!("debugged      {}", peb.being_debugged);
            println!("cpus          {}", peb.number_of_processors);
            println!(
                "os version    {}.{} build {} (as reported to the app)",
                peb.os_major, peb.os_minor, peb.os_build
            );
        }
        Err(e) => println!("unavailable: {e}"),
    }
    if proc.is_wow64()
        && let Ok(peb64) = proc.peb_for(Bitness::X64)
    {
        println!("PEB64         {:#x}", peb64.address);
    }

    if let Ok(params) = proc.process_parameters() {
        println!("\n== process parameters");
        println!("cwd           {}", params.current_directory);
        println!("image         {}", params.image_path);
        println!("window title  {}", params.window_title);
        println!("environment   {} vars", params.environment.len());
        for key in ["PATH", "WINEPREFIX", "SteamAppId", "USERNAME", "WINDIR"] {
            if let Some(v) = params.env(key) {
                println!("  {key}={v}");
            }
        }
    }

    println!("\n== KUSER_SHARED_DATA");
    match proc.kuser_shared_data() {
        Ok(k) => {
            println!(
                "nt version    {}.{} build {}",
                k.nt_major_version, k.nt_minor_version, k.nt_build_number
            );
            println!("system root   {}", k.nt_system_root);
            println!("product type  {}", k.nt_product_type);
            println!("processors    {}", k.active_processor_count);
            println!("phys memory   {} MiB", k.physical_memory_bytes() >> 20);
            println!("uptime        {} s", k.tick_count_ms() / 1000);
            println!("system time   {:?} (unix)", k.system_time_unix());
            println!("qpc frequency {}", k.qpc_frequency);
        }
        Err(e) => println!("unavailable: {e}"),
    }

    println!("\n== threads");
    match proc.threads() {
        Ok(threads) => {
            for t in threads {
                println!(
                    "tid {:>5}  teb {:#x}  stack {:#x}-{:#x}  last error {}",
                    t.thread_id, t.address, t.stack_limit, t.stack_base, t.last_error
                );
            }
        }
        Err(e) => println!("unavailable: {e}"),
    }
    if let Ok(threads) = host::linux_threads(pid) {
        let names: Vec<_> = threads
            .iter()
            .map(|t| format!("{}:{}", t.tid, t.name))
            .collect();
        println!("linux threads {}", names.join(", "));
    }

    println!("\n== modules");
    let modules = proc.module_list()?;
    for m in &modules {
        let unix = proc.unix_path_of(m.base).unwrap_or("-");
        println!(
            "{:#014x} {:>8x} {:<4} {:<24} {}  [{}]",
            m.base,
            m.size,
            Bitness::from_arch(&m.arch)
                .map(|b| b.to_string())
                .unwrap_or_default(),
            m.name,
            m.path,
            unix
        );
    }

    let primary = proc.primary_module()?;
    println!("\n== primary module {}", primary.name);
    for s in proc.module_section_list(&primary)? {
        println!("section {:<8} {:#x} {:#x}", s.name, s.base, s.size);
    }
    let imports = proc.module_import_list(&primary)?;
    println!(
        "{} imports, e.g. {:?}",
        imports.len(),
        imports.first().map(|i| i.name.to_string())
    );

    for (module, export) in [
        ("kernel32.dll", "GetTickCount"),
        ("ntdll.dll", "NtQueryInformationProcess"),
    ] {
        match proc.export_address(module, export) {
            Ok(a) => println!("{module}!{export} = {a:#x}"),
            Err(e) => println!("{module}!{export}: {e}"),
        }
    }

    println!("\n== memory");
    let dos: [u8; 2] = proc.read(primary.base).data()?;
    println!(
        "read  {:#x}: {:?}",
        primary.base,
        std::str::from_utf8(&dos).unwrap_or("?")
    );

    println!("\n== host environment");
    match WineEnv::from_pid(pid) {
        Ok(env) => {
            println!("exe           {:?}", env.exe);
            println!("prefix        {:?}", env.prefix_path());
            println!("steam app id  {:?}", env.steam_app_id());
            if let Some(w) = env.wine_install() {
                println!("wine root     {}", w.root.display());
                println!("wine version  {:?}", w.version);
                if let Some(p) = w.proton {
                    println!("proton        {} ({:?})", p.name, p.version);
                }
            }
            for (k, v) in env.tuning_vars() {
                println!("  {k}={v}");
            }
            if let Ok(pfx) = env.prefix() {
                println!("\n== prefix {}", pfx.root().display());
                println!("arch          {:?}", pfx.arch());
                for d in pfx.drives() {
                    println!("drive {}:      {}", d.letter, d.resolved.display());
                }
                if let Ok(v) = pfx.windows_version() {
                    println!(
                        "windows       {:?} build {:?}",
                        v.product_name, v.current_build
                    );
                }
                if let Some(p) = pfx.proton() {
                    println!("proton prefix {:?} (app {:?})", p.version, p.app_id);
                }
                println!(
                    "{} -> {:?}",
                    info.path,
                    pfx.to_unix_path(info.path.as_ref())
                );
            }
        }
        Err(e) => println!("unavailable: {e}"),
    }
    Ok(())
}
