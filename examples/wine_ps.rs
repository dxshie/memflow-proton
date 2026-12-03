//! List Wine/Proton processes on this machine, grouped by prefix.
//!
//! cargo run --example wine_ps

use memflow_proton::host::{self, WineEnv};
use memflow_proton::{WineOs, WineProcessKind};

fn main() -> memflow_proton::Result<()> {
    env_logger::init();
    let mut os = WineOs::native()?;

    println!(
        "{:>8}  {:<8} {:<4} {:<28} PREFIX",
        "PID", "KIND", "ARCH", "NAME"
    );
    for p in os.wine_processes()? {
        let env = WineEnv::from_pid(p.linux_info.pid).ok();
        let prefix = env
            .as_ref()
            .and_then(|e| e.prefix_path())
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let kind = match p.kind {
            WineProcessKind::Application => "app",
            WineProcessKind::Server => "server",
        };
        let arch = p.bitness.map(|b| b.to_string()).unwrap_or_default();
        let name = match p.kind {
            WineProcessKind::Application => p.info.name.to_string(),
            WineProcessKind::Server => "wineserver".to_string(),
        };
        println!(
            "{:>8}  {:<8} {:<4} {:<28} {}",
            p.linux_info.pid, kind, arch, name, prefix
        );
    }

    println!();
    for s in host::sessions(&mut os)? {
        println!(
            "session {} [{}]",
            s.prefix.display(),
            s.mount_namespace.as_deref().unwrap_or("?")
        );
        if let Some(id) = s.steam_app_id {
            println!("  steam app id: {id}");
        }
        println!(
            "  wineserver: {}",
            s.server_pid.map_or("-".into(), |p| p.to_string())
        );
        for (pid, name) in &s.processes {
            println!("  {pid:>8} {name}");
        }
    }
    Ok(())
}
