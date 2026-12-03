# memflow-proton

Introspect Wine and Proton processes, and the environment they run in, through
[memflow](https://github.com/memflow/memflow).

Wine runs Windows programs as ordinary Linux processes, but inside them it keeps
the same user-mode structures Windows does: a PEB, TEBs, the loader's module
list, process parameters and `KUSER_SHARED_DATA`. This crate finds those
structures from the outside and exposes the Windows view of a process through
memflow's `Os` and `Process` traits. Module lookup, exports, batched
reads and writes, and the rest of memflow work unchanged. On top of that it reads
everything around the process: the Wine prefix and registry, Proton and Steam
metadata, and the Linux host side via `/proc`.

## Features

| Layer | Type | Gives you |
|---|---|---|
| OS | `WineOs<O>` | Wraps any memflow OS that exposes Linux processes (memflow-native by default). Lists only Wine applications; `wine_processes()` adds wineservers. |
| Process | `WineProcess<P>` | Windows module list from `PEB_LDR_DATA` (x86, x64 and WoW64), Windows names and paths, PEB, process parameters, Windows environment block, threads (TEBs with Windows PID/TID and stacks), `KUSER_SHARED_DATA`, PE imports/exports/sections, pattern scans, pointer chains, read/write. |
| Prefix | `WinePrefix`, `Registry` | Drives (`dosdevices`), Windows ↔ Unix path translation, `system.reg`/`user.reg` parsing, Windows version, DLL overrides, installed programs, Proton `compatdata` metadata. |
| Steam | `SteamInstall` | Libraries, Proton installs, per-game prefixes, app manifests, compat tool mapping. |
| Host (Linux) | `host::*` | `/proc` environment (`WINEPREFIX`, `SteamAppId`, `PROTON_*`, `WINEDLLOVERRIDES`), Wine install and version, Linux thread names, Wine sessions (wineserver + clients), `force_write` for read-only pages. |

Tested against Proton 10.0 in all three process layouts: 64-bit, classic
32-bit, and the new WoW64 mode (`files/bin-wow64`).

## Installation

The crate is not on crates.io yet. Depend on it by git or path:

```toml
[dependencies]
memflow = "0.2.4"
memflow-proton = { git = "<repository url>" }
# or: memflow-proton = { path = "../memflow-proton" }
```

Cargo features:

- `native` (default): the local Linux backend (memflow-native) and
  `WineOs::native()`. Disable it to wrap your own memflow OS, for example one
  running on a VM or a memory dump:
  `memflow-proton = { ..., default-features = false }`.

The `/proc`-based `host` module is available on Linux regardless of features.

## Usage

```rust,no_run
use memflow::prelude::v1::*;
use memflow_proton::{WineOs, host::WineEnv};

fn main() -> memflow_proton::Result<()> {
    let mut os = WineOs::native()?;
    let mut game = os.wine_process_by_name("game.exe")?;

    // Windows view of the process.
    let params = game.process_parameters()?;
    println!("{} pid {:?} cwd {}", params.image_path, game.windows_pid(), params.current_directory);

    for m in game.module_list()? {
        println!("{:#x} {} {}", m.base, m.name, m.path); // C:\windows\system32\kernel32.dll
    }

    // Read/write memory like any memflow process.
    let module = game.find_module("game.exe")?;
    let hp: u32 = game.read(module.base + 0x1234).data()?;
    game.write(module.base + 0x1234, &(hp + 100)).data()?;
    let player = game.resolve_pointer_chain(module.base + 0x5000, &[0x10, 0x48])?;
    let hits = game.scan_module(&module, "48 8B 05 ?? ?? ?? ?? 48 85 C0")?;
    println!("player at {player:#x}, {} pattern hits", hits.len());

    // The environment around it.
    let env = WineEnv::from_pid(game.linux_info().pid)?;
    let prefix = env.prefix()?;
    println!("app {:?}, {:?}", env.steam_app_id(), prefix.windows_version()?);
    println!("{:?}", prefix.to_unix_path(game.info().path.as_ref()));
    Ok(())
}
```

### Examples

```sh
cargo run --example wine_ps                    # Wine processes and sessions on this machine
cargo run --example wine_inspect -- <pid|exe>  # everything about one process (read-only)
```

## How it works

1. **Detection.** A process is a Wine application if it maps Wine's `ntdll.so`
   or a PE `ntdll.dll`, and a wineserver if it maps `wineserver`. The mapped
   PE images also give the bitness: a 32-bit `ntdll.dll` means 32-bit code,
   and having both means WoW64.
2. **Loader data.** Wine keeps `PEB_LDR_DATA` as a static inside the PE
   `ntdll.dll`, so the crate scans ntdll's writable sections for it and
   validates the list.
3. **PEB and TEBs.** Wine allocates them page-aligned below 4 GiB. One
   top-down scan of the writable pages there finds the page whose `Ldr`
   matches (the PEB) and every page whose `NtTib.Self` points to itself and
   whose `Peb` matches (the TEBs). If the PEB isn't below 4 GiB, the whole
   address space is scanned.
4. **Fallback.** If no loader data is found, modules come from file-mapped PE
   images instead.

PE headers, exports and imports are parsed from the in-memory images by the
crate itself.

## Permissions and caveats

- Reading another process needs ptrace access. Wine calls
  `PR_SET_PTRACER_ANY`, so with the default Yama setting (`ptrace_scope=1`) a
  same-user tool can read it. Other setups need `ptrace_scope=0` or
  `CAP_SYS_PTRACE`.
- memflow-native writes with `process_vm_writev`, which respects page
  protections. `host::force_write` patches read-only pages through
  `/proc/<pid>/mem`. On kernels built with `CONFIG_PROC_MEM_FORCE_PTRACE` it
  briefly ptrace-attaches and stops the target to do so, so it fails if a
  debugger is already attached.
- Opening a process scans its writable memory below 4 GiB once. 32-bit games
  with large heaps take longer than small processes.
- Registry files on disk are flushed by the wineserver periodically, so they
  can lag a few seconds behind the live registry.
- Containers with a private `/tmp` (Steam Linux Runtime, `steam-run`) get
  their own wineserver. Sessions are therefore keyed by prefix *and* mount
  namespace. Paths only visible inside a container are resolved via
  `/proc/<pid>/root`.

## Development

```sh
cargo test                     # unit tests (parsers, layouts, PE, paths) and doctests, including this README
cargo clippy --all-targets
MEMFLOW_PROTON_TEST_PID=<pid> cargo test --test live -- --ignored
```

The live tests modify the target's memory and restore it afterwards. Point
them at a disposable process such as `wine ping -n 100000 127.0.0.1`, ideally
once per layout (`files/bin/wine64`, `files/bin/wine`, `files/bin-wow64/wine`
in a Proton install).

See [AGENTS.md](AGENTS.md) for an architecture overview aimed at contributors
and coding agents.

## License

Licensed under the [MIT License](LICENSE), the same license as
[memflow](https://github.com/memflow/memflow).
