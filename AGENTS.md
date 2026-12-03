# AGENTS.md

This file provides guidance to coding agents working with code in this repository.

## What this is

A Rust library (edition 2024) on top of memflow 0.2 that gives a **Windows-level view of Wine/Proton processes** running on Linux, plus introspection of the surrounding environment: prefix, registry, Steam/Proton installs and `/proc`. It plugs into memflow's own `Os`/`Process`/`MemoryView` traits, so memflow tooling works unchanged on top of it.

## Commands

```sh
cargo build
cargo test                                   # unit tests + doctest (no Wine needed)
cargo test registry::                        # tests in one module
cargo test --lib pe::tests::exports_and_imports   # a single unit test
cargo clippy --all-targets                   # kept at 0 warnings
cargo build --no-default-features            # must keep compiling without memflow-native
cargo doc --no-deps

cargo run --example wine_ps                  # list Wine processes + sessions
cargo run --example wine_inspect -- <pid|exe>   # dump one process (read-only)

# Live tests: modify the target's memory (then restore it). They are #[ignore]d and need a real Wine process.
MEMFLOW_PROTON_TEST_PID=<pid> cargo test --test live -- --ignored
MEMFLOW_PROTON_TEST_PID=<pid> cargo test --test live -- --ignored windows_view
```

Point live tests at a disposable target such as `wine ping -n 100000 127.0.0.1`. Changes to discovery, layouts or PE parsing should be verified live against all three process layouts. Proton ships each one:
- 64-bit: `files/bin/wine64`
- classic 32-bit Linux process: `files/bin/wine`
- new WoW64: `files/bin-wow64/wine`

When cleaning up targets, kill them by pid. `pkill -f` with a pattern that also appears in your own command line kills your shell.

## Architecture

The layers stack like this:
- `os.rs` (`WineOs<O>`) wraps any memflow `Os` that exposes Linux processes. memflow-native is the default, behind the `native` feature.
- It filters the processes through `detect.rs` and wraps each one in `process.rs` (`WineProcess<P>`).
- `WineProcess` implements `Process` and `MemoryView` with Windows semantics.

`host.rs` is Linux-only and is the only module that touches `/proc` or ptrace. `prefix.rs`, `registry.rs` and `steam.rs` are pure filesystem parsers and need no running process.

### How a process's Windows view is discovered

The flow spans `detect.rs`, `win/mod.rs` and `process.rs`:

1. **Detection (`detect.rs`).** The process's memory mappings are checked for Wine files:
   - Mapping Wine's `ntdll.so` or a PE `ntdll.dll` means it is a Wine app; mapping `wineserver` means it is a server.
   - Every mapped PE image's headers are read, and ntdll's bitness decides the layout. A 32-bit ntdll means x86 app code; both a 32-bit and a 64-bit ntdll mean WoW64.
2. **Loader data.** `PEB_LDR_DATA` is a static inside PE `ntdll.dll`. `find_ldr_in_ntdll` scans ntdll's writable sections and validates candidates by walking the list.
3. **PEB and TEBs.** `scan_peb_and_tebs` does one top-down, batched scan of the writable pages below 4 GiB:
   - The PEB is the page whose `Ldr` matches.
   - TEBs are pages with `NtTib.Self == page` and `Peb == peb`.
   - If nothing is found below 4 GiB, it rescans the whole address space.
4. **Loaders.** `WineProcess` holds a `Vec<Loader>`, one per bitness: WoW64 processes have both a 32-bit and a 64-bit PEB/ldr. `module_list` walks them all.
5. **Fallback.** If no ldr is found, modules come from the mapped PE images instead.

### Things that are easy to get wrong

- **Struct offsets live only in `src/win/layout.rs`** (`LAYOUT64`/`LAYOUT32`), selected by `layout(bits)`. Any new PEB/TEB/LDR/params field needs both offsets. Never hardcode offsets elsewhere.
  - `KUSER_SHARED_DATA` (`win/kuser.rs`) is the exception: it is identical in both bitnesses and sits at 0x7ffe0000.
- **PE parsing is our own (`pe.rs`).** It reads images as they are mapped in memory. memflow's goblin-based helpers returned 0 imports and wrong section sizes on Wine images. `Process::module_import_list`, `module_export_list` and `module_section_list` route through `pe.rs`.
- **Don't use `mapped_mem_range` from memflow-native.** It clips range ends incorrectly. Use `mapped_mem_vec(-1)` and filter yourself.
- **`ProcessParameters` can be non-normalized**, i.e. holding offsets instead of pointers. `win/mod.rs` handles both cases.
- **Writes.** `write_bytes` / `MemoryView` writes go through `process_vm_writev`, which respects page protection, so writing to `.text` fails by design. `host::force_write` writes through `/proc/<pid>/mem` instead:
  - On kernels with `CONFIG_PROC_MEM_FORCE_PTRACE` it falls back to `PTRACE_SEIZE` + `PTRACE_INTERRUPT`, writes, then detaches.
  - It therefore fails if a debugger is already attached.
- **Sessions are keyed by prefix + mount namespace (`host::sessions`).** Containers with a private `/tmp`, such as the Steam Linux Runtime or `steam-run`, each get their own wineserver even when they share a prefix.
- **Container paths.** Paths that exist only inside a container resolve via `/proc/<pid>/root` (`host::resolve_path`).
- **Windows info replaces Linux info.** `ProcessInfo` name, path and command line are rewritten to the Windows values (`windowsify_info`, `update_info`). The original Linux info stays available via `linux_info()`.
- **Address types.** `umem` may be `u128` under memflow's `128_bit_mem` feature. Hence the crate-wide `#![allow(clippy::unnecessary_cast)]`, and pointer math should go through the helpers in `mem.rs`.
- **Errors.** `error.rs` converts both ways with memflow's `Error`, because the trait impls must return memflow errors. A partial read is an error (`mem::read_exact`).

## Reference material

- memflow sources: https://github.com/memflow.
- The Wine text registry format and the Valve VDF/ACF formats are implemented from scratch in `registry.rs` and `steam.rs`. Their unit tests document the edge cases handled: escapes, `hex(N):`, line continuations, `#link` keys, and `HKU\<SID>` mapping to `user.reg`.
