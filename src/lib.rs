//! # memflow-proton
//!
//! Introspect Wine and Proton processes through [memflow].
//!
//! Wine runs Windows programs as ordinary Linux processes, but inside them it
//! maintains the same user-mode structures Windows does: a PEB, TEBs, the
//! loader's module list, process parameters and `KUSER_SHARED_DATA`. This
//! crate finds those structures from the outside and exposes the Windows view
//! of the process through memflow's [`Process`](memflow::os::Process) and
//! [`Os`](memflow::os::Os) traits, so the rest of the memflow ecosystem
//! (module lookup, export parsing, memory reads/writes, batching) works
//! unchanged.
//!
//! The crate is layered:
//!
//! * [`WineOs`] wraps any memflow OS that exposes Linux processes (by default
//!   memflow-native for the local machine) and lists only Wine applications.
//! * [`WineProcess`] wraps a Linux process: Windows module list from the
//!   loader, Windows names/paths, PEB, threads (TEBs), environment block, and
//!   `KUSER_SHARED_DATA`. Reads and writes go to the underlying process.
//! * [`WinePrefix`], [`registry`] and [`steam`] inspect the prefix on disk:
//!   drives, Windows ↔ Unix path translation, registry hives, Proton and
//!   Steam metadata.
//! * [`host`] (Linux only) reads `/proc` for the environment, Wine install,
//!   Linux threads and offers a forced write for read-only pages.
//!
//! ```no_run
//! use memflow::prelude::v1::*;
//! use memflow_proton::WineOs;
//!
//! # fn main() -> memflow_proton::Result<()> {
//! let mut os = WineOs::native()?;
//! for p in os.wine_processes()? {
//!     println!("{} {} {:?}", p.linux_info.pid, p.info.name, p.kind);
//! }
//!
//! let mut game = os.wine_process_by_name("game.exe")?;
//! let module = game.find_module("game.exe")?;
//! let health: u32 = game.read(module.base + 0x1234).data()?;
//! game.write(module.base + 0x1234, &(health + 100)).data()?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Permissions
//!
//! Reading another process' memory needs ptrace access: run as the same user
//! with `kernel.yama.ptrace_scope = 0`, be an ancestor of the target (e.g.
//! launch the game from your tool), or have `CAP_SYS_PTRACE`.
//!
//! [memflow]: https://github.com/memflow/memflow

// `umem` is `u128` with memflow's `128_bit_mem` feature, so `as u64` casts are not redundant there.
#![allow(clippy::unnecessary_cast)]

pub mod detect;
pub mod error;
pub mod mem;
pub mod os;
pub mod pe;
pub mod prefix;
pub mod process;
pub mod registry;
pub mod steam;
pub mod win;

#[cfg(target_os = "linux")]
pub mod host;

pub use detect::{MappedImage, WineDetection, WineProcessKind};
pub use error::{Error, Result};
pub use mem::Bitness;
pub use os::{WineOs, WineProcessSummary};
pub use prefix::WinePrefix;
pub use process::WineProcess;
pub use registry::{RegData, Registry};
pub use steam::SteamInstall;
pub use win::{KUserSharedData, LdrEntry, Peb, ProcessParameters, Teb};

#[cfg(all(feature = "native", target_os = "linux"))]
pub use memflow_native;

/// Commonly used items, plus memflow's prelude.
pub mod prelude {
    #[cfg(target_os = "linux")]
    pub use crate::host::{WineEnv, WineInstall};
    pub use crate::{
        Bitness, KUserSharedData, LdrEntry, Peb, ProcessParameters, RegData, Registry,
        SteamInstall, Teb, WineOs, WinePrefix, WineProcess, WineProcessKind,
    };
    pub use memflow::prelude::v1::*;
}

/// Compiles the README's code blocks as doctests so they stay in sync with the API.
#[cfg(all(doctest, feature = "native", target_os = "linux"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
