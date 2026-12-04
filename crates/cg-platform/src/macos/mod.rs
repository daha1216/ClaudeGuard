//! Native macOS platform implementation (`cg-platform/src/macos`).
//!
//! Physically isolated from Windows `*_win.rs` modules to keep upstream merges conflict-free.

pub mod access;
pub mod crypto;
pub mod driver;
pub mod env;
pub mod firewall_pf;
pub mod leak_shield;
pub mod netwatch;
pub mod notify;
pub mod path_guard;
pub mod process;
pub mod vault;

pub use driver::MacosPlatformDriver;
