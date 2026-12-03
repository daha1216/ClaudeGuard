//! Native macOS platform implementation (`cg-platform/src/macos`).
//!
//! Physically isolated from Windows `*_win.rs` modules to keep upstream merges conflict-free.

pub mod crypto;
pub mod driver;
pub mod path_guard;

pub use driver::MacosPlatformDriver;
