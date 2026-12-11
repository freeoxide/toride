//! Shared filesystem utilities for the toride project.
//!
//! Provides atomic writes, file locking, path expansion, permission helpers,
//! optional-read utilities, XDG base directory resolution, and a read-only
//! home directory audit used across multiple toride crates.
//!
//! # High-level API
//!
//! ```ignore
//! use toride_fs::{atomic_write, expand_path, read_optional};
//!
//! atomic_write("/etc/toride/config.toml", &content)?;
//! let data = read_optional("/etc/toride/optional.json")?;
//! let resolved = expand_path("~/config");
//! ```
//!
//! # Platform support
//!
//! - [`atomic_write`] / [`atomic_write_bytes`] / [`atomic_write_with_perms`]
//!   are cross-platform. On Unix the files are created with explicit POSIX
//!   mode bits (default `0o600`) that survive the rename; on non-Unix
//!   platforms no mode is forced and the `perms` argument is accepted
//!   best-effort (no-op).
//! - The POSIX permission helpers ([`set_permissions`],
//!   [`permissions::check_not_world_writable`],
//!   [`permissions::check_owner_is_root`]) are Unix-only: they are compiled
//!   (and re-exported at the crate root) only on Unix targets.
//! - File locking ([`with_lock`], [`with_lock_path`],
//!   [`with_lock_timeout`]), optional reads ([`read_optional`],
//!   [`read_optional_bytes`]), and path expansion ([`expand_tilde`],
//!   [`expand_path`]) are cross-platform.
//! - XDG base directory resolution ([`xdg`]) is cross-platform too: an
//!   absolute `XDG_*` variable is honoured on every platform, and only the
//!   fallback differs (see the module for the two layers).
//! - The home directory audit ([`home_audit`]) is cross-platform.

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![expect(
    clippy::must_use_candidate,
    reason = "constructors and getters are obvious"
)]
// All public `Result`-returning functions already document their errors via
// `# Errors` sections, so `missing_errors_doc` has nothing to flag. Use an
// `allow` (with a reason) rather than an `expect`, which would otherwise
// trigger `unfulfilled_lint_expectations` under `-D warnings`.
#![allow(
    clippy::missing_errors_doc,
    reason = "all Result fns carry # Errors docs"
)]

pub mod atomic;
pub mod error;
pub mod expand;
pub mod home_audit;
pub mod lock;
pub mod permissions;
pub mod read;
pub mod xdg;

pub use atomic::{
    atomic_write, atomic_write_bytes, atomic_write_bytes_with_perms, atomic_write_with_perms,
};
pub use error::{Error, Result};
pub use expand::{expand_path, expand_tilde};
pub use lock::{with_lock, with_lock_path, with_lock_timeout};
#[cfg(unix)]
pub use permissions::set_permissions;
pub use read::{read_optional, read_optional_bytes};
