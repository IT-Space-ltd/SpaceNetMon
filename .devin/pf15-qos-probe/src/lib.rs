//! PF15 compile probe for the real application worker-priority implementation.
//! The crate deliberately stays outside the workspace so it can compile the
//! Slint-independent control module for macOS without compiling `snm-app` or
//! any C dependency on a Linux host.

#[path = "../../../crates/snm-app/src/control.rs"]
pub mod control;
