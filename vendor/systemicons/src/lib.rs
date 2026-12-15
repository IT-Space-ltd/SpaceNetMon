//! # systemicons (vendored for SpaceNetMon)
//!
//! Upstream: https://github.com/uriegel/systemicons v0.9.13 (MIT).
//! The Linux module and its GTK/gio/glib dependency stack were removed:
//! SpaceNetMon only uses `get_icon` on Windows/macOS, and upstream's Linux
//! support drags glib 0.18 (RUSTSEC-2024-0429 unsoundness) plus the
//! gtk3-macros/proc-macro-error stack into the lockfile even though it can
//! never be compiled into a SpaceNetMon artifact. Windows extraction also
//! carries a small SpaceNetMon patch that requests exact HiDPI icon sizes.
//!
//! With this lib you can retrieve the system icon which is associated
//! to a certain file extension. The icon will be in the .png format.
//! Windows and macOS are supported.
//!
//! When you specify an absolute path to a .exe file, then the icon is loaded from resource, if the exe contains an icon resource.
// The objc/cocoa msg_send!/class! macros expand to cfg(feature="cargo-clippy")
// checks owned by those crates; nothing this vendored crate defines.
#![allow(unexpected_cfgs)]
#[cfg(target_os = "windows")]
use ::windows::core::Error as WinError;
#[cfg(target_os = "windows")]
use image::ImageError;
use std::{fmt, str::Utf8Error};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "windows")]
pub fn get_icon(ext: &str, size: i32) -> Result<Vec<u8>, Error> {
    windows::request::get_icon(ext, size)
}

/// Retrieving system icon. You have to specify the file extension and desired icon size (like 16, 32 or 64).
/// Returns the icon formatted as png as byte buffer.
#[cfg(target_os = "macos")]
pub fn get_icon(ext: &str, size: i32) -> Result<Vec<u8>, Error> {
    macos::request::get_icon(ext, size.into())
}

/// Possible Error
pub struct Error {
    pub message: String,
    pub inner_error: InnerError,
}

/// Inner Error type of possible Error
pub enum InnerError {
    IoError(std::io::Error),
    Utf8Error(Utf8Error),
    GtkInitError,
    #[cfg(target_os = "windows")]
    ImageError(ImageError),
    #[cfg(target_os = "windows")]
    WinError(WinError),
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Error {
            message: error.to_string(),
            inner_error: InnerError::IoError(error),
        }
    }
}

impl From<Utf8Error> for Error {
    fn from(error: Utf8Error) -> Self {
        Error {
            message: error.to_string(),
            inner_error: InnerError::Utf8Error(error),
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}, {:?})", self.message, self.inner_error)
    }
}

impl fmt::Debug for InnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let res = match self {
            &InnerError::GtkInitError => "GtkInitError".to_string(),
            &InnerError::Utf8Error(_) => "Utf8Error".to_string(),
            &InnerError::IoError(_) => "IoError".to_string(),
            #[cfg(target_os = "windows")]
            &InnerError::ImageError(_) => "ImageError".to_string(),
            #[cfg(target_os = "windows")]
            &InnerError::WinError(_) => "WinError".to_string(),
        };
        write!(f, "(Error type: {}", res)
    }
}
