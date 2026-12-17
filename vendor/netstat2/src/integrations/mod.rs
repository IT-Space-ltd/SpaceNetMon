#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(target_os = "macos", target_os = "ios"))]
mod osx;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "windows"
)))]
mod unsupported {
    use crate::types::error::Error;
    use crate::types::{AddressFamilyFlags, ProtocolFlags, SocketInfo};

    /// Unsupported platforms compile to an empty socket table instead of
    /// failing the entire application build. Space Net Monitor treats the
    /// resulting empty table as a monitoring limitation, not as evidence that
    /// no sockets exist.
    pub fn iterate_sockets_info(
        _af_flags: AddressFamilyFlags,
        _proto_flags: ProtocolFlags,
    ) -> Result<impl Iterator<Item = Result<SocketInfo, Error>>, Error> {
        Ok(std::iter::empty())
    }
}

mod shared_api;
pub use self::shared_api::*;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use self::linux::*;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub use self::osx::*;
#[cfg(target_os = "windows")]
pub use self::windows::*;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "windows"
)))]
pub use self::unsupported::*;
