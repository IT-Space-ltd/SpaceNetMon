//! MAC11 compile probe for the real application capture implementation.
//! The crate deliberately stays outside the workspace so it can compile the
//! Slint-independent capture module for macOS without compiling `snm-app`,
//! `snm-app-ui`, or any C dependency on a Linux host. `Connection` is the same
//! field shape used by the capture module; `ControlState` is the real
//! implementation rather than a platform-specific stub.

#[path = "../../../crates/snm-app/src/control.rs"]
pub mod control;

pub use control::ControlState;

pub mod models {
    #[derive(Clone, Debug, Default)]
    pub struct Connection {
        pub key: String,
        pub app: String,
        pub exe: String,
        pub pid: u32,
        pub proto: String,
        pub local_ip: String,
        pub local_port: u16,
        pub remote_ip: String,
        pub remote_port: u16,
        pub remote_host: String,
        pub state: String,
        pub is_local: bool,
        pub service: String,
        pub service_category: String,
    }
}

#[path = "../../../crates/snm-app/src/capture.rs"]
pub mod capture;
