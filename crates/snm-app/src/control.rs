use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64};

pub struct ControlState {
    pub paused: AtomicBool,
    pub show_listen: AtomicBool,
    pub interval_ms: AtomicU64,
    pub capture_enabled: AtomicBool,
    pub interface: Mutex<String>,
    pub hidden: AtomicBool,
}
