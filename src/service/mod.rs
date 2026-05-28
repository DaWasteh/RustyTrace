/// Windows Service module

pub mod windows_service;

pub use windows_service::{run_as_service, install_service, uninstall_service};
