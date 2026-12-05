/// Windows manifest metadata & cross-platform elevation detection.

#[cfg(windows)]
pub mod manifest {
    /// Check if the current process has administrator privileges.
    #[inline]
    pub fn is_elevated() -> bool {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token_handle = HANDLE(std::ptr::null_mut());
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut return_length: u32 = 0;
            let success = GetTokenInformation(
                token_handle,
                TokenElevation,
                Some(&mut elevation as *mut TOKEN_ELEVATION as *mut _),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut return_length,
            );
            let _ = CloseHandle(token_handle);
            success.is_ok() && elevation.TokenIsElevated != 0
        }
    }
}

#[cfg(unix)]
pub mod manifest {
    /// Check if the current process has root privileges (effective UID 0).
    #[inline]
    pub fn is_elevated() -> bool {
        unsafe { libc::geteuid() == 0 }
    }
}

#[cfg(not(any(windows, unix)))]
pub mod manifest {
    #[inline]
    pub fn is_elevated() -> bool {
        false
    }
}

/// Convenience helper for checking root/Administrator privilege level.
#[inline]
pub fn is_elevated() -> bool {
    manifest::is_elevated()
}
