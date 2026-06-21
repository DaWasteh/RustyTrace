/// Windows manifest embedding for UAC elevation
///
/// This module embeds a Windows application manifest that requests
/// administrator privileges, causing UAC to prompt on launch.
///
/// Usage: Include this file in the build. The manifest is embedded
/// via the `embed-manifest` build script or by linking with a .res file.

#[cfg(windows)]
pub mod manifest {
    /// The manifest XML that requests administrator elevation.
    /// This is what triggers the UAC prompt when the user double-clicks the .exe.
    pub const MANIFEST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"
  xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity
    version="1.0.0.0"
    processorArchitecture="*"
    name="RustyTrace"
    type="win32"
  />
  <description>RustyTrace Network Monitor</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <asmv3.application>
    <asmv3.windowsSettings
      xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">
      <activeCodePage>UTF-8</activeCodePage>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/PM</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
    </asmv3.windowsSettings>
  </asmv3.application>
</assembly>"#;

    /// Check if the current process has administrator privileges.
    /// Returns true if running elevated.
    #[inline]
    pub fn is_elevated() -> bool {
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut process_handle: HANDLE = HANDLE(std::ptr::null_mut());
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut process_handle).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut return_length: u32 = 0;
            let success = GetTokenInformation(
                process_handle,
                TokenElevation,
                Some(&mut elevation as *mut TOKEN_ELEVATION as *mut _),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut return_length,
            );
            success.is_ok() && elevation.TokenIsElevated != 0
        }
    }
}

#[cfg(not(windows))]
pub mod manifest {
    #[inline]
    pub fn is_elevated() -> bool {
        // On non-Windows, check for root (UID 0)
        unsafe { libc::getuid() == 0 }
    }
}
