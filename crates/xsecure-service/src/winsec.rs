// SPDX-License-Identifier: GPL-2.0-or-later

//! Small SDDL helper shared by the state-dir hardening and the pipe server.

use std::io;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;

/// A self-relative security descriptor built from an SDDL string; freed on drop.
pub struct Sd(pub PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is plain heap memory owned by this value.
unsafe impl Send for Sd {}

impl Sd {
    pub fn from_sddl(sddl: &str) -> io::Result<Self> {
        let w: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut sd = null_mut();
        // SAFETY: w is NUL-terminated; sd is freed with LocalFree in Drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut())
        };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(Self(sd)) }
    }
}

impl Drop for Sd {
    fn drop(&mut self) {
        // SAFETY: allocated by the SDDL conversion.
        unsafe { LocalFree(self.0 as _) };
    }
}
