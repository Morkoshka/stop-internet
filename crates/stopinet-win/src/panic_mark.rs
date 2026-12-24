//! The mark that `stopinet panic` leaves for the service.
//!
//! After a crash Windows starts the service again, 5 to 30 seconds later, and
//! cannot be told to forget a restart it has already planned. A `panic` in
//! that pause would be undone by it. So `panic` leaves this mark, and a
//! service that Windows restarts after a failure stays off while it is there.
//! Every other start removes it.
//!
//! The mark is a volatile registry key: it does not survive a restart of
//! Windows. It switches protection off, so it lives in `HKLM\SOFTWARE`,
//! where only administrators can write.

use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, REG_OPTION_VOLATILE, RegCloseKey, RegCreateKeyExW,
    RegDeleteTreeW, RegOpenKeyExW,
};

use crate::adapter::Win32Error;
use crate::wide::WideString;

/// Its existence is the mark, it holds no values.
const KEY: &str = r"SOFTWARE\stop-internet panic";

/// Leaves the mark. Needs administrator rights.
pub fn leave() -> Result<(), Win32Error> {
    let name = WideString::new(KEY);
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: `name` is NUL-terminated and outlives the call, `key` is a
    // valid out pointer; class, security attributes and disposition may be
    // null.
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            name.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_VOLATILE,
            KEY_QUERY_VALUE,
            ptr::null(),
            &mut key,
            ptr::null_mut(),
        )
    };
    check("RegCreateKeyExW", code)?;
    // SAFETY: opened above, closed once.
    unsafe { RegCloseKey(key) };
    Ok(())
}

/// Whether the mark is there.
pub fn is_left() -> Result<bool, Win32Error> {
    let name = WideString::new(KEY);
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: `name` is NUL-terminated and outlives the call, `key` is a
    // valid out pointer.
    let code = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            name.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        )
    };
    if code == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    check("RegOpenKeyExW", code)?;
    // SAFETY: opened above, closed once.
    unsafe { RegCloseKey(key) };
    Ok(true)
}

/// Removes the mark. Returns whether there was one.
pub fn clear() -> Result<bool, Win32Error> {
    let name = WideString::new(KEY);
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let code = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, name.as_ptr()) };
    if code == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    check("RegDeleteTreeW", code)?;
    Ok(true)
}

fn check(operation: &'static str, code: u32) -> Result<(), Win32Error> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(Win32Error { operation, code })
    }
}
