//! Privileges of this process that administrators have, but that Windows
//! leaves switched off until a program asks for them.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GetLastError, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::wide::WideString;

/// Read any file and its permissions, whatever they say.
pub(crate) const BACKUP: &str = "SeBackupPrivilege";
/// Change any file, its owner and its permissions, whatever they say.
pub(crate) const RESTORE: &str = "SeRestorePrivilege";
/// Open a process of another account.
pub(crate) const DEBUG: &str = "SeDebugPrivilege";

/// Privileges switched on until this is dropped.
///
/// Never fails: without the privilege the call that needs it reports
/// "access denied", which says more than an error from here.
pub(crate) struct Privileges {
    token: Option<OwnedHandle>,
    /// Those that were off before.
    enabled: Vec<LUID>,
}

impl Privileges {
    pub(crate) fn enable(names: &[&str]) -> Self {
        let mut privileges = Self {
            token: own_token(),
            enabled: Vec::new(),
        };
        for name in names {
            if let Some(luid) = lookup(name)
                && privileges.switch(luid, SE_PRIVILEGE_ENABLED)
            {
                privileges.enabled.push(luid);
            }
        }
        privileges
    }

    /// Returns whether this changed anything.
    fn switch(&self, luid: LUID, attributes: u32) -> bool {
        let Some(token) = &self.token else {
            return false;
        };
        let new = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: attributes,
            }],
        };
        let mut previous = TOKEN_PRIVILEGES::default();
        let mut size = 0;
        // SAFETY: the token is open for adjusting and querying; `new` holds
        // the one privilege it counts, `previous` has room for one and its
        // size is given.
        let done = unsafe {
            AdjustTokenPrivileges(
                token.as_raw_handle(),
                0,
                &new,
                size_of::<TOKEN_PRIVILEGES>() as u32,
                &mut previous,
                &mut size,
            )
        };
        // The call also succeeds if the account does not have the privilege;
        // only the error code tells. `previous` lists what was changed.
        // SAFETY: no preconditions.
        done != 0 && unsafe { GetLastError() } == ERROR_SUCCESS && previous.PrivilegeCount == 1
    }
}

impl Drop for Privileges {
    fn drop(&mut self) {
        for &luid in &self.enabled {
            self.switch(luid, 0);
        }
    }
}

fn own_token() -> Option<OwnedHandle> {
    let mut token = ptr::null_mut();
    // SAFETY: the handle of this process is always valid, `token` is a valid
    // out pointer.
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    // SAFETY: opened just now and owned by nobody else.
    (opened != 0).then(|| unsafe { OwnedHandle::from_raw_handle(token) })
}

fn lookup(name: &str) -> Option<LUID> {
    let name = WideString::new(name);
    let mut luid = LUID::default();
    // SAFETY: `name` is NUL-terminated and outlives the call, `luid` is a
    // valid out pointer; no system name means this computer.
    let found = unsafe { LookupPrivilegeValueW(ptr::null(), name.as_ptr(), &mut luid) };
    (found != 0).then_some(luid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_names_only() {
        for name in [BACKUP, RESTORE, DEBUG] {
            assert!(lookup(name).is_some(), "{name}");
        }
        assert!(lookup("SeNoSuchPrivilege").is_none());
    }
}
