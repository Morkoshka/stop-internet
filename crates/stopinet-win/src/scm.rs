//! What the `windows-service` crate does not offer: why Windows started a
//! service, and ending the process of a service that does not stop.

use std::ffi::c_void;
use std::fmt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Duration;

use windows_service::service::Service;
use windows_service::service_control_handler::ServiceStatusHandle;
use windows_sys::Win32::Foundation::{LocalFree, WAIT_OBJECT_0};
use windows_sys::Win32::System::Services::{
    QueryServiceDynamicInformation, QueryServiceStatusEx, SC_STATUS_PROCESS_INFO,
    SERVICE_DYNAMIC_INFORMATION_LEVEL_START_REASON, SERVICE_START_REASON,
    SERVICE_START_REASON_RESTART_ON_FAILURE, SERVICE_STATUS_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
};

use crate::adapter::Win32Error;
use crate::privilege::{DEBUG, Privileges};
use crate::wide::from_wide;

/// Exit code of a process ended by [`end_process`].
const ENDED: u32 = 1;

/// Why the service control manager started a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartReason {
    /// On its own, following the recovery actions of the service: its last
    /// process crashed or reported a failure.
    AfterFailure,
    /// Anything else: Windows started, or somebody asked for it.
    Other,
}

impl StartReason {
    /// Only the exact value counts: a new or combined reason is a normal
    /// start.
    fn from_raw(reason: u32) -> Self {
        if reason == SERVICE_START_REASON_RESTART_ON_FAILURE {
            Self::AfterFailure
        } else {
            Self::Other
        }
    }
}

/// Why the service control manager started the service that owns `status`.
pub fn start_reason(status: &ServiceStatusHandle) -> Result<StartReason, Win32Error> {
    let mut answer: *mut c_void = ptr::null_mut();
    // SAFETY: the handle comes from registering the control handler of this
    // service and is never closed; `answer` is a valid out pointer.
    let asked = unsafe {
        QueryServiceDynamicInformation(
            status.as_raw_handle(),
            SERVICE_DYNAMIC_INFORMATION_LEVEL_START_REASON,
            &mut answer,
        )
    };
    if asked == 0 {
        return Err(Win32Error::last("QueryServiceDynamicInformation"));
    }
    if answer.is_null() {
        return Ok(StartReason::Other);
    }
    // SAFETY: on success and for this level `answer` points to one
    // `SERVICE_START_REASON`.
    let reason = unsafe { (*answer.cast::<SERVICE_START_REASON>()).dwReason };
    // SAFETY: Windows allocated it for the caller to free with `LocalFree`,
    // which happens once, after the last use.
    unsafe { LocalFree(answer) };
    Ok(StartReason::from_raw(reason))
}

/// Why the process of a service could not be ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndError {
    /// A Windows call failed.
    Windows(Win32Error),
    /// The process runs another program.
    OtherProgram(PathBuf),
    /// It is still there after the time given.
    StillRuns,
}

impl fmt::Display for EndError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Windows(error) => error.fmt(f),
            Self::OtherProgram(path) => write!(f, "its process runs {}", path.display()),
            Self::StillRuns => f.write_str("its process does not end"),
        }
    }
}

impl std::error::Error for EndError {}

impl From<Win32Error> for EndError {
    fn from(error: Win32Error) -> Self {
        Self::Windows(error)
    }
}

/// Ends the process of a service that does not stop when asked, and waits
/// until it is gone. `program` is the file name it must run. Returns whether
/// there was a process.
///
/// To the service control manager this is a crash: it will start the service
/// again.
pub fn end_process(service: &Service, program: &str, wait: Duration) -> Result<bool, EndError> {
    let Some(id) = process_id(service)? else {
        return Ok(false);
    };
    let _privileges = Privileges::enable(&[DEBUG]);
    // SAFETY: no preconditions; a null handle means failure.
    let process = unsafe {
        OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            id,
        )
    };
    if process.is_null() {
        // It may have ended since; then its ID is unknown to Windows.
        let error = Win32Error::last("OpenProcess");
        return match process_id(service)? {
            Some(now) if now == id => Err(error.into()),
            _ => Ok(false),
        };
    }
    // SAFETY: opened just now and owned by nobody else.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };

    // Windows reuses the IDs of processes that have ended.
    let runs = program_of(&process)?;
    if !is_program(&runs, program) {
        return Err(EndError::OtherProgram(runs));
    }
    // SAFETY: the handle is open with the right to terminate.
    if unsafe { TerminateProcess(process.as_raw_handle(), ENDED) } == 0 {
        // Also fails if the process is just ending on its own.
        let error = Win32Error::last("TerminateProcess");
        if !has_ended(&process, wait) {
            return Err(error.into());
        }
    }
    if has_ended(&process, wait) {
        Ok(true)
    } else {
        Err(EndError::StillRuns)
    }
}

/// The process of the service in any state, unlike the one in
/// `windows_service::service::ServiceStatus`, which is there only while the
/// service is running.
fn process_id(service: &Service) -> Result<Option<u32>, Win32Error> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    // SAFETY: the handle lives as long as `service`; the buffer is the
    // structure for this level and its size is given.
    let asked = unsafe {
        QueryServiceStatusEx(
            service.raw_handle(),
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if asked == 0 {
        return Err(Win32Error::last("QueryServiceStatusEx"));
    }
    Ok((status.dwProcessId != 0).then_some(status.dwProcessId))
}

fn program_of(process: &OwnedHandle) -> Result<PathBuf, Win32Error> {
    // The longest path Windows knows.
    let mut path = vec![0u16; 32_768];
    let mut length = path.len() as u32;
    // SAFETY: the handle is open for queries; `path` has room for `length`
    // characters.
    let found = unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle(),
            PROCESS_NAME_WIN32,
            path.as_mut_ptr(),
            &mut length,
        )
    };
    if found == 0 {
        return Err(Win32Error::last("QueryFullProcessImageNameW"));
    }
    Ok(from_wide(&path).into())
}

fn is_program(path: &Path, name: &str) -> bool {
    path.file_name()
        .is_some_and(|file| file.eq_ignore_ascii_case(name))
}

fn has_ended(process: &OwnedHandle, wait: Duration) -> bool {
    let millis = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX - 1);
    // SAFETY: the handle is open with the right to wait.
    unsafe { WaitForSingleObject(process.as_raw_handle(), millis) == WAIT_OBJECT_0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Services::{
        SERVICE_START_REASON_AUTO, SERVICE_START_REASON_DELAYEDAUTO, SERVICE_START_REASON_DEMAND,
        SERVICE_START_REASON_TRIGGER,
    };

    #[test]
    fn only_a_restart_after_a_failure_counts_as_one() {
        assert_eq!(
            StartReason::from_raw(SERVICE_START_REASON_RESTART_ON_FAILURE),
            StartReason::AfterFailure
        );
        for reason in [
            0,
            SERVICE_START_REASON_DEMAND,
            SERVICE_START_REASON_AUTO,
            SERVICE_START_REASON_TRIGGER,
            SERVICE_START_REASON_DELAYEDAUTO,
            SERVICE_START_REASON_RESTART_ON_FAILURE | SERVICE_START_REASON_DEMAND,
            u32::MAX,
        ] {
            assert_eq!(StartReason::from_raw(reason), StartReason::Other);
        }
    }

    #[test]
    fn the_process_must_run_the_program_of_the_service() {
        let path = Path::new(r"C:\Program Files\stop-internet\Stopinet-Service.exe");
        assert!(is_program(path, "stopinet-service.exe"));
        assert!(!is_program(path, "stopinet.exe"));
        assert!(!is_program(Path::new(""), "stopinet-service.exe"));
    }

    #[test]
    fn the_program_of_a_process_is_its_file() {
        // SAFETY: no preconditions; the handle is checked below.
        let this = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, std::process::id()) };
        assert!(!this.is_null());
        // SAFETY: opened just now and owned by nobody else.
        let this = unsafe { OwnedHandle::from_raw_handle(this) };
        let own = std::env::current_exe().unwrap();
        let name = own.file_name().unwrap().to_str().unwrap();
        assert!(is_program(&program_of(&this).unwrap(), name));
    }
}
