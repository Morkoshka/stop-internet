//! Installation and control of the service.
//!
//! - `install` copies the programs to `C:\Program Files\stop-internet` (only
//!   administrators can change them there, which matters for a LocalSystem
//!   service), the configuration to the data folder, registers the service
//!   with restart on failure and starts it. The tray icon starts at every
//!   sign-in of every user, and right away in this session.
//! - `uninstall` removes the service, every WFP object, the autostart of the
//!   tray icon and the programs. If a WFP object is left, the programs stay,
//!   so that it can be run again.
//! - `panic` stops the service, by force if it has to, removes every WFP
//!   object and keeps a restart after a crash from bringing them back.
//! - `status` reads the state; it changes nothing. The mode comes from the
//!   service over its named pipe.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use stopinet_core::config::{Config, DATA_DIR, DEFAULT_PATH, LOG_PATH};
use stopinet_core::{SERVICE_NAME, SESSION_ONLY_ARG, TunnelState};
use stopinet_win::persistent::{inventory, remove_all};
use stopinet_win::scm::end_process;
use stopinet_win::security::restrict_to_admins;
use stopinet_win::{Lifetime, RemovalReport, observe_tunnel, panic_mark, tray};
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceDependency,
    ServiceErrorControl, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
    ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::{Options, explain};

const INSTALL_DIR: &str = r"C:\Program Files\stop-internet";
const SERVICE_EXE: &str = "stopinet-service.exe";
const CLI_EXE: &str = "stopinet.exe";
const TRAY_EXE: &str = "stopinet-tray.exe";
const DISPLAY_NAME: &str = "stop-internet";

/// Started from an elevated terminal, Explorer hands the program to the
/// running shell, which starts it without administrator rights.
const EXPLORER: &str = r"C:\Windows\explorer.exe";

/// How long running tray icons get to close.
const TRAY_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
const DESCRIPTION: &str =
    "Fail-closed kill switch for TUN-based VPN clients: blocks traffic that bypasses the tunnel.";

/// Service that owns the Base Filtering Engine.
const BFE_SERVICE: &str = "BFE";

/// Restarts after a crash or a failed start, then the counter resets.
const RESTART_DELAYS: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(30),
];
const FAILURE_RESET: Duration = Duration::from_secs(24 * 60 * 60);

/// How long to wait for the service to start or stop.
const STATE_TIMEOUT: Duration = Duration::from_secs(30);
const STATE_POLL: Duration = Duration::from_millis(250);

/// How long a process that was ended, and its filters, get to go away.
const PROCESS_TIMEOUT: Duration = Duration::from_secs(10);

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SHARING_VIOLATION: i32 = 32;
const ERROR_SERVICE_CANNOT_ACCEPT_CTRL: i32 = 1061;
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;

/// Everything `install`, `uninstall` and `panic` need on the service.
const MANAGE_ACCESS: ServiceAccess = ServiceAccess::QUERY_STATUS
    .union(ServiceAccess::QUERY_CONFIG)
    .union(ServiceAccess::CHANGE_CONFIG)
    .union(ServiceAccess::START)
    .union(ServiceAccess::STOP)
    .union(ServiceAccess::DELETE);

pub fn install(options: &Options) -> Result<(), String> {
    // Check everything before changing anything.
    let new_config = match &options.config {
        Some(path) => {
            let text = fs::read_to_string(path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            Config::from_toml(&text).map_err(|e| e.to_string())?;
            Some(text)
        }
        None => {
            Config::load(Path::new(DEFAULT_PATH))
                .map_err(|e| format!("{e}\nPass the configuration with --config <file>."))?;
            None
        }
    };
    let source_dir = current_dir()?;
    for exe in [SERVICE_EXE, TRAY_EXE] {
        if !source_dir.join(exe).is_file() {
            return Err(format!(
                "{exe} is not next to {CLI_EXE}. Build all programs with \
                 `cargo build --release` and run target\\release\\{CLI_EXE}."
            ));
        }
    }
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| scm_error("cannot open the service manager", &e))?;
    let existing = open_service(&manager, MANAGE_ACCESS)?;
    // A running tray icon locks its program. Close it before the service
    // stops, so that a failure here leaves the protection as it was.
    let installed_tray = Path::new(INSTALL_DIR).join(TRAY_EXE);
    close_tray(&installed_tray)?;
    if let Some(service) = &existing {
        stop(service)?;
    }

    fs::create_dir_all(DATA_DIR).map_err(|e| format!("cannot create {DATA_DIR}: {e}"))?;
    restrict_to_admins(Path::new(DATA_DIR))
        .map_err(|e| format!("cannot set permissions on {DATA_DIR}: {e}"))?;
    if let Some(text) = &new_config {
        fs::write(DEFAULT_PATH, text).map_err(|e| format!("cannot write {DEFAULT_PATH}: {e}"))?;
        println!("configuration written to {DEFAULT_PATH}");
    }

    fs::create_dir_all(INSTALL_DIR).map_err(|e| format!("cannot create {INSTALL_DIR}: {e}"))?;
    for exe in [SERVICE_EXE, CLI_EXE, TRAY_EXE] {
        copy_program(&source_dir.join(exe), &Path::new(INSTALL_DIR).join(exe))?;
    }
    println!("programs copied to {INSTALL_DIR}");
    // The service protects without the icon, so this is not fatal.
    match tray::register_autostart(&installed_tray) {
        Ok(()) => println!("tray icon set to start at every sign-in"),
        Err(error) => println!("cannot set the tray icon to start at sign-in: {error}"),
    }

    if options.session_only {
        // A baseline left by a full install would keep blocking and would
        // stop the session-only service from registering its own objects.
        let report = remove_all().map_err(explain)?;
        if report.filters > 0 {
            println!("persistent baseline removed ({} filters)", report.filters);
        }
        if !report.is_complete() {
            return Err(failures("cannot remove the persistent baseline", &report));
        }
    }

    let info = service_info(options.session_only);
    let service = match existing {
        Some(service) => {
            service
                .change_config(&info)
                .map_err(|e| scm_error("cannot update the service", &e))?;
            service
        }
        None => manager
            .create_service(&info, MANAGE_ACCESS)
            .map_err(|e| scm_error("cannot create the service", &e))?,
    };
    configure(&service)?;
    println!(
        "service \"{SERVICE_NAME}\" registered{}",
        if options.session_only {
            " in session-only mode"
        } else {
            ""
        }
    );

    service
        .start::<&str>(&[])
        .map_err(|e| scm_error("cannot start the service", &e))?;
    match wait_for(&service, |s| s != ServiceState::StartPending)? {
        ServiceState::Running => {
            println!("service running. Log: {LOG_PATH}");
            start_tray(&installed_tray);
            Ok(())
        }
        state => Err(format!(
            "the service did not start (state {state:?}). See {LOG_PATH}"
        )),
    }
}

pub fn uninstall() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| scm_error("cannot open the service manager", &e))?;
    // Without administrator rights this fails before anything changes.
    let existing = open_service(&manager, MANAGE_ACCESS)?;

    let installed_tray = Path::new(INSTALL_DIR).join(TRAY_EXE);
    if let Err(error) = close_tray(&installed_tray) {
        println!("{error}");
    }
    match tray::unregister_autostart() {
        Ok(true) => println!("tray icon no longer starts at sign-in"),
        Ok(false) => {}
        Err(error) => println!("cannot remove the autostart of the tray icon: {error}"),
    }

    match existing {
        Some(service) => {
            stop(&service)?;
            service
                .delete()
                .map_err(|e| scm_error("cannot remove the service", &e))?;
            println!("service removed");
        }
        None => println!("service not installed"),
    }

    let report = remove_all().map_err(explain)?;
    print_removal(&report);
    if !report.is_complete() {
        // The filters left may block the network, so keep the tool that
        // removes them.
        return Err(format!(
            "{}\nThe programs stay in {INSTALL_DIR}: run `stopinet uninstall` again from an \
             elevated terminal.",
            failures("some objects are left", &report)
        ));
    }

    let current = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok());
    for exe in [SERVICE_EXE, CLI_EXE, TRAY_EXE] {
        let path = Path::new(INSTALL_DIR).join(exe);
        if path.canonicalize().ok().is_some_and(|p| Some(p) == current) {
            println!("{} is running now; delete it by hand", path.display());
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => println!("cannot delete {}: {e}", path.display()),
        }
    }
    let _ = fs::remove_dir(INSTALL_DIR);
    println!("configuration and log kept in {DATA_DIR}");
    Ok(())
}

pub fn panic() -> Result<(), String> {
    // First of all: if the service has just crashed, Windows starts it again
    // in a few seconds. The mark keeps that start from protecting.
    let marked = leave_mark();
    let stopped = match find_service() {
        Ok(Some(service)) => switch_off(&service),
        Ok(None) => Ok(HowStopped::Asked),
        Err(error) => Err(error),
    };
    match &stopped {
        // A start that was still going on has removed the mark, and the
        // process that was ended counts as a crash.
        Ok(_) if marked => {
            leave_mark();
        }
        Ok(_) => {}
        Err(error) => println!("{error}"),
    }
    if let Ok(HowStopped::Ended) = &stopped {
        // Windows drops the filters of a session after its process has gone.
        wait_until(PROCESS_TIMEOUT, || {
            inventory().is_ok_and(|found| found.dynamic == 0)
        });
    }

    // The session filters of the service go away only with its session.
    // Remove the others even if it could not be stopped: that opens the
    // network at least until the service notices.
    let report = remove_all().map_err(explain)?;
    print_removal(&report);
    if stopped.is_err() {
        // The service goes on protecting, so a later crash is one like any
        // other.
        let _ = panic_mark::clear();
        return Err(format!(
            "{}\nIf it runs, it puts the filters back within a minute. To switch it off, run \
             `Set-Service {SERVICE_NAME} -StartupType Disabled`, restart Windows and run \
             `stopinet panic` again.",
            if report.is_complete() {
                "the service could not be stopped".into()
            } else {
                failures(
                    "the service could not be stopped, its session filters stay",
                    &report,
                )
            }
        ));
    }
    if !report.is_complete() {
        return Err(failures("some objects are left", &report));
    }
    println!(
        "Protection is off. It returns when the service starts again: after a restart \
         of Windows or with `sc.exe start {SERVICE_NAME}`. To remove it for good: \
         stopinet uninstall"
    );
    Ok(())
}

/// Tells the service to stay off if Windows restarts it after a crash. If
/// that fails, `panic` still works, apart from a crash moments ago.
fn leave_mark() -> bool {
    match panic_mark::leave() {
        Ok(()) => true,
        Err(error) => {
            println!(
                "cannot tell the service to stay off after a crash ({error}). If it crashed \
                 just now, Windows starts it again within a minute, and protection returns: \
                 then run this again"
            );
            false
        }
    }
}

pub fn status(options: &Options) -> Result<(), String> {
    match ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
        Ok(manager) => match open_service(
            &manager,
            ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
        ) {
            Ok(Some(service)) => print_service(&service),
            Ok(None) => println!("service:  not installed"),
            Err(error) => println!("service:  {error}"),
        },
        Err(error) => println!(
            "service:  {}",
            scm_error("cannot open the service manager", &error)
        ),
    }
    for line in crate::mode::lines() {
        println!("{line}");
    }

    match inventory() {
        Ok(found) => {
            let kind = |lifetime: Option<Lifetime>| match lifetime {
                None => "none",
                Some(Lifetime::Persistent) => "persistent",
                Some(Lifetime::Dynamic) => "session",
                Some(Lifetime::BootTime) => "boot-time",
            };
            println!(
                "wfp:      provider {}, sublayer {}",
                kind(found.provider),
                kind(found.sublayer)
            );
            println!(
                "filters:  {} persistent, {} boot-time, {} session",
                found.persistent, found.boot_time, found.dynamic
            );
        }
        Err(error) if error.is_access_denied() => {
            println!("filters:  run from an elevated terminal to see them");
        }
        Err(error) => println!("filters:  {error}"),
    }

    match Config::load(options.config_path()) {
        Ok(config) => {
            let seen = observe_tunnel(&config.tunnel);
            let state = match seen.state {
                TunnelState::Up => "up",
                TunnelState::Down => "down",
            };
            print!("tunnel:   \"{}\" {state}", config.tunnel.adapter_name);
            match &seen.note {
                Some(note) => println!(" ({note})"),
                None => println!(),
            }
        }
        Err(error) => println!("tunnel:   {error}"),
    }
    println!("log:      {LOG_PATH}");
    Ok(())
}

fn print_service(service: &Service) {
    let state = service
        .query_status()
        .map(|s| format!("{:?}", s.current_state).to_lowercase());
    let config = service.query_config();
    let start = config
        .as_ref()
        .map(|c| format!("{:?}", c.start_type))
        .unwrap_or_default();
    let session_only = config.as_ref().is_ok_and(|c| {
        c.executable_path
            .to_string_lossy()
            .contains(SESSION_ONLY_ARG)
    });
    match state {
        Ok(state) => println!(
            "service:  {state}, start {start}{}",
            if session_only { ", session-only" } else { "" }
        ),
        Err(error) => println!(
            "service:  {}",
            scm_error("cannot query the service", &error)
        ),
    }
}

fn service_info(session_only: bool) -> ServiceInfo {
    ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: Path::new(INSTALL_DIR).join(SERVICE_EXE),
        launch_arguments: if session_only {
            vec![OsString::from(SESSION_ONLY_ARG)]
        } else {
            Vec::new()
        },
        dependencies: vec![ServiceDependency::Service(BFE_SERVICE.into())],
        account_name: None,
        account_password: None,
    }
}

/// Description and recovery: restart after a crash and after a failed
/// start, which the service reports with an error exit code.
fn configure(service: &Service) -> Result<(), String> {
    service
        .set_description(DESCRIPTION)
        .map_err(|e| scm_error("cannot set the description", &e))?;
    let actions = RESTART_DELAYS
        .iter()
        .map(|&delay| ServiceAction {
            action_type: ServiceActionType::Restart,
            delay,
        })
        .collect();
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(FAILURE_RESET),
            reboot_msg: None,
            command: None,
            actions: Some(actions),
        })
        .map_err(|e| scm_error("cannot set the recovery actions", &e))?;
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(|e| scm_error("cannot set the recovery actions", &e))
}

/// The service with every right that `panic` needs, if it is installed.
fn find_service() -> Result<Option<Service>, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| scm_error("cannot open the service manager", &e))?;
    open_service(&manager, MANAGE_ACCESS)
}

fn open_service(
    manager: &ServiceManager,
    access: ServiceAccess,
) -> Result<Option<Service>, String> {
    match manager.open_service(SERVICE_NAME, access) {
        Ok(service) => Ok(Some(service)),
        Err(error) if os_error(&error) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => Ok(None),
        Err(error) => Err(scm_error("cannot open the service", &error)),
    }
}

/// How [`switch_off`] did it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HowStopped {
    /// The service stopped when asked, or was not running.
    Asked,
    /// Its process had to be ended. Windows takes that for a crash and
    /// starts the service again after a few seconds.
    Ended,
}

/// Stops the service. If it does not stop, ends its process.
fn switch_off(service: &Service) -> Result<HowStopped, String> {
    let Err(error) = stop(service) else {
        return Ok(HowStopped::Asked);
    };
    println!("{error}");
    let ended = end_process(service, SERVICE_EXE, PROCESS_TIMEOUT)
        .map_err(|e| format!("cannot end the process of the service: {e}"))?;
    match wait_for(service, |s| s == ServiceState::Stopped)? {
        ServiceState::Stopped if ended => {
            println!("the process of the service was ended");
            Ok(HowStopped::Ended)
        }
        // It has ended on its own after all.
        ServiceState::Stopped => Ok(HowStopped::Asked),
        state => Err(format!("the service still runs (state {state:?})")),
    }
}

/// Asks the service to stop and waits until it has stopped.
fn stop(service: &Service) -> Result<(), String> {
    // A service that is starting takes no requests. Windows may have started
    // it again just now, after a crash.
    match wait_for(service, |s| s != ServiceState::StartPending)? {
        ServiceState::Stopped => return Ok(()),
        ServiceState::StartPending => {
            return Err(format!(
                "the service is still starting after {} s and cannot be stopped",
                STATE_TIMEOUT.as_secs()
            ));
        }
        ServiceState::StopPending => {}
        _ => match service.stop() {
            Ok(_) => {}
            Err(error) => match os_error(&error) {
                Some(ERROR_SERVICE_NOT_ACTIVE) => return Ok(()),
                // It is stopping or starting since the look above.
                Some(ERROR_SERVICE_CANNOT_ACCEPT_CTRL) => {}
                _ => return Err(scm_error("cannot stop the service", &error)),
            },
        },
    }
    match wait_for(service, |s| s == ServiceState::Stopped)? {
        ServiceState::Stopped => {
            println!("service stopped");
            Ok(())
        }
        state => Err(format!(
            "the service did not stop within {} s (state {state:?})",
            STATE_TIMEOUT.as_secs()
        )),
    }
}

/// Polls the service state until `done` or the timeout; returns the last
/// state seen.
fn wait_for(
    service: &Service,
    done: impl Fn(ServiceState) -> bool,
) -> Result<ServiceState, String> {
    let deadline = Instant::now() + STATE_TIMEOUT;
    loop {
        let state = service
            .query_status()
            .map_err(|e| scm_error("cannot query the service", &e))?
            .current_state;
        if done(state) || Instant::now() >= deadline {
            return Ok(state);
        }
        thread::sleep(STATE_POLL);
    }
}

/// Waits until the condition holds; returns whether it does.
fn wait_until(timeout: Duration, condition: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while !condition() {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(STATE_POLL);
    }
    true
}

/// Copies a program unless source and target are the same file, which
/// happens when the installed `stopinet.exe` runs `install` again.
fn copy_program(source: &Path, target: &Path) -> Result<(), String> {
    let same = match (source.canonicalize(), target.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if !same {
        fs::copy(source, target).map_err(|e| {
            format!(
                "cannot copy {} to {}: {e}",
                source.display(),
                target.display()
            )
        })?;
    }
    Ok(())
}

/// Closes the running tray icons and waits until their program can be
/// replaced or deleted.
fn close_tray(program: &Path) -> Result<(), String> {
    let asked = tray::close_running();
    let deadline = Instant::now() + TRAY_CLOSE_TIMEOUT;
    while in_use(program) {
        if Instant::now() >= deadline {
            return Err(format!(
                "{} is still running, probably in the session of another user. Close the \
                 stop-internet icon there and run this again.",
                program.display()
            ));
        }
        thread::sleep(STATE_POLL);
    }
    if asked > 0 {
        println!("tray icon closed");
    }
    Ok(())
}

/// Whether a running process holds the program. Opening for writing changes
/// nothing: the file is not truncated.
fn in_use(program: &Path) -> bool {
    match OpenOptions::new().write(true).open(program) {
        Err(error) => error.raw_os_error() == Some(ERROR_SHARING_VIOLATION),
        Ok(_) => false,
    }
}

/// Starts the tray icon in this session without administrator rights.
fn start_tray(program: &Path) {
    match Command::new(EXPLORER).arg(program).spawn() {
        Ok(_) => println!(
            "tray icon started. If it does not appear, sign out and in again, or start {} \
             with Win+R",
            program.display()
        ),
        Err(error) => {
            println!("cannot start the tray icon ({error}); it starts at the next sign-in")
        }
    }
}

fn current_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot find the folder of this program".into())
}

fn print_removal(report: &RemovalReport) {
    println!(
        "removed {} persistent and boot-time filters{}{}",
        report.filters,
        if report.sublayer {
            ", the sublayer"
        } else {
            ""
        },
        if report.provider {
            ", the provider"
        } else {
            ""
        },
    );
}

fn failures(title: &str, report: &RemovalReport) -> String {
    let mut message = format!("{title}:");
    for failure in &report.failures {
        message.push_str("\n  ");
        message.push_str(failure);
    }
    message
}

fn os_error(error: &windows_service::Error) -> Option<i32> {
    match error {
        windows_service::Error::Winapi(error) => error.raw_os_error(),
        _ => None,
    }
}

fn scm_error(what: &str, error: &windows_service::Error) -> String {
    if os_error(error) == Some(ERROR_ACCESS_DENIED) {
        format!("{what}: administrator rights are needed, run this from an elevated terminal")
    } else {
        format!("{what}: {error}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_only_is_a_launch_argument() {
        assert!(service_info(false).launch_arguments.is_empty());
        assert_eq!(
            service_info(true).launch_arguments,
            vec![OsString::from(SESSION_ONLY_ARG)]
        );
    }

    #[test]
    fn service_waits_for_the_filtering_engine() {
        let info = service_info(false);
        assert_eq!(info.start_type, ServiceStartType::AutoStart);
        assert!(matches!(
            info.dependencies.as_slice(),
            [ServiceDependency::Service(name)] if name == BFE_SERVICE
        ));
    }

    #[test]
    fn a_missing_program_is_not_in_use() {
        let missing =
            std::env::temp_dir().join(format!("stopinet-missing-{}.exe", std::process::id()));
        assert!(!in_use(&missing));
        assert!(!missing.exists());
    }

    #[test]
    fn a_running_program_is_in_use() {
        let this = std::env::current_exe().unwrap();
        assert!(in_use(&this));
    }

    #[test]
    fn programs_are_installed_where_only_admins_write() {
        assert!(
            service_info(false)
                .executable_path
                .starts_with(r"C:\Program Files")
        );
        assert!(Path::new(DEFAULT_PATH).starts_with(DATA_DIR));
    }
}
