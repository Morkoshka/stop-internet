//! Installation and control of the service.
//!
//! - `install` copies the programs to `C:\Program Files\stop-internet` (only
//!   administrators can change them there, which matters for a LocalSystem
//!   service), the configuration to the data folder, registers the service
//!   with restart on failure and starts it. The tray icon starts at every
//!   sign-in of every user, and right away in this session. If a step fails,
//!   the earlier version comes back, see [`crate::install`].
//! - `uninstall` removes the service, every WFP object, the autostart of the
//!   tray icon and the programs. If a WFP object is left, the programs stay,
//!   so that it can be run again.
//! - `panic` stops the service, by force if it has to, removes every WFP
//!   object and keeps a restart after a crash from bringing them back.
//! - `status` reads the state; it changes nothing. The mode comes from the
//!   service over its named pipe.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use stopinet_core::config::{Config, DATA_DIR, DEFAULT_PATH, LOG_PATH};
use stopinet_core::{SERVICE_NAME, SESSION_ONLY_ARG, TunnelState};
use stopinet_win::persistent::{inventory, remove_all};
use stopinet_win::scm::end_process;
use stopinet_win::security::{create_admin_folder, restrict_to_admins};
use stopinet_win::{Lifetime, RemovalReport, observe_tunnel, panic_mark, tray};
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceConfig, ServiceDependency,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::files::{self, Content, Replacement};
use crate::install::{Before, Installation, Machine, Registration};
use crate::{Options, explain};

pub(crate) const INSTALL_DIR: &str = r"C:\Program Files\stop-internet";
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

/// How often `panic` stops a service that Windows starts again.
const PANIC_TRIES: u32 = 3;

/// How long a process that was ended, and its filters, get to go away.
const PROCESS_TIMEOUT: Duration = Duration::from_secs(10);

const NO_ERROR: u32 = 0;
const ERROR_SERVICE_NEVER_STARTED: u32 = 1077;
const ERROR_ACCESS_DENIED: i32 = 5;
pub(crate) const ERROR_SHARING_VIOLATION: i32 = 32;
const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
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
    let service = open_service(&manager, MANAGE_ACCESS)?;
    let before = look_before(service.as_ref())?;

    // The service goes on protecting while everything that takes long or can
    // easily fail is done.
    let install_dir = Path::new(INSTALL_DIR);
    let data_dir = Path::new(DATA_DIR);
    let new_dirs: Vec<&Path> = [install_dir, data_dir]
        .into_iter()
        .filter(|dir| !dir.exists())
        .collect();
    let mut machine = Windows {
        manager,
        service,
        tray_closed: false,
    };
    let result = prepare(&source_dir, new_config).and_then(|(programs, config)| {
        Installation {
            machine: &mut machine,
            before,
            session_only: options.session_only,
            programs,
            config,
        }
        .run()
    });
    if let Err(error) = result {
        // Only if they are empty: the log says why a service did not start.
        for dir in new_dirs {
            let _ = fs::remove_dir(dir);
        }
        return Err(error);
    }
    println!("service running. Log: {LOG_PATH}");

    // The service protects without the icon, so this is not fatal.
    let tray = install_dir.join(TRAY_EXE);
    match tray::register_autostart(&tray) {
        Ok(()) => println!("tray icon set to start at every sign-in"),
        Err(error) => println!("cannot set the tray icon to start at sign-in: {error}"),
    }
    start_tray(&tray);
    Ok(())
}

/// Whether there is something to go back to if the installation fails.
fn look_before(service: Option<&Service>) -> Result<Before, String> {
    // If they cannot be counted, they have to be assumed.
    let baseline = inventory().map_or(true, |found| found.persistent > 0);
    let Some(service) = service else {
        return Ok(Before {
            service: None,
            on: false,
            baseline,
        });
    };
    let status = service
        .query_status()
        .map_err(|e| scm_error("cannot query the service", &e))?;
    let config = service
        .query_config()
        .map_err(|e| scm_error("cannot query the service", &e))?;
    Ok(Before {
        service: Some(Registration {
            session_only: is_session_only(&config),
            start: config.start_type,
        }),
        on: is_on(
            status.current_state,
            config.start_type,
            &status.exit_code,
            panic_mark::is_left().unwrap_or(false),
        ),
        baseline,
    })
}

/// Whether the service protects, or will again without being asked: after a
/// crash Windows starts it once more, unless it is disabled or `panic` left
/// its mark.
fn is_on(
    state: ServiceState,
    start: ServiceStartType,
    exit_code: &ServiceExitCode,
    marked: bool,
) -> bool {
    let ended_well = matches!(
        exit_code,
        ServiceExitCode::Win32(NO_ERROR | ERROR_SERVICE_NEVER_STARTED)
    );
    state != ServiceState::Stopped || !(ended_well || marked || start == ServiceStartType::Disabled)
}

/// Whether somebody else may have written the configuration: the file or its
/// folder is among those that did not belong to administrators.
fn was_open_to_others(foreign: &[PathBuf]) -> bool {
    foreign
        .iter()
        .any(|path| path == Path::new(DEFAULT_PATH) || path == Path::new(DATA_DIR))
}

/// Puts the new files next to the installed ones. The programs come first,
/// then the configuration if there is a new one.
fn prepare(
    source_dir: &Path,
    new_config: Option<String>,
) -> Result<(Replacement, Replacement), String> {
    create_admin_folder(Path::new(DATA_DIR))
        .map_err(|e| format!("cannot create {DATA_DIR}: {e}"))?;
    let foreign = take_data_folder()?;
    // Setup shows lines that begin with "warning: " and explains them with a
    // text of its own, which is about this folder.
    if !foreign.is_empty() {
        println!(
            "warning: until now {DATA_DIR} or something in it did not belong to \
             administrators. A program that opened it before this installation can still have \
             access. To be sure, restart Windows and install your configuration again with \
             --config <file>."
        );
    }
    if new_config.is_none() && was_open_to_others(&foreign) {
        println!(
            "warning: until now a program without administrator rights could change \
             {DEFAULT_PATH}. The file is kept: check what is in it, or install your own with \
             --config <file>."
        );
    }
    fs::create_dir_all(INSTALL_DIR).map_err(|e| format!("cannot create {INSTALL_DIR}: {e}"))?;
    let mut programs = Vec::new();
    // The tool first: whatever happens to the others, it can remove filters.
    for exe in [CLI_EXE, SERVICE_EXE, TRAY_EXE] {
        let (source, target) = (source_dir.join(exe), Path::new(INSTALL_DIR).join(exe));
        // The installed `stopinet.exe` may run `install` again.
        if is_same_file(&source, &target) {
            continue;
        }
        // The service and the icons are closed later on, a `stopinet trial`
        // in another window is not.
        if exe == CLI_EXE && in_use(&target) {
            return Err(format!(
                "{} is still running. Wait until it has ended or close it, and run this again.",
                target.display()
            ));
        }
        programs.push((Content::Copy(source), target));
    }
    let mut programs = Replacement::prepare(programs)?;
    let config = new_config.map(|text| (Content::Text(text), DEFAULT_PATH.into()));
    let mut config = match Replacement::prepare(config) {
        Ok(config) => config,
        Err(error) => {
            programs.undo();
            return Err(error);
        }
    };
    // Whoever had the folder open may have put a link in its place just
    // before the configuration was written.
    if let Err(error) = take_data_folder() {
        config.undo();
        programs.undo();
        return Err(error);
    }
    Ok((programs, config))
}

/// Gives the data folder to administrators and returns what in it belonged
/// to somebody else.
fn take_data_folder() -> Result<Vec<PathBuf>, String> {
    restrict_to_admins(Path::new(DATA_DIR))
        .map_err(|e| format!("cannot set permissions on {DATA_DIR}: {e}"))
}

/// The real system for [`Installation`].
struct Windows {
    manager: ServiceManager,
    service: Option<Service>,
    tray_closed: bool,
}

impl Windows {
    fn service(&self) -> Result<&Service, String> {
        self.service
            .as_ref()
            .ok_or_else(|| "the service is not installed".into())
    }
}

impl Machine for Windows {
    fn close_tray(&mut self) -> Result<(), String> {
        let tray = Path::new(INSTALL_DIR).join(TRAY_EXE);
        close_tray(&tray, &mut self.tray_closed)
    }

    fn reopen_tray(&mut self) {
        if self.tray_closed {
            start_tray(&Path::new(INSTALL_DIR).join(TRAY_EXE));
        }
    }

    fn restart_after_crash(&mut self, restart: bool) -> Result<(), String> {
        self.service
            .as_ref()
            .map_or(Ok(()), |service| set_recovery(service, restart))
    }

    fn switch_off(&mut self) -> Result<(), String> {
        let ended = match &self.service {
            Some(service) => switch_off(service)?,
            None => false,
        };
        if ended {
            wait_for_session_filters();
        }
        Ok(())
    }

    fn register(&mut self, registration: Registration) -> Result<(), String> {
        let info = service_info(registration);
        match &self.service {
            Some(service) => service
                .change_config(&info)
                .map_err(|e| scm_error("cannot update the service", &e))?,
            None => {
                self.service = Some(
                    self.manager
                        .create_service(&info, MANAGE_ACCESS)
                        .map_err(|e| scm_error("cannot create the service", &e))?,
                );
            }
        }
        self.service()?
            .set_description(DESCRIPTION)
            .map_err(|e| scm_error("cannot set the description", &e))
    }

    fn unregister(&mut self) -> Result<(), String> {
        let Some(service) = self.service.take() else {
            return Ok(());
        };
        service
            .delete()
            .map_err(|e| scm_error("cannot remove the service", &e))
    }

    fn start(&mut self) -> Result<(), String> {
        start(self.service()?)
    }

    fn expect_running(&mut self) -> Result<(), String> {
        match wait_for(self.service()?, |_| true)? {
            ServiceState::Running => Ok(()),
            state => Err(format!(
                "the service ended right after its start (state {state:?}). See {LOG_PATH}"
            )),
        }
    }

    fn remove_filters(&mut self) -> Result<(), String> {
        let report = remove_all().map_err(explain)?;
        if report.filters > 0 {
            println!("persistent baseline removed ({} filters)", report.filters);
        }
        if report.is_complete() {
            Ok(())
        } else {
            Err(failures("cannot remove the persistent baseline", &report))
        }
    }

    fn stay_off_after_crash(&mut self, off: bool) {
        // The service removes the mark as well when it is started.
        if off {
            leave_mark();
        } else if let Err(error) = panic_mark::clear() {
            println!("cannot remove the mark of `stopinet panic`: {error}");
        }
    }
}

pub fn uninstall() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| scm_error("cannot open the service manager", &e))?;
    // Without administrator rights this fails before anything changes.
    let existing = open_service(&manager, MANAGE_ACCESS)?;

    let installed_tray = Path::new(INSTALL_DIR).join(TRAY_EXE);
    if let Err(error) = close_tray(&installed_tray, &mut false) {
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
            // Nobody is left to read it.
            let _ = panic_mark::clear();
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
        files::remove_leftovers(&path);
        if path.canonicalize().ok().is_some_and(|p| Some(p) == current) {
            println!("{} is running now; delete it by hand", path.display());
            continue;
        }
        if let Err(e) = files::remove(&path) {
            println!("cannot delete {}: {e}", path.display());
        }
    }
    files::remove_leftovers(Path::new(DEFAULT_PATH));
    let _ = fs::remove_dir(INSTALL_DIR);
    println!("configuration and log kept in {DATA_DIR}");
    Ok(())
}

pub fn panic() -> Result<(), String> {
    let service = find_service();
    let mut tries = 1;
    let (stopped, removed) = loop {
        let off = match &service {
            Ok(Some(service)) => switch_off_for_good(service),
            Ok(None) => Ok(false),
            Err(error) => Err(error.clone()),
        };
        if let Err(error) = &off {
            println!("{error}");
        }
        // The session filters of the service go away only with its session.
        // Remove the others even if it could not be stopped: that opens the
        // network at least until the service notices.
        let removed = remove_all().map_err(explain);
        if let Ok(report) = &removed {
            print_removal(report);
        }

        // After a crash Windows may have started the service in the moment
        // between the look at its state and the mark. Even if it has crashed
        // again since, it has removed the mark.
        let is_back = match (&service, &off) {
            (Ok(Some(service)), Ok(marked)) => {
                !stays_stopped(service) || (*marked && matches!(panic_mark::is_left(), Ok(false)))
            }
            _ => false,
        };
        if is_back && tries < PANIC_TRIES {
            tries += 1;
            continue;
        }
        if is_back {
            println!("the service starts again and again");
        }
        let stopped = off.is_ok() && !is_back;
        if !stopped {
            // The service goes on protecting, so a later crash is one like
            // any other.
            let _ = panic_mark::clear();
        }
        break (stopped, removed);
    };

    if !stopped {
        let problem = match removed {
            // Most likely administrator rights are missing for both.
            Err(error) if service.is_err() => return Err(error),
            Err(error) => format!("the service could not be stopped\n{error}"),
            Ok(report) if report.is_complete() => "the service could not be stopped".into(),
            Ok(report) => failures(
                "the service could not be stopped, its session filters stay",
                &report,
            ),
        };
        return Err(format!(
            "{problem}\nIf it runs, it puts the filters back within a minute. To switch it off, \
             run `Set-Service {SERVICE_NAME} -StartupType Disabled`, restart Windows and run \
             `stopinet panic` again."
        ));
    }
    let problem = match removed {
        Ok(report) if report.is_complete() => None,
        Ok(report) => Some(failures("some objects are left", &report)),
        Err(error) => Some(error),
    };
    if let Some(problem) = problem {
        if matches!(service, Ok(None)) {
            return Err(problem);
        }
        return Err(format!(
            "{problem}\nThe service is stopped, and what is left may still block the internet. \
             Run `stopinet panic` again. If that does not help, `Start-Service {SERVICE_NAME}` \
             brings back the internet through the tunnel."
        ));
    }
    println!(
        "Protection is off. It returns when the service starts again: after a restart \
         of Windows or with `sc.exe start {SERVICE_NAME}`. To remove it for good: \
         stopinet uninstall"
    );
    Ok(())
}

/// Stops the service and keeps Windows from starting it again after a crash.
/// Returns whether the mark for that is there.
fn switch_off_for_good(service: &Service) -> Result<bool, String> {
    let ended = switch_off(service)?;
    // Only now, so that a service that goes on running does not find a mark
    // after a crash. And at once: Windows starts it again in seconds if it
    // has just crashed or if its process was ended.
    let marked = leave_mark();
    if ended {
        wait_for_session_filters();
    }
    Ok(marked)
}

/// Tells a service that has been stopped to stay off if Windows restarts it
/// after a crash. If that fails, `panic` still works, apart from a crash
/// moments ago.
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

/// Whether the service is still stopped. One that is starting may be a
/// restart that finds the mark and ends.
fn stays_stopped(service: &Service) -> bool {
    wait_for(service, |s| s != ServiceState::StartPending)
        .is_ok_and(|state| state == ServiceState::Stopped)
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
    let session_only = config.as_ref().is_ok_and(is_session_only);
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

fn is_session_only(config: &ServiceConfig) -> bool {
    config
        .executable_path
        .to_string_lossy()
        .contains(SESSION_ONLY_ARG)
}

fn service_info(registration: Registration) -> ServiceInfo {
    ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: registration.start,
        error_control: ServiceErrorControl::Normal,
        executable_path: Path::new(INSTALL_DIR).join(SERVICE_EXE),
        launch_arguments: if registration.session_only {
            vec![OsString::from(SESSION_ONLY_ARG)]
        } else {
            Vec::new()
        },
        dependencies: vec![ServiceDependency::Service(BFE_SERVICE.into())],
        account_name: None,
        account_password: None,
    }
}

/// Whether Windows restarts the service after a crash and after a failed
/// start, which the service reports with an error exit code.
fn set_recovery(service: &Service, restart: bool) -> Result<(), String> {
    let delays: &[Duration] = if restart { &RESTART_DELAYS } else { &[] };
    let actions = delays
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

/// Stops the service. If it does not stop, ends its process and returns
/// `true`: Windows takes that for a crash, and the session filters go away
/// a moment later.
fn switch_off(service: &Service) -> Result<bool, String> {
    let Err(error) = stop(service) else {
        return Ok(false);
    };
    println!("{error}");
    let ended = end_process(service, SERVICE_EXE, PROCESS_TIMEOUT)
        .map_err(|e| format!("cannot end the process of the service: {e}"))?;
    let state = wait_for(service, |s| s == ServiceState::Stopped)?;
    if state != ServiceState::Stopped {
        return Err(format!("the service still runs (state {state:?})"));
    }
    if ended {
        println!("the process of the service was ended");
    }
    Ok(ended)
}

/// Windows drops the filters of a session shortly after its process has gone.
fn wait_for_session_filters() {
    let deadline = Instant::now() + PROCESS_TIMEOUT;
    while inventory().is_ok_and(|found| found.dynamic > 0) && Instant::now() < deadline {
        thread::sleep(STATE_POLL);
    }
}

/// Starts the service and waits until it runs.
fn start(service: &Service) -> Result<(), String> {
    match service.start::<&str>(&[]) {
        Ok(()) => {}
        Err(error) if os_error(&error) == Some(ERROR_SERVICE_ALREADY_RUNNING) => {
            // Windows was faster and restarted it after a crash, maybe before
            // the last file was in place.
            stop(service)?;
            service
                .start::<&str>(&[])
                .map_err(|e| scm_error("cannot start the service", &e))?;
        }
        Err(error) => return Err(scm_error("cannot start the service", &error)),
    }
    match wait_for(service, |s| s != ServiceState::StartPending)? {
        ServiceState::Running => Ok(()),
        state => Err(format!(
            "the service did not start (state {state:?}). See {LOG_PATH}"
        )),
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

fn is_same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Closes the running tray icons and waits until their program can be
/// replaced or deleted. `closed` says whether there was one, also after an
/// error.
fn close_tray(program: &Path, closed: &mut bool) -> Result<(), String> {
    *closed = tray::close_running() > 0;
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
    if *closed {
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
    match error {
        _ if os_error(error) == Some(ERROR_ACCESS_DENIED) => {
            format!("{what}: administrator rights are needed, run this from an elevated terminal")
        }
        // The crate says only that a call failed.
        windows_service::Error::Winapi(reason) => format!("{what}: {reason}"),
        _ => format!("{what}: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(session_only: bool) -> ServiceInfo {
        service_info(Registration::new(session_only))
    }

    #[test]
    fn a_crashed_service_is_on_unless_panic_switched_it_off() {
        use ServiceExitCode::{ServiceSpecific, Win32};
        use ServiceStartType::{AutoStart, Disabled};
        use ServiceState::{Running, StartPending, Stopped};
        // The codes after a crash and after an error of the service.
        for failure in [Win32(1067), ServiceSpecific(1)] {
            assert!(is_on(Stopped, AutoStart, &failure, false));
            assert!(!is_on(Stopped, AutoStart, &failure, true));
            // Windows does not restart it, for example after
            // `remove-filters.ps1`.
            assert!(!is_on(Stopped, Disabled, &failure, false));
        }
        for asked in [NO_ERROR, ERROR_SERVICE_NEVER_STARTED] {
            assert!(!is_on(Stopped, AutoStart, &Win32(asked), false));
        }
        for state in [Running, StartPending] {
            for start in [AutoStart, Disabled] {
                assert!(is_on(state, start, &Win32(NO_ERROR), false));
            }
        }
    }

    #[test]
    fn a_configuration_that_others_could_change_is_noticed() {
        let other = Path::new(DATA_DIR).join("service.log");
        for (foreign, expected) in [
            (vec![], false),
            (vec![other.clone()], false),
            (vec![other, DEFAULT_PATH.into()], true),
            (vec![DATA_DIR.into()], true),
        ] {
            assert_eq!(was_open_to_others(&foreign), expected, "{foreign:?}");
        }
    }

    #[test]
    fn session_only_is_a_launch_argument() {
        assert!(info(false).launch_arguments.is_empty());
        assert_eq!(
            info(true).launch_arguments,
            vec![OsString::from(SESSION_ONLY_ARG)]
        );
    }

    #[test]
    fn service_waits_for_the_filtering_engine() {
        let info = info(false);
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
        assert!(info(false).executable_path.starts_with(r"C:\Program Files"));
        assert!(Path::new(DEFAULT_PATH).starts_with(DATA_DIR));
    }
}
