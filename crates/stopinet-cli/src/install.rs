//! The steps of `stopinet install` that change something, and the way back.
//!
//! An update stops a service that protects, so it must not end halfway: with
//! the service stopped the baseline blocks the network, and in session-only
//! mode nothing does. If a step fails, everything goes back to what it was:
//! the programs, the configuration, the service and whether it ran, whether
//! filters block, and the tray icon.
//!
//! All the while Windows does not restart the service after a crash: the
//! restart would come seconds later, in the middle of the way back or after
//! it, and switch on a protection that was off.
//!
//! What touches Windows is behind [`Machine`], so that the tests can fail
//! every step.

use stopinet_core::SERVICE_NAME;
use stopinet_core::config::DEFAULT_PATH;
use windows_service::service::ServiceStartType;

use crate::files::Replacement;
use crate::manage::INSTALL_DIR;

/// Windows, as far as the installation changes it.
pub(crate) trait Machine {
    /// Closes the tray icons, so that their program can be replaced.
    fn close_tray(&mut self) -> Result<(), String>;
    /// Starts the tray icon if [`close_tray`](Self::close_tray) closed one.
    fn reopen_tray(&mut self);
    /// Sets whether Windows restarts the service, if there is one, after a
    /// crash from now on.
    fn restart_after_crash(&mut self, restart: bool) -> Result<(), String>;
    /// Stops the service, if there is one. If it does not stop, ends its
    /// process, which counts as a crash.
    fn switch_off(&mut self) -> Result<(), String>;
    /// Registers the service or changes its registration.
    fn register(&mut self, registration: Registration) -> Result<(), String>;
    /// Removes the service.
    fn unregister(&mut self) -> Result<(), String>;
    /// Starts the service and waits until it runs. If Windows has already
    /// restarted it after a crash, starts it anew.
    fn start(&mut self) -> Result<(), String>;
    /// Whether the service that was started still runs.
    fn expect_running(&mut self) -> Result<(), String>;
    /// Removes every filter of stop-internet that outlives the service.
    fn remove_filters(&mut self) -> Result<(), String>;
    /// Leaves or removes the mark of `stopinet panic`: whether a restart
    /// after a crash leaves the service off.
    fn stay_off_after_crash(&mut self, off: bool);
}

/// How the service is registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Registration {
    pub(crate) session_only: bool,
    pub(crate) start: ServiceStartType,
}

impl Registration {
    /// What `install` registers.
    pub(crate) fn new(session_only: bool) -> Self {
        Self {
            session_only,
            start: ServiceStartType::AutoStart,
        }
    }
}

/// What was there before the installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Before {
    /// `None` if the service was not installed.
    pub(crate) service: Option<Registration>,
    /// Whether the service protected, or would have again after a crash. Not
    /// so after `stopinet panic` or `Stop-Service`.
    pub(crate) on: bool,
    /// Whether persistent filters blocked, also without the service.
    pub(crate) baseline: bool,
}

/// An installation or update that is ready to begin.
pub(crate) struct Installation<'a, M> {
    pub(crate) machine: &'a mut M,
    pub(crate) before: Before,
    pub(crate) session_only: bool,
    /// Empty if the installed programs install themselves.
    pub(crate) programs: Replacement,
    /// Empty if the configuration is kept.
    pub(crate) config: Replacement,
}

/// How far it got.
#[derive(Debug, Default)]
struct Progress {
    /// Windows was told not to restart the service.
    restarts_off: bool,
    /// The service was asked to stop.
    stopping: bool,
    registered: bool,
    /// The persistent filters were removed for session-only mode.
    filters_removed: bool,
    /// The new version was started, so it may have installed filters.
    started: bool,
    /// Windows was told to restart the new version.
    restarts_on: bool,
}

impl<M: Machine> Installation<'_, M> {
    /// Carries it out. If a step fails, puts everything back; the error then
    /// says what failed and what was put back.
    pub(crate) fn run(mut self) -> Result<(), String> {
        let mut progress = Progress::default();
        match self.change(&mut progress) {
            Ok(()) => {
                self.programs.finish();
                self.config.finish();
                Ok(())
            }
            Err(error) => {
                let ending = match self.before.service {
                    None => self.remove(&progress),
                    Some(service) => self.put_back(service, &progress),
                };
                Err(format!("{error}\n{ending}"))
            }
        }
    }

    fn change(&mut self, progress: &mut Progress) -> Result<(), String> {
        // Before the service stops, so that a failure here leaves the
        // protection as it was.
        self.machine.close_tray()?;
        progress.restarts_off = true;
        self.machine.restart_after_crash(false)?;
        progress.stopping = true;
        self.machine.switch_off()?;
        if self.programs.swap().is_err() {
            // Windows may have restarted a service that had crashed before.
            self.machine.switch_off()?;
            self.programs.swap()?;
        }
        if !self.programs.is_empty() {
            println!("programs copied to {INSTALL_DIR}");
        }

        progress.registered = true;
        self.machine
            .register(Registration::new(self.session_only))?;
        println!(
            "service \"{SERVICE_NAME}\" registered{}",
            if self.session_only {
                " in session-only mode"
            } else {
                ""
            }
        );

        // The service reads it when it starts.
        if !self.config.is_empty() {
            self.config.swap()?;
            println!("configuration written to {DEFAULT_PATH}");
        }

        if self.session_only {
            // A baseline left by a full install would keep blocking and
            // would stop the session-only service from registering its own
            // objects.
            progress.filters_removed = true;
            self.machine.remove_filters()?;
        }
        self.machine.stay_off_after_crash(false);
        progress.started = true;
        self.machine.start()?;
        progress.restarts_on = true;
        self.machine.restart_after_crash(true)?;
        // Nobody restarts it if it crashed before that.
        self.machine.expect_running()
    }

    /// Takes back a first installation: nothing of it stays.
    fn remove(&mut self, progress: &Progress) -> String {
        let mut problems = Vec::new();
        let mut is_off = true;
        if progress.registered {
            if progress.restarts_on {
                problems.extend(self.machine.restart_after_crash(false).err());
            }
            let switched_off = self.machine.switch_off();
            is_off = switched_off.is_ok();
            problems.extend(switched_off.err());
            problems.extend(self.machine.unregister().err());
        }
        problems.extend(self.config.undo());
        let leftover = self.before.baseline;
        let filters = if leftover && !progress.filters_removed {
            // They blocked before and go on blocking.
            Err("filters of an earlier installation are still there".into())
        } else if progress.started || progress.filters_removed {
            self.machine.remove_filters()
        } else {
            Ok(())
        };
        if filters.is_err() || !is_off {
            // It takes the programs to remove them, now or when the service
            // has put them back.
            problems.extend(filters.err());
            let mut programs = std::mem::take(&mut self.programs);
            let title = match programs.swap() {
                Ok(()) => "The programs stay, so that the filters can be removed",
                Err(_) => "Filters that block the internet are still there",
            };
            programs.finish();
            return incomplete(title, &problems);
        }
        problems.extend(self.programs.undo());
        self.machine.reopen_tray();
        if !problems.is_empty() {
            incomplete("Something of the installation is left", &problems)
        } else if leftover {
            "Nothing was installed. The filters that an earlier installation had left are \
             removed: the internet is not blocked any more."
                .into()
        } else {
            "Nothing was installed.".into()
        }
    }

    /// Puts the earlier version back, running if it ran.
    fn put_back(&mut self, service: Registration, progress: &Progress) -> String {
        // Without its programs the service blocked and nothing was there to
        // open the network. That must not come back.
        let all_existed = self.config.all_existed() && self.programs.all_existed();
        if !progress.stopping {
            let mut problems = self.config.undo_and_complete();
            problems.extend(self.programs.undo_and_complete());
            if progress.restarts_off {
                problems.extend(self.machine.restart_after_crash(true).err());
            }
            self.machine.reopen_tray();
            return if problems.is_empty() && all_existed {
                "Nothing was changed.".into()
            } else if problems.is_empty() {
                "Nothing was changed, except that files that were missing are there now.".into()
            } else {
                incomplete(
                    "The service goes on as before, but not everything is",
                    &problems,
                )
            };
        }

        let mut problems = Vec::new();
        if progress.restarts_on {
            problems.extend(self.machine.restart_after_crash(false).err());
        }
        // The new version may run or hang.
        let switched_off = self.machine.switch_off();
        let is_off = switched_off.is_ok();
        problems.extend(switched_off.err());
        problems.extend(self.config.undo_and_complete());
        problems.extend(self.programs.undo_and_complete());

        // The baseline that session-only mode took away comes back only with
        // the service.
        let start = self.before.on || (progress.filters_removed && self.before.baseline);
        // A service that is disabled does not start, so its start type comes
        // last.
        let usual_start = service.start == ServiceStartType::AutoStart;
        if progress.registered || !usual_start {
            let registration = Registration::new(service.session_only);
            problems.extend(self.machine.register(registration).err());
        }
        // Filters of the new version: the session-only service cannot work
        // next to them, and without a service they would block a network that
        // was open.
        if progress.started && (service.session_only || !(start || self.before.baseline)) {
            problems.extend(self.machine.remove_filters().err());
        }
        // A restart that Windows planned before the installation may still
        // come. A service that could not be stopped goes on protecting.
        self.machine.stay_off_after_crash(!start && is_off);
        // Before the start: if that fails, Windows tries again.
        problems.extend(self.machine.restart_after_crash(true).err());
        if start {
            problems.extend(self.machine.start().err());
        }
        if !usual_start {
            problems.extend(self.machine.register(service).err());
        }
        self.machine.reopen_tray();

        if !problems.is_empty() {
            return format!(
                "{}\nIf it is not blocked, look at `stopinet status`: while the service does \
                 not run, programs may reach the internet past the VPN.",
                incomplete(
                    "The earlier version could not be put back completely",
                    &problems,
                )
            );
        }
        let mut ending = match (all_existed, start) {
            (true, true) => "The earlier version is back and running.".into(),
            (true, false) => {
                "The earlier version is back. The service is stopped, as it was before.".into()
            }
            (false, _) => format!(
                "Everything is as it was before, except that files that were missing are there \
                 now. The service is {}.",
                if start { "running" } else { "stopped" }
            ),
        };
        if !start && self.before.baseline {
            ending += " Its filters block the internet, also as before: `stopinet panic` removes \
                       them.";
        }
        ending
    }
}

fn incomplete(title: &str, problems: &[String]) -> String {
    format!(
        "{title}:\n  {}\nIf the internet is blocked now, run `stopinet panic` from an elevated \
         terminal.",
        problems.join("\n  ")
    )
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::thread;

    use super::*;
    use crate::files::Content;
    use crate::files::tests::TestFolder;

    /// The call that stops the service. Before it nothing has changed.
    const STOPPING: usize = 2;

    const PROGRAM: &str = "service.exe";
    const CONFIG: &str = "config.toml";

    /// How a call of the fake goes wrong. Every one returns an error.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fault {
        /// Nothing happened.
        Refused,
        /// It did its job all the same. For a start: the service runs, but
        /// says nothing.
        Done,
        /// For a start: the service crashed after it had installed its
        /// baseline. Otherwise like `Refused`.
        Crashed,
    }

    /// What the fake knows about the system.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct State {
        service: Option<Registration>,
        /// The program and the configuration the running service has read.
        running: Option<String>,
        baseline: bool,
        /// The mark of `panic`.
        marked: bool,
        /// Whether Windows restarts the service after a crash.
        restarts: bool,
        tray: bool,
    }

    struct Fake<'a> {
        folder: &'a TestFolder,
        state: State,
        tray_closed: bool,
        /// Windows is about to restart a service that has crashed in the
        /// middle of the installation.
        restart_planned: bool,
        /// The earlier version was started, but Windows would not have tried
        /// again after a crash.
        started_alone: bool,
        calls: usize,
        faults: Vec<(usize, Fault)>,
    }

    impl Fake<'_> {
        /// Counts a call and carries it out, unless it is to fail.
        fn call(&mut self, action: impl FnOnce(&mut Self)) -> Result<(), String> {
            let call = self.calls;
            self.calls += 1;
            match self.faults.iter().find(|(n, _)| *n == call) {
                None => {
                    action(self);
                    Ok(())
                }
                Some((_, fault)) => {
                    if *fault == Fault::Done {
                        action(self);
                    }
                    Err(format!("call {call} failed"))
                }
            }
        }
    }

    impl Machine for Fake<'_> {
        fn close_tray(&mut self) -> Result<(), String> {
            self.call(|fake| {
                fake.tray_closed = fake.state.tray;
                fake.state.tray = false;
            })
        }

        fn reopen_tray(&mut self) {
            self.state.tray |= self.tray_closed;
        }

        fn restart_after_crash(&mut self, restart: bool) -> Result<(), String> {
            self.call(|fake| fake.state.restarts = restart && fake.state.service.is_some())
        }

        fn switch_off(&mut self) -> Result<(), String> {
            // It may have to end the process, which counts as a crash.
            self.restart_planned |= self.state.running.is_some() && self.state.restarts;
            self.call(|fake| fake.state.running = None)
        }

        fn register(&mut self, registration: Registration) -> Result<(), String> {
            self.call(|fake| fake.state.service = Some(registration))
        }

        fn unregister(&mut self) -> Result<(), String> {
            self.call(|fake| {
                fake.state.service = None;
                fake.state.restarts = false;
            })
        }

        fn start(&mut self) -> Result<(), String> {
            let service = self.state.service.ok_or("not installed")?;
            if service.start == ServiceStartType::Disabled {
                return Err("disabled".into());
            }
            if service.session_only && self.state.baseline {
                return Err("the baseline is in the way".into());
            }
            let read =
                |name| fs::read_to_string(self.folder.file(name)).map_err(|_| format!("no {name}"));
            let version = format!("{}, {}", read(PROGRAM)?, read(CONFIG)?);
            let crashes = self.faults.contains(&(self.calls, Fault::Crashed));
            self.state.baseline |= crashes && !service.session_only;
            let is_back = version.ends_with("old config");
            self.restart_planned |= crashes && self.state.restarts && !is_back;
            self.started_alone |= is_back && !self.state.restarts;
            self.call(|fake| {
                fake.state.running = Some(version);
                fake.state.baseline |= !service.session_only;
            })
        }

        fn expect_running(&mut self) -> Result<(), String> {
            self.call(|_| {})
        }

        fn remove_filters(&mut self) -> Result<(), String> {
            self.call(|fake| fake.state.baseline = false)
        }

        fn stay_off_after_crash(&mut self, off: bool) {
            self.state.marked = off;
        }
    }

    const PERSISTENT: Registration = Registration {
        session_only: false,
        start: ServiceStartType::AutoStart,
    };
    const SESSION_ONLY: Registration = Registration {
        session_only: true,
        start: ServiceStartType::AutoStart,
    };
    const DISABLED: Registration = Registration {
        session_only: false,
        start: ServiceStartType::Disabled,
    };

    /// What was there and what is installed over it.
    #[derive(Debug, Clone, Copy)]
    struct Case {
        before: Before,
        /// The service is registered, but somebody deleted its program.
        missing: bool,
        session_only: bool,
    }

    fn cases() -> Vec<Case> {
        let before = [
            // service, on, baseline, missing
            (None, false, false, false),
            (None, false, true, false),
            (Some(PERSISTENT), true, true, false),
            // `Stop-Service`
            (Some(PERSISTENT), false, true, false),
            // `stopinet panic`
            (Some(PERSISTENT), false, false, false),
            (Some(SESSION_ONLY), true, false, false),
            (Some(SESSION_ONLY), false, false, false),
            // Disabled while it was running, and after `panic`
            (Some(DISABLED), true, true, false),
            (Some(DISABLED), false, false, false),
            // It failed to start with Windows, or was stopped earlier.
            (Some(PERSISTENT), true, true, true),
            (Some(PERSISTENT), false, true, true),
            (Some(PERSISTENT), false, false, true),
            (Some(SESSION_ONLY), true, false, true),
        ];
        before
            .into_iter()
            .flat_map(|(service, on, baseline, missing)| {
                [false, true].map(|session_only| Case {
                    before: Before {
                        service,
                        on,
                        baseline,
                    },
                    missing,
                    session_only,
                })
            })
            .collect()
    }

    /// Checks all cases at the same time, each in a folder of its own.
    fn for_each_case(name: &str, check: impl Fn(&TestFolder, Case) + Sync) {
        thread::scope(|scope| {
            for (number, case) in cases().into_iter().enumerate() {
                let check = &check;
                scope.spawn(move || check(&TestFolder::new(&format!("{name}-{number}")), case));
            }
        });
    }

    /// Files with the names and contents of the version that is there.
    fn lay_out(folder: &TestFolder, case: Case) {
        for (name, _) in folder.list() {
            fs::remove_file(folder.file(&name)).unwrap();
        }
        if case.before.service.is_some() {
            folder.write(CONFIG, "old config");
            if !case.missing {
                folder.write(PROGRAM, "old program");
            }
        }
    }

    struct Outcome {
        result: Result<(), String>,
        initial: State,
        state: State,
        files: Vec<(String, String)>,
        restart_planned: bool,
        started_alone: bool,
        calls: usize,
    }

    fn install(folder: &TestFolder, case: Case, faults: &[(usize, Fault)]) -> Outcome {
        lay_out(folder, case);
        let there = case.before.service.is_some() && !case.missing;
        let initial = State {
            service: case.before.service,
            running: (case.before.on && there).then(|| "old program, old config".into()),
            baseline: case.before.baseline,
            marked: false,
            restarts: case.before.service.is_some(),
            tray: there,
        };
        let mut fake = Fake {
            folder,
            state: initial.clone(),
            tray_closed: false,
            restart_planned: false,
            started_alone: false,
            calls: 0,
            faults: faults.to_vec(),
        };
        let text = |text: &str| Content::Text(text.into());
        let result = Installation {
            machine: &mut fake,
            before: case.before,
            session_only: case.session_only,
            programs: Replacement::prepare([(text("new program"), folder.file(PROGRAM))]).unwrap(),
            config: Replacement::prepare([(text("new config"), folder.file(CONFIG))]).unwrap(),
        }
        .run();
        Outcome {
            result,
            initial,
            files: folder.list(),
            restart_planned: fake.restart_planned,
            started_alone: fake.started_alone,
            calls: fake.calls,
            state: fake.state,
        }
    }

    fn files(program: &str, config: &str) -> Vec<(String, String)> {
        vec![
            (CONFIG.into(), config.into()),
            (PROGRAM.into(), program.into()),
        ]
    }

    #[test]
    fn the_new_version_runs() {
        for_each_case("install-success", |folder, case| {
            let outcome = install(folder, case, &[]);
            // A baseline without a service is not in the way of a normal
            // installation either.
            assert_eq!(outcome.result, Ok(()), "{case:?}");
            assert_eq!(
                outcome.state,
                State {
                    service: Some(Registration::new(case.session_only)),
                    running: Some("new program, new config".into()),
                    baseline: !case.session_only,
                    marked: false,
                    restarts: true,
                    tray: false,
                },
                "{case:?}"
            );
            assert!(!outcome.restart_planned, "{case:?}");
            assert_eq!(outcome.files, files("new program", "new config"));
        });
    }

    #[test]
    fn after_any_failed_step_everything_is_as_before() {
        for_each_case("install-one-fault", |folder, case| {
            let calls = install(folder, case, &[]).calls;
            assert!(calls >= 7, "{calls}");
            for call in 0..calls {
                for fault in [Fault::Refused, Fault::Done, Fault::Crashed] {
                    let outcome = install(folder, case, &[(call, fault)]);
                    let context = format!("{case:?}, {fault:?} in call {call}");
                    let error = outcome.result.unwrap_err();
                    assert!(
                        error.starts_with(&format!("call {call} failed\n")),
                        "{error}"
                    );
                    let state = outcome.state;
                    assert_eq!(state.service, outcome.initial.service, "{context}");
                    assert_eq!(state.tray, outcome.initial.tray, "{context}");
                    assert_eq!(state.restarts, outcome.initial.restarts, "{context}");
                    assert!(!outcome.restart_planned, "{context}");
                    assert!(!outcome.started_alone, "{context}");

                    let Some(_) = case.before.service else {
                        assert_eq!(state.running, None, "{context}");
                        if state.baseline {
                            // The leftover filters block as before, and the
                            // program that removes them is there.
                            assert!(case.before.baseline, "{context}");
                            assert!(error.contains("stopinet panic"), "{error}");
                            assert_eq!(
                                outcome.files,
                                [(PROGRAM.into(), "new program".into())],
                                "{context}"
                            );
                        } else {
                            assert_eq!(outcome.files, [], "{context}");
                            assert_eq!(
                                error.contains("not blocked any more"),
                                case.before.baseline,
                                "{error}"
                            );
                        }
                        continue;
                    };
                    assert_eq!(state.baseline, outcome.initial.baseline, "{context}");
                    if call < STOPPING {
                        assert_eq!(state.running, outcome.initial.running, "{context}");
                        if case.missing {
                            assert!(error.contains("\nNothing was changed, except"), "{error}");
                            assert_eq!(outcome.files, files("new program", "old config"));
                        } else {
                            assert!(error.ends_with("\nNothing was changed."), "{error}");
                            assert_eq!(outcome.files, files("old program", "old config"));
                        }
                        continue;
                    }
                    // Filters that block without the service are explained.
                    assert_eq!(
                        error.contains("`stopinet panic` removes them"),
                        state.baseline && state.running.is_none(),
                        "{context}: {error}"
                    );
                    assert!(!error.contains("completely"), "{context}: {error}");
                    let program = if case.missing {
                        "new program"
                    } else {
                        "old program"
                    };
                    assert_eq!(outcome.files, files(program, "old config"), "{context}");
                    let version = format!("{program}, old config");
                    if case.before.on {
                        assert_eq!(state.running, Some(version), "{context}");
                    } else if state.running.is_some() {
                        // Only the service brings back a baseline that was
                        // already removed.
                        assert!(case.session_only && case.before.baseline, "{context}");
                        assert_eq!(state.running, Some(version), "{context}");
                    }
                    if state.running.is_some() {
                        assert!(!state.marked, "{context}");
                    }
                }
            }
        });
    }

    #[test]
    fn a_failed_way_back_is_reported_and_blocks_what_was_blocked() {
        for_each_case("install-two-faults", |folder, case| {
            let calls = install(folder, case, &[]).calls;
            for first in 0..calls {
                for fault in [Fault::Refused, Fault::Done, Fault::Crashed] {
                    for second in first + 1.. {
                        let faults = [(first, fault), (second, fault)];
                        let outcome = install(folder, case, &faults);
                        let context = format!("{case:?}, {faults:?}");
                        // After the last step restarts are on. If they cannot
                        // be switched off again, the error has to do.
                        let stay_on = first == calls - 1 && second == calls;
                        assert!(!outcome.restart_planned || stay_on, "{context}");
                        let error = outcome.result.unwrap_err();
                        let State {
                            service,
                            running,
                            baseline,
                            ..
                        } = outcome.state;
                        if outcome.calls > second {
                            assert!(error.contains("`stopinet panic`"), "{context}: {error}");
                        }
                        // Filters that block without a service leave the
                        // program that removes them.
                        let program = outcome.files.iter().any(|(name, _)| name == PROGRAM);
                        if baseline || running.is_some() {
                            assert!(program, "{context}: {error}");
                        }
                        if case.before.service.is_some() {
                            assert!(service.is_some(), "{context}");
                            assert!(program, "{context}");
                            // An update between persistent installations is
                            // never open, whatever fails.
                            if case.before.baseline && !case.session_only {
                                assert!(baseline, "{context}");
                            }
                        }
                        // Nobody finds protection on that was off.
                        if case.before.service.is_some()
                            && !case.before.on
                            && !case.before.baseline
                            && !error.contains("`stopinet panic`")
                        {
                            assert_eq!((running, baseline), (None, false), "{context}");
                        }
                        if outcome.calls <= second {
                            break;
                        }
                    }
                }
            }
        });
    }

    #[test]
    fn a_program_that_cannot_be_replaced_stops_the_update() {
        let folder = TestFolder::new("install-busy");
        let case = Case {
            before: Before {
                service: Some(PERSISTENT),
                on: true,
                baseline: true,
            },
            missing: false,
            session_only: false,
        };
        lay_out(&folder, case);
        // Reading is allowed, replacing is not, as with a running program.
        let held = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(folder.file(PROGRAM))
            .unwrap();
        let mut fake = Fake {
            folder: &folder,
            state: State {
                service: Some(PERSISTENT),
                running: Some("old program, old config".into()),
                baseline: true,
                marked: false,
                restarts: true,
                tray: true,
            },
            tray_closed: false,
            restart_planned: false,
            started_alone: false,
            calls: 0,
            faults: Vec::new(),
        };
        let initial = fake.state.clone();
        let new = Content::Text("new".into());
        let error = Installation {
            machine: &mut fake,
            before: case.before,
            session_only: false,
            programs: Replacement::prepare([(new.clone(), folder.file(PROGRAM))]).unwrap(),
            config: Replacement::prepare([(new, folder.file(CONFIG))]).unwrap(),
        }
        .run()
        .unwrap_err();
        drop(held);
        assert!(error.starts_with("cannot replace "), "{error}");
        assert!(
            error.ends_with("The earlier version is back and running."),
            "{error}"
        );
        assert_eq!(fake.state, initial);
        assert_eq!(folder.list(), files("old program", "old config"));
    }
}
