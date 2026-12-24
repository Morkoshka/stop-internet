//! The steps of `stopinet install` that change something, and the way back.
//!
//! An update stops a service that protects, so it must not end halfway: with
//! the service stopped the baseline blocks the network, and in session-only
//! mode nothing does. If a step fails, everything goes back to what it was:
//! the programs, the configuration, the service and whether it ran, the
//! filters and the tray icon.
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
    /// Asks the service to stop, if there is one, and waits for it.
    fn stop(&mut self) -> Result<(), String>;
    /// Like [`stop`](Self::stop), but ends the process if it does not.
    fn switch_off(&mut self) -> Result<(), String>;
    /// Registers the service or changes its registration.
    fn register(&mut self, registration: Registration) -> Result<(), String>;
    /// Removes the service.
    fn unregister(&mut self) -> Result<(), String>;
    /// Starts the service and waits until it runs. If Windows has already
    /// restarted it after a crash, starts it anew.
    fn start(&mut self) -> Result<(), String>;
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
    /// The service was asked to stop.
    stopping: bool,
    registered: bool,
    /// The persistent filters were removed for session-only mode.
    filters_removed: bool,
    /// The new version was started, so it may have installed filters.
    started: bool,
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
        progress.stopping = true;
        self.machine.stop()?;
        if self.programs.swap().is_err() {
            // Windows may have restarted a service that had crashed.
            self.machine.stop()?;
            self.programs.swap()?;
        }
        println!("programs copied to {INSTALL_DIR}");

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
        self.machine.start()
    }

    /// Takes back a first installation: nothing of it stays.
    fn remove(&mut self, progress: &Progress) -> String {
        let mut problems = Vec::new();
        if progress.registered {
            problems.extend(self.machine.switch_off().err());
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
        if let Err(error) = filters {
            // It takes the programs to remove them.
            problems.push(error);
            std::mem::take(&mut self.programs).finish();
            return incomplete(
                "The programs stay, so that the filters can be removed",
                &problems,
            );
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
        if !progress.stopping {
            let mut problems = self.config.undo();
            problems.extend(self.programs.undo());
            self.machine.reopen_tray();
            return if problems.is_empty() {
                "Nothing was changed.".into()
            } else {
                incomplete("Something of the installation is left", &problems)
            };
        }

        let mut problems = Vec::new();
        // The new version may run, hang or be about to start again after a
        // crash.
        problems.extend(self.machine.switch_off().err());
        problems.extend(self.config.undo());
        problems.extend(self.programs.undo());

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
        self.machine.stay_off_after_crash(!start);
        if start {
            problems.extend(self.machine.start().err());
        }
        if !usual_start {
            problems.extend(self.machine.register(service).err());
        }
        self.machine.reopen_tray();

        if !problems.is_empty() {
            incomplete(
                "The earlier version could not be put back completely",
                &problems,
            )
        } else if start {
            "The earlier version is back and running.".into()
        } else {
            "The earlier version is back. The service is stopped, as it was before.".into()
        }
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

    use super::*;
    use crate::files::Content;
    use crate::files::tests::TestFolder;

    const PROGRAM: &str = "service.exe";
    const CONFIG: &str = "config.toml";

    /// How a call of the fake goes wrong. Every one returns an error.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fault {
        /// Nothing happened.
        Refused,
        /// It did its job all the same. For a start: the service hangs.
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
        tray: bool,
    }

    struct Fake<'a> {
        folder: &'a TestFolder,
        state: State,
        tray_closed: bool,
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

        fn stop(&mut self) -> Result<(), String> {
            self.call(|fake| fake.state.running = None)
        }

        fn switch_off(&mut self) -> Result<(), String> {
            self.stop()
        }

        fn register(&mut self, registration: Registration) -> Result<(), String> {
            self.call(|fake| fake.state.service = Some(registration))
        }

        fn unregister(&mut self) -> Result<(), String> {
            self.call(|fake| fake.state.service = None)
        }

        fn start(&mut self) -> Result<(), String> {
            let service = self.state.service.ok_or("not installed")?;
            if service.start == ServiceStartType::Disabled {
                return Err("disabled".into());
            }
            if service.session_only && self.state.baseline {
                return Err("the baseline is in the way".into());
            }
            let crashes = self.faults.contains(&(self.calls, Fault::Crashed));
            let read = |name| fs::read_to_string(self.folder.file(name)).unwrap();
            let version = format!("{}, {}", read(PROGRAM), read(CONFIG));
            self.state.baseline |= crashes && !service.session_only;
            self.call(|fake| {
                fake.state.running = Some(version);
                fake.state.baseline |= !service.session_only;
            })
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
        session_only: bool,
    }

    fn cases() -> Vec<Case> {
        let before = [
            // service, on, baseline
            (None, false, false),
            (None, false, true),
            (Some(PERSISTENT), true, true),
            // `Stop-Service`
            (Some(PERSISTENT), false, true),
            // `stopinet panic`
            (Some(PERSISTENT), false, false),
            (Some(SESSION_ONLY), true, false),
            (Some(SESSION_ONLY), false, false),
            // Disabled while it was running, and after `panic`
            (Some(DISABLED), true, true),
            (Some(DISABLED), false, false),
        ];
        before
            .into_iter()
            .flat_map(|(service, on, baseline)| {
                [false, true].map(|session_only| Case {
                    before: Before {
                        service,
                        on,
                        baseline,
                    },
                    session_only,
                })
            })
            .collect()
    }

    /// Files with the names and contents of the version that is there.
    fn lay_out(folder: &TestFolder, case: Case) {
        for (name, content) in folder.list() {
            let _ = content;
            fs::remove_file(folder.file(&name)).unwrap();
        }
        if case.before.service.is_some() {
            folder.write(PROGRAM, "old program");
            folder.write(CONFIG, "old config");
        }
    }

    struct Outcome {
        result: Result<(), String>,
        initial: State,
        state: State,
        files: Vec<(String, String)>,
        calls: usize,
    }

    fn install(folder: &TestFolder, case: Case, faults: &[(usize, Fault)]) -> Outcome {
        lay_out(folder, case);
        let initial = State {
            service: case.before.service,
            running: case.before.on.then(|| "old program, old config".into()),
            baseline: case.before.baseline,
            marked: false,
            tray: case.before.service.is_some(),
        };
        let mut fake = Fake {
            folder,
            state: initial.clone(),
            tray_closed: false,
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
        let folder = TestFolder::new("install-success");
        for case in cases() {
            let outcome = install(&folder, case, &[]);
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
                    tray: false,
                },
                "{case:?}"
            );
            assert_eq!(outcome.files, files("new program", "new config"));
        }
    }

    #[test]
    fn after_any_failed_step_everything_is_as_before() {
        let folder = TestFolder::new("install-one-fault");
        for case in cases() {
            let calls = install(&folder, case, &[]).calls;
            assert!(calls >= 4, "{calls}");
            for call in 0..calls {
                for fault in [Fault::Refused, Fault::Done, Fault::Crashed] {
                    let outcome = install(&folder, case, &[(call, fault)]);
                    let context = format!("{case:?}, {fault:?} in call {call}");
                    let error = outcome.result.unwrap_err();
                    assert!(
                        error.starts_with(&format!("call {call} failed\n")),
                        "{error}"
                    );
                    let state = outcome.state;
                    assert_eq!(state.service, outcome.initial.service, "{context}");
                    assert_eq!(state.tray, outcome.initial.tray, "{context}");

                    let Some(_) = case.before.service else {
                        assert_eq!(state.running, None, "{context}");
                        if state.baseline {
                            // The leftover filters block as before.
                            assert!(case.before.baseline, "{context}");
                            assert!(error.contains("stopinet panic"), "{error}");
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
                    assert!(!error.contains("stopinet panic"), "{error}");
                    assert_eq!(
                        outcome.files,
                        files("old program", "old config"),
                        "{context}"
                    );
                    if state.running != outcome.initial.running {
                        // Only the service brings back a baseline that was
                        // already removed.
                        assert!(case.session_only && case.before.baseline, "{context}");
                        assert_eq!(state.running.as_deref(), Some("old program, old config"));
                    }
                    if state.running.is_some() {
                        assert!(!state.marked, "{context}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_failed_way_back_is_reported_and_blocks_what_was_blocked() {
        let folder = TestFolder::new("install-two-faults");
        for case in cases() {
            let calls = install(&folder, case, &[]).calls;
            for first in 0..calls {
                for second in first + 1..first + 8 {
                    for fault in [Fault::Refused, Fault::Done, Fault::Crashed] {
                        let faults = [(first, fault), (second, fault)];
                        let outcome = install(&folder, case, &faults);
                        let context = format!("{case:?}, {faults:?}");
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
                        if baseline && first >= 1 {
                            assert!(
                                program || case.before.baseline && first < 2,
                                "{context}: {error}"
                            );
                        }
                        if case.before.service.is_some() {
                            assert!(service.is_some() && program, "{context}");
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
                    }
                }
            }
        }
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
                tray: true,
            },
            tray_closed: false,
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
