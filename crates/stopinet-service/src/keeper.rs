//! Keeps the filters in line with the mode and the tunnel.
//!
//! The [`Keeper`] decides what has to be in the Base Filtering Engine and
//! what to do when a call fails, filters disappear or a program turns up. It
//! reaches Windows only through [`System`], so that the tests can put a
//! stand-in there.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use stopinet_core::config::Config;
use stopinet_core::policy::{Mode, Policy, Scope, TunnelState};
use stopinet_win::firewall::{app_exists, file_name};
use stopinet_win::persistent;
use stopinet_win::wfp::{Engine, Session};
use stopinet_win::{
    ApplyReport, BaselineReport, Environment, Firewall, Inventory, Observation, Plan, WfpError,
};

use crate::log::Log;

/// Pauses before the second and the third attempt to change the filters.
const RETRY_PAUSES: [Duration; 2] = [Duration::from_millis(200), Duration::from_millis(500)];

/// No further attempt after this time, because an attempt can take long by
/// itself, and a client of the pipe waits for its answer. Only the first one
/// in a new session is made in any case, see [`Keeper::apply`].
const RETRY_LIMIT: Duration = Duration::from_secs(2);

/// How often the filters are checked, see [`Keeper::check`].
const CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Checks that may fail in a row. After that the service cannot know what is
/// in place and starts over.
const MAX_FAILED_CHECKS: u32 = 3;

/// What the keeper needs from Windows.
pub trait System {
    /// A dynamic session with the Base Filtering Engine. Dropping it closes
    /// it, and its filters go away.
    type Session: Session;
    /// Installs the persistent rules of the plan, replacing earlier ones.
    fn install_baseline(&mut self, plan: &Plan) -> Result<BaselineReport, WfpError>;
    /// Opens a dynamic session.
    fn open_session(&mut self) -> Result<Self::Session, WfpError>;
    /// Counts the filters of stop-internet that are in place.
    fn inventory(&mut self) -> Result<Inventory, WfpError>;
    /// Whether a skipped program can get its filters now.
    fn app_exists(&self, path: &Path) -> bool;
    /// The current time.
    fn now(&self) -> Instant;
    /// Waits before the next attempt.
    fn pause(&mut self, time: Duration);
}

/// The real [`System`].
#[derive(Debug)]
pub struct Windows;

impl System for Windows {
    type Session = Engine;

    fn install_baseline(&mut self, plan: &Plan) -> Result<BaselineReport, WfpError> {
        persistent::install_baseline(plan)
    }

    fn open_session(&mut self) -> Result<Engine, WfpError> {
        Engine::open_dynamic()
    }

    /// Through a session of its own, so that it also tells when the dynamic
    /// session is gone with all its filters.
    fn inventory(&mut self) -> Result<Inventory, WfpError> {
        persistent::inventory()
    }

    fn app_exists(&self, path: &Path) -> bool {
        app_exists(path)
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn pause(&mut self, time: Duration) {
        thread::sleep(time);
    }
}

/// Makes a change in a session, which is opened first if there is none. If the
/// change fails and there is a baseline without the session, closes it.
///
/// An error does not always mean that nothing changed: a commit may fail on
/// the way back, and leave filters that nobody knows of, such as those of
/// "normal internet". They go with the session: the baseline blocks at once,
/// and the next change opens a new session.
///
/// Without a baseline nothing would block then, so the session stays open
/// with the earlier rules. They go on blocking, unless they are those of
/// "normal internet".
///
/// In both cases the next change makes sure that no such filter is left, not
/// even if Windows failed to close the session, see [`Firewall::apply`].
fn in_session<F, T>(
    session: &mut Option<F>,
    baseline: bool,
    open: impl FnOnce() -> Result<F, WfpError>,
    change: impl FnOnce(&mut F) -> Result<T, WfpError>,
) -> Result<T, WfpError> {
    let mut current = match session.take() {
        Some(current) => current,
        None => open()?,
    };
    let result = change(&mut current);
    if result.is_ok() || !baseline {
        *session = Some(current);
    }
    result
}

/// Before the first look the tunnel counts as down.
const NOT_SEEN: Observation = Observation {
    state: TunnelState::Down,
    luid: None,
    addresses: Vec::new(),
    note: None,
};

/// What the session rules depend on: mode, tunnel state, adapter and its
/// addresses.
type Situation = (Mode, TunnelState, Option<u64>, Vec<IpAddr>);

/// Filters that should be in place and are not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Lost {
    persistent: usize,
    boot_time: usize,
    session: usize,
}

impl Lost {
    /// Compares what was installed with what is there. Boot-time copies that
    /// could not be installed in the first place are not in the report, so
    /// they do not count as lost. `None` if everything is there.
    fn find(baseline: &BaselineReport, session: usize, found: &Inventory) -> Option<Self> {
        let lost = Self {
            persistent: baseline.persistent.saturating_sub(found.persistent),
            boot_time: baseline.boot_time.saturating_sub(found.boot_time),
            session: session.saturating_sub(found.dynamic),
        };
        (lost.baseline() || lost.session > 0).then_some(lost)
    }

    /// Something of the baseline is lost.
    fn baseline(self) -> bool {
        self.persistent > 0 || self.boot_time > 0
    }
}

impl fmt::Display for Lost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} persistent, {} boot-time, {} session",
            self.persistent, self.boot_time, self.session
        )
    }
}

/// Keeps the filters in line with the mode and the tunnel.
#[derive(Debug)]
pub struct Keeper<'a, S: System> {
    config: &'a Config,
    session_only: bool,
    system: S,
    /// Opened with the first rules: a session on top of the baseline needs
    /// the baseline to be there.
    firewall: Option<Firewall<S::Session>>,
    /// The tunnel as last seen.
    seen: Observation,
    /// What the rules in place were made for.
    applied: Option<Situation>,
    /// The baseline as installed; empty in session-only mode.
    baseline: BaselineReport,
    /// The rules of the session as applied.
    session: ApplyReport,
    next_check: Instant,
    failed_checks: u32,
}

impl<'a, S: System> Keeper<'a, S> {
    /// Changes nothing yet. The tunnel counts as down until
    /// [`see`](Self::see).
    pub fn new(config: &'a Config, session_only: bool, system: S) -> Self {
        let next_check = system.now() + CHECK_INTERVAL;
        Self {
            config,
            session_only,
            system,
            firewall: None,
            seen: NOT_SEEN,
            applied: None,
            baseline: BaselineReport::default(),
            session: ApplyReport::default(),
            next_check,
            failed_checks: 0,
        }
    }

    /// The stand-in of a test.
    #[cfg(test)]
    pub fn system(&mut self) -> &mut S {
        &mut self.system
    }

    /// The tunnel as last seen.
    pub fn tunnel(&self) -> TunnelState {
        self.seen.state
    }

    /// Number of programs without rules, because their files were not found.
    /// A program that the baseline and the session both need counts once.
    pub fn skipped_apps(&self) -> usize {
        let skipped = [&self.baseline.skipped_apps, &self.session.skipped_apps];
        let apps: BTreeSet<&PathBuf> = skipped.into_iter().flatten().collect();
        apps.len()
    }

    /// Installs the persistent part of the policy. In session-only mode there
    /// is none.
    pub fn install_baseline(&mut self, log: &mut Log) -> Result<(), String> {
        if self.session_only {
            return Ok(());
        }
        let plan = self.baseline_plan();
        let started = self.system.now();
        let report = retry(
            &mut self.system,
            started,
            |system, _| system.install_baseline(&plan),
            |error| {
                log.write(format_args!(
                    "cannot install the baseline, trying again: {error}"
                ));
            },
        )
        .map_err(|e| format!("cannot install the baseline: {}", explain(&e)))?;
        self.baseline_installed(report, log);
        Ok(())
    }

    /// The persistent rules. They are the same for every mode and tunnel
    /// state.
    fn baseline_plan(&self) -> Plan {
        let policy = Policy::build(self.config, Mode::TunnelOnly, TunnelState::Down);
        Plan::build(&policy, &Environment::default())
    }

    fn baseline_installed(&mut self, report: BaselineReport, log: &mut Log) {
        log.write(format_args!(
            "baseline installed: {} persistent filters, {} boot-time copies",
            report.persistent, report.boot_time
        ));
        write_notes(&report.warnings, log);
        self.baseline = report;
    }

    /// Takes note of the tunnel. The rules follow with
    /// [`apply`](Self::apply).
    pub fn see(&mut self, tunnel: Observation, log: &mut Log) {
        if tunnel.note != self.seen.note
            && let Some(note) = &tunnel.note
        {
            log.write(format_args!("tunnel: {note}"));
        }
        self.seen = tunnel;
    }

    /// Rebuilds the session rules if the mode or the tunnel changed. When it
    /// returns `Ok`, the rules for this mode are in place.
    pub fn apply(&mut self, mode: Mode, log: &mut Log) -> Result<(), String> {
        let situation = (
            mode,
            self.seen.state,
            self.seen.luid,
            self.seen.addresses.clone(),
        );
        if self.applied.as_ref() == Some(&situation) {
            return Ok(());
        }
        let policy = Policy::build(self.config, mode, self.seen.state);
        let plan = Plan::build(&policy, &self.seen.environment());
        // Without the persistent baseline the dynamic session carries all
        // rules; otherwise only the session rules on top of it.
        let plan = if self.session_only {
            plan
        } else {
            plan.only(Scope::Session)
        };
        // Whatever happens now, the rules in place are no longer the old ones.
        self.applied = None;
        let started = self.system.now();
        let mut result = self.change(&plan, started, log);
        // To give up without a baseline is to open the network. The error may
        // be in the session itself, for example when its provider is gone, so
        // a new one gets a chance first.
        if self.session_only
            && self.firewall.is_some()
            && let Err(error) = &result
        {
            log.write(format_args!(
                "cannot apply the rules, trying again in a new session: {error}"
            ));
            self.firewall = None;
            result = self.change(&plan, started, log);
        }
        let report = result.map_err(|e| format!("cannot apply the rules: {}", explain(&e)))?;
        log.write(format_args!(
            "mode {mode:?}, tunnel {}: {} filters in the session",
            self.seen.state.word(),
            report.filters
        ));
        write_notes(&report.warnings, log);
        self.session = report;
        self.applied = Some(situation);
        Ok(())
    }

    /// Replaces the rules in the session with those of `plan`, see [`retry`].
    fn change(
        &mut self,
        plan: &Plan,
        started: Instant,
        log: &mut Log,
    ) -> Result<ApplyReport, WfpError> {
        // Session rules need the sublayer of the baseline. When it is gone,
        // the baseline is gone too and nothing blocks, so it comes first.
        let baseline = (!self.session_only).then(|| self.baseline_plan());
        let mut installed = None;
        let result = retry(
            &mut self.system,
            started,
            |system, previous| {
                if let Some(baseline) = &baseline
                    && previous.is_some_and(WfpError::is_foundation_missing)
                {
                    installed = Some(system.install_baseline(baseline)?);
                }
                let open = || {
                    let session = system.open_session()?;
                    if baseline.is_some() {
                        Firewall::attach(session)
                    } else {
                        Firewall::standalone(session)
                    }
                };
                in_session(&mut self.firewall, baseline.is_some(), open, |firewall| {
                    firewall.apply(plan)
                })
            },
            |error| {
                log.write(format_args!(
                    "cannot apply the rules, trying again: {error}"
                ));
            },
        );
        if let Some(report) = installed {
            self.baseline_installed(report, log);
        }
        result
    }

    /// Once a minute looks whether the filters are still there, and puts them
    /// back if another program removed them. If there are more than the
    /// service knows of, it removes the others or ends. Programs that were
    /// not found get their filters when they have turned up. Call it as often
    /// as convenient.
    pub fn check(&mut self, mode: Mode, log: &mut Log) -> Result<(), String> {
        let now = self.system.now();
        if now < self.next_check {
            return Ok(());
        }
        self.next_check = now + CHECK_INTERVAL;

        let found = match self.system.inventory() {
            Ok(found) => found,
            Err(error) => {
                self.failed_checks += 1;
                if self.failed_checks == MAX_FAILED_CHECKS {
                    return Err(format!("cannot check the filters: {}", explain(&error)));
                }
                log.write(format_args!(
                    "cannot check the filters, trying again in a minute: {error}"
                ));
                return Ok(());
            }
        };
        self.failed_checks = 0;

        let lost = Lost::find(&self.baseline, self.session.filters, &found);
        if let Some(lost) = lost {
            log.write(format_args!(
                "filters are missing: {lost}; installing them again"
            ));
        }
        // No change leaves any behind. But one of them may permit everything,
        // so that is worth a second look.
        let unknown = found.dynamic.saturating_sub(self.session.filters);
        if unknown > 0 {
            log.write(format_args!("unknown filters: {unknown}; removing them"));
        }
        let baseline_apps = self.found(&self.baseline.skipped_apps);
        let session_apps = self.found(&self.session.skipped_apps);
        for app in baseline_apps.union(&session_apps) {
            log.write(format_args!("app {} found", file_name(app)));
        }

        if lost.is_some_and(Lost::baseline) {
            self.install_baseline(log)?;
        } else if !baseline_apps.is_empty()
            && let Err(error) = self.install_baseline(log)
        {
            // The baseline without the new rules is still there and blocks.
            log.write(format_args!("{error}; trying again in a minute"));
        }
        if lost.is_some_and(|l| l.session > 0) || unknown > 0 || !session_apps.is_empty() {
            self.applied = None;
        }
        self.apply(mode, log)
    }

    /// Which of the skipped programs are there now.
    fn found(&self, skipped: &[PathBuf]) -> BTreeSet<PathBuf> {
        skipped
            .iter()
            .filter(|path| self.system.app_exists(path))
            .cloned()
            .collect()
    }
}

/// Tries a change up to three times, with short pauses, but not again later
/// than [`RETRY_LIMIT`] after `started`. An attempt gets the error of the
/// previous one. `failed` hears about every error that is followed by another
/// attempt.
fn retry<S: System, T>(
    system: &mut S,
    started: Instant,
    mut attempt: impl FnMut(&mut S, Option<&WfpError>) -> Result<T, WfpError>,
    mut failed: impl FnMut(&WfpError),
) -> Result<T, WfpError> {
    let mut previous = None;
    for pause in RETRY_PAUSES {
        match attempt(system, previous.as_ref()) {
            Err(error) if system.now() + pause < started + RETRY_LIMIT => {
                failed(&error);
                previous = Some(error);
            }
            result => return result,
        }
        system.pause(pause);
    }
    attempt(system, previous.as_ref())
}

fn write_notes(warnings: &[String], log: &mut Log) {
    for warning in warnings {
        log.write(format_args!("  note: {warning}"));
    }
}

fn explain(error: &WfpError) -> String {
    if error.is_access_denied() {
        format!("{error}: the service must run as LocalSystem")
    } else if error.is_already_exists() {
        format!(
            "{error}: stop-internet objects of another kind are present. A trial may be \
             running, or the persistent baseline is left from a full install while the \
             service runs session-only; `stopinet panic` removes them"
        )
    } else {
        error.to_string()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use stopinet_core::policy::SYSTEM_SERVICES_APP;
    use stopinet_win::Lifetime;
    use stopinet_win::plan::FilterSpec;

    use super::*;
    use crate::fake::{
        BadCommit, DAEMON, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND,
        FWP_E_SUBLAYER_NOT_FOUND, FWP_E_WRONG_SESSION, Fake, Faults, GAME, Objects, TestLog,
        config, up,
    };

    #[test]
    fn rules_are_rebuilt_only_when_something_changed() {
        let config = config();
        let mut log = TestLog::new("rebuild");
        let mut keeper = Keeper::new(&config, false, Fake::default());
        keeper.install_baseline(&mut log.log).unwrap();
        keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap();
        keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap();
        assert_eq!(keeper.system.state().sessions.len(), 1);
        assert_eq!(keeper.tunnel(), TunnelState::Down);

        keeper.see(up(), &mut log.log);
        assert_eq!(keeper.tunnel(), TunnelState::Up);
        keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap();
        keeper.see(up(), &mut log.log);
        keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap();
        assert_eq!(keeper.system.state().sessions.len(), 2);

        // The mode alone, with the same look at the tunnel.
        keeper.apply(Mode::Normal, &mut log.log).unwrap();
        assert_eq!(keeper.system.state().sessions.len(), 3);

        // Happ gives the adapter its address a moment after bringing it up.
        let mut moved = up();
        moved.addresses = vec![IpAddr::from([10, 6, 7, 2])];
        keeper.see(moved, &mut log.log);
        keeper.apply(Mode::Normal, &mut log.log).unwrap();
        assert_eq!(keeper.system.state().sessions.len(), 4);
    }

    #[test]
    fn the_session_carries_the_baseline_only_in_session_only_mode() {
        let config = config();
        let mut log = TestLog::new("scopes");
        for session_only in [false, true] {
            let mut keeper = Keeper::new(&config, session_only, Fake::default());
            keeper.install_baseline(&mut log.log).unwrap();
            keeper.see(up(), &mut log.log);
            keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap();
            assert_eq!(keeper.system.state().baselines, usize::from(!session_only));
            let has_baseline = keeper.system.state().sessions[0]
                .iter()
                .any(|f| f.scope == Scope::Persistent);
            assert_eq!(has_baseline, session_only);
        }
    }

    #[test]
    fn only_a_session_only_service_registers_everything_in_its_session() {
        let config = config();
        let mut log = TestLog::new("registered");
        for session_only in [false, true] {
            let keeper = started(&config, session_only, &mut log);
            let there = keeper.system.state().there.inventory();
            let lifetime = Some(if session_only {
                Lifetime::Dynamic
            } else {
                Lifetime::Persistent
            });
            assert_eq!((there.provider, there.sublayer), (lifetime, lifetime));
            assert_eq!(there.persistent == 0, session_only);
        }
    }

    #[test]
    fn a_trial_and_the_service_exclude_each_other() {
        let config = config();
        let mut log = TestLog::new("trial");
        let policy = Policy::build(&config, Mode::TunnelOnly, TunnelState::Down);
        let rules = Plan::build(&policy, &Environment::default());
        for session_only in [false, true] {
            let mut keeper = Keeper::new(&config, session_only, Fake::default());
            let mut start = |keeper: &mut Keeper<'_, Fake>| {
                keeper.install_baseline(&mut log.log)?;
                keeper.apply(Mode::TunnelOnly, &mut log.log)
            };
            let mut trial = Firewall::standalone(keeper.system.open_session().unwrap()).unwrap();
            let filters = trial.apply(&rules).unwrap().filters;
            let error = start(&mut keeper).unwrap_err();
            assert!(error.contains("A trial may be running"), "{error}");
            // The rules of the trial are as they were.
            assert_eq!(keeper.system.state().there.dynamic.len(), filters);

            drop(trial);
            assert!(keeper.system.state().there.dynamic.is_empty());
            start(&mut keeper).unwrap();
            let late = Firewall::standalone(keeper.system.open_session().unwrap());
            assert!(late.is_err_and(|error| error.is_already_exists()));
        }
    }

    #[test]
    fn one_error_does_not_end_the_service() {
        let config = config();
        let mut log = TestLog::new("one-error");
        let mut keeper = Keeper::new(&config, false, Fake::default());
        keeper.system.state().failures = VecDeque::from([31]);
        keeper.install_baseline(&mut log.log).unwrap();
        assert_eq!(keeper.system.state().baselines, 1);
        keeper.system.state().failures = VecDeque::from([31, 31]);
        keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap();
        assert_eq!(keeper.system.state().sessions.len(), 1);
        assert_eq!(
            keeper.system.state().pauses,
            [RETRY_PAUSES[0], RETRY_PAUSES[0], RETRY_PAUSES[1]]
        );
        let text = log.text();
        assert_eq!(text.matches("trying again").count(), 3, "{text}");
        assert!(text.contains("baseline installed"), "{text}");
    }

    #[test]
    fn an_error_that_stays_ends_the_service() {
        let config = config();
        let mut log = TestLog::new("lasting-error");
        let mut keeper = Keeper::new(&config, false, Fake::default());
        keeper.install_baseline(&mut log.log).unwrap();
        keeper.apply(Mode::Normal, &mut log.log).unwrap();
        keeper.system.state().failures = VecDeque::from([31; 9]);
        let error = keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap_err();
        assert!(error.starts_with("cannot apply the rules: "), "{error}");
        // Three attempts, and the old rules do not count as in place.
        assert_eq!(keeper.system.state().failures.len(), 6);
        assert_eq!(keeper.applied, None);
        assert!(keeper.install_baseline(&mut log.log).is_err());
        assert_eq!(keeper.system.state().failures.len(), 3);
    }

    #[test]
    fn a_failed_change_closes_the_session() {
        let error = WfpError {
            operation: "FwpmTransactionCommit0",
            code: 31,
        };
        let mut opened = 0;
        let mut session: Option<Vec<&str>> = None;
        let mut change = |filter: &'static str, result: Result<(), WfpError>| {
            let open = || {
                opened += 1;
                Ok(Vec::new())
            };
            // The filter is there even when the call reports an error.
            let outcome = in_session(&mut session, true, open, |filters| {
                filters.push(filter);
                result
            });
            assert_eq!(outcome, result);
            session.clone()
        };
        assert_eq!(change("tunnel", Ok(())), Some(vec!["tunnel"]));
        assert_eq!(change("normal", Err(error)), None);
        // Nothing of the failed change comes back with the next session.
        assert_eq!(change("tunnel", Ok(())), Some(vec!["tunnel"]));
        assert_eq!(opened, 2);

        let mut none: Option<()> = None;
        let refused = in_session(&mut none, true, || Err(error), |()| Ok(()));
        assert_eq!((refused, none), (Err(error), None));
    }

    #[test]
    fn a_session_that_holds_the_baseline_stays_open_after_an_error() {
        let error = WfpError {
            operation: "FwpmTransactionBegin0",
            code: 31,
        };
        let mut session = Some("blocks");
        let open = || panic!("the session is open");
        let refused: Result<(), _> = in_session(&mut session, false, open, |_| Err(error));
        assert_eq!((refused, session), (Err(error), Some("blocks")));
    }

    #[test]
    fn between_the_attempts_the_baseline_or_the_earlier_rules_block() {
        let config = config();
        let mut log = TestLog::new("between");
        for session_only in [false, true] {
            let mut keeper = started(&config, session_only, &mut log);
            let mut expected = keeper.system.state().there.inventory();
            if !session_only {
                expected.dynamic = 0;
            }
            keeper.system.state().failures = VecDeque::from([31, 31]);
            keeper.apply(Mode::Normal, &mut log.log).unwrap();
            let state = keeper.system.state();
            assert_eq!(state.there_in_pauses, [expected.clone(), expected]);
        }
    }

    #[test]
    fn nothing_is_left_of_a_change_that_reported_an_error() {
        let config = config();
        let mut log = TestLog::new("reported-error");
        for bad in [BadCommit::Made, BadCommit::Dropped, BadCommit::LeftOpen] {
            for session_only in [false, true] {
                let mut keeper = started(&config, session_only, &mut log);
                let protected = keeper.system.state().there.inventory();
                for mode in [Mode::Normal, Mode::TunnelOnly] {
                    let case = format!("{bad:?}, session-only: {session_only}, {mode:?}");
                    keeper.system.state().bad_commits = VecDeque::from([bad]);
                    keeper.apply(mode, &mut log.log).expect(&case);
                    let state = keeper.system.state();
                    assert!(state.bad_commits.is_empty(), "{case}");
                    let open = state.there.permit_everything();
                    assert_eq!(open, mode == Mode::Normal, "{case}");
                    let complete = state.there.inventory() == protected;
                    assert_eq!(complete, mode == Mode::TunnelOnly, "{case}");
                }
            }
        }
    }

    #[test]
    fn after_an_error_in_any_call_the_rules_are_right_or_gone() {
        let config = config();
        // Calls that fail one after the other, and the steps that they can
        // make fail without a baseline and with one. In an open session a
        // failed attempt takes two of them, because the abort fails too.
        // Without a baseline the new session outlasts some more.
        let cases: [(usize, &[usize], &[usize]); 5] = [
            (1, &[], &[]),
            (2, &[], &[]),
            (3, &[0], &[0]),
            (6, &[0], &[0, 1, 2]),
            (9, &[0, 1, 2], &[0, 1, 2]),
        ];
        for (count, without, with) in cases {
            for (session_only, may_fail) in [(true, without), (false, with)] {
                let mut log = TestLog::new("any-call");
                let (expected, _) = rules_with_faults(&config, session_only, None, &mut log);
                assert_eq!(expected.len(), 4);
                let mut failed = BTreeSet::new();
                for done in [false, true] {
                    for after in 0.. {
                        let faults = Faults { after, count, done };
                        let (rules, reached) =
                            rules_with_faults(&config, session_only, Some(faults), &mut log);
                        let case = format!("{faults:?}, session-only: {session_only}");
                        assert!(expected.starts_with(&rules), "{case}");
                        if rules.len() < expected.len() {
                            failed.insert(rules.len());
                        }
                        if !reached {
                            break;
                        }
                    }
                }
                let case = format!("{count} errors, session-only: {session_only}");
                assert!(failed.iter().eq(may_fail), "{case}: {failed:?}");
                // A new session opens the network for a moment, so a few
                // errors are no reason for it.
                let new_session = log.text().contains("in a new session");
                assert_eq!(new_session, session_only && count > 3, "{case}");
            }
        }
    }

    /// Starts a service, goes to "normal internet" and back and checks the
    /// filters. Returns what was in place after each of these steps until
    /// one failed, and whether it got as far as the faults.
    fn rules_with_faults(
        config: &Config,
        session_only: bool,
        faults: Option<Faults>,
        log: &mut TestLog,
    ) -> (Vec<(Inventory, Vec<FilterSpec>)>, bool) {
        let windows = Fake::default();
        windows.state().faults = faults;
        let mut keeper = Keeper::new(config, session_only, windows.clone());
        keeper.see(up(), &mut log.log);
        let mut rules = Vec::new();
        for step in 0..4 {
            let result = match step {
                0 => keeper
                    .install_baseline(&mut log.log)
                    .and_then(|()| keeper.apply(Mode::TunnelOnly, &mut log.log)),
                1 => keeper.apply(Mode::Normal, &mut log.log),
                2 => keeper.apply(Mode::TunnelOnly, &mut log.log),
                _ => check(&mut keeper, log),
            };
            if result.is_err() {
                break;
            }
            let there = &windows.state().there;
            rules.push((there.inventory(), there.rules()));
        }
        // The service ends, after an error too.
        drop(keeper);
        let state = windows.state();
        assert!(state.there.rules().is_empty(), "{faults:?}");
        let left = state.faults.map(|faults| faults.count);
        (rules, left != faults.map(|faults| faults.count))
    }

    #[test]
    fn rules_of_a_session_that_does_not_close_end_the_service() {
        let config = config();
        let mut log = TestLog::new("stuck-session");
        // The session closes after the first error, or without a baseline
        // after the third.
        for (session_only, errors) in [(false, 1), (true, 3)] {
            let mut keeper = started(&config, session_only, &mut log);
            keeper.apply(Mode::Normal, &mut log.log).unwrap();
            keeper.system.state().bad_commits = vec![BadCommit::Dropped; errors].into();
            keeper.system.state().stuck_sessions = true;
            // "Normal internet" is still there and would outweigh the new
            // rules. Only the end of the service closes the old session.
            assert!(keeper.apply(Mode::TunnelOnly, &mut log.log).is_err());
            let state = keeper.system.state();
            assert!(state.bad_commits.is_empty());
            assert!(state.there.permit_everything());
        }
    }

    #[test]
    fn filters_of_another_session_are_not_deleted() {
        let config = config();
        let mut log = TestLog::new("foreign");
        // Whatever Windows answers when it does not delete one.
        for (session_only, answer) in [
            (false, FWP_E_WRONG_SESSION),
            (false, FWP_E_FILTER_NOT_FOUND),
            (true, FWP_E_WRONG_SESSION),
            (true, FWP_E_FILTER_NOT_FOUND),
        ] {
            let mut keeper = started(&config, session_only, &mut log);
            let foreign = normal(&config);
            keeper.system.state().add_unknown(&foreign, true);
            keeper.system.state().foreign_filter = answer;
            // They would outweigh the new rules, so there are no new rules.
            assert!(keeper.apply(Mode::Proxy, &mut log.log).is_err());
            let state = keeper.system.state();
            assert_eq!(state.there.foreign(), foreign.filters.len());
            assert_eq!(state.sessions.len(), 1);
        }
    }

    /// Microsoft does not say whether it does.
    #[test]
    fn the_list_may_still_show_what_was_just_deleted() {
        let config = config();
        let mut log = TestLog::new("stale-list");
        for session_only in [false, true] {
            let mut keeper = started(&config, session_only, &mut log);
            keeper.system.state().stale_lists = true;
            for mode in [Mode::Normal, Mode::TunnelOnly] {
                keeper.apply(mode, &mut log.log).unwrap();
                let state = keeper.system.state();
                assert!(state.pauses.is_empty());
                assert_eq!(state.there.permit_everything(), mode == Mode::Normal);
            }
        }
    }

    #[test]
    fn without_a_list_of_the_filters_nothing_changes() {
        let config = config();
        let mut log = TestLog::new("no-list");
        let mut keeper = started(&config, true, &mut log);
        let there = keeper.system.state().there.inventory();
        keeper.system.state().failing_lists = 2;
        keeper.apply(Mode::Normal, &mut log.log).unwrap();
        // The deleted filters came back both times.
        let there_in_pauses = keeper.system.state().there_in_pauses.clone();
        assert_eq!(there_in_pauses, [there.clone(), there]);
        assert_eq!(keeper.system.state().sessions.len(), 2);
        // Without any list the change is refused.
        keeper.system.state().failing_lists = 99;
        assert!(keeper.apply(Mode::TunnelOnly, &mut log.log).is_err());
        assert_eq!(keeper.system.state().sessions.len(), 2);

        // The same on top of the baseline.
        let mut keeper = started(&config, false, &mut log);
        keeper.system.state().failing_lists = 2;
        keeper.apply(Mode::Normal, &mut log.log).unwrap();
        keeper.system.state().failing_lists = 3;
        assert!(keeper.apply(Mode::TunnelOnly, &mut log.log).is_err());
        assert_eq!(keeper.system.state().sessions.len(), 2);
    }

    #[test]
    fn without_a_baseline_a_new_session_comes_before_giving_up() {
        let config = config();
        let mut log = TestLog::new("new-session");
        let mut keeper = started(&config, true, &mut log);
        let protected = keeper.system.state().there.inventory();
        for bad in [BadCommit::Made, BadCommit::Dropped, BadCommit::LeftOpen] {
            // Three attempts in the old session, then two that cannot even
            // register the provider in a new one.
            for count in 3..=5 {
                for mode in [Mode::Normal, Mode::TunnelOnly] {
                    let case = format!("{count} times {bad:?}, {mode:?}");
                    keeper.system.state().bad_commits = vec![bad; count].into();
                    keeper.apply(mode, &mut log.log).expect(&case);
                    let state = keeper.system.state();
                    assert!(state.bad_commits.is_empty(), "{case}");
                    let open = state.there.permit_everything();
                    assert_eq!(open, mode == Mode::Normal, "{case}");
                    let complete = state.there.inventory() == protected;
                    assert_eq!(complete, mode == Mode::TunnelOnly, "{case}");
                }
            }
        }
        let text = log.text();
        let new_session = "trying again in a new session";
        assert_eq!(text.matches(new_session).count(), 18, "{text}");

        // Nothing helps: three attempts in each of the two sessions.
        keeper.system.state().failures = VecDeque::from([31; 9]);
        let error = keeper.apply(Mode::Proxy, &mut log.log).unwrap_err();
        assert!(error.starts_with("cannot apply the rules: "), "{error}");
        assert_eq!(keeper.system.state().failures.len(), 3);
        assert_eq!(keeper.applied, None);
        // The rules went with the old session.
        assert_eq!(
            keeper.system.state().there.inventory(),
            Inventory::default()
        );

        // The time for slow errors does not start again with the new session,
        // but one attempt is made there in any case.
        for (delay, attempts, pauses) in [(700, 3, 1), (2000, 2, 0)] {
            let mut keeper = started(&config, true, &mut log);
            keeper.system.state().failures = VecDeque::from([31; 9]);
            keeper.system.state().delay = Duration::from_millis(delay);
            assert!(keeper.apply(Mode::Proxy, &mut log.log).is_err());
            assert_eq!(keeper.system.state().failures.len(), 9 - attempts);
            assert_eq!(keeper.system.state().pauses.len(), pauses);
        }
    }

    #[test]
    fn slow_errors_are_not_repeated() {
        let mut fake = Fake::default();
        fake.state().failures = VecDeque::from([31; 9]);
        fake.state().delay = RETRY_LIMIT;
        let started = fake.now();
        let result = retry(
            &mut fake,
            started,
            |fake, _| fake.state().call(),
            |_| panic!("no second attempt"),
        );
        assert!(result.is_err());
        assert_eq!(fake.state().failures.len(), 8);
        assert!(fake.state().pauses.is_empty());
    }

    /// A keeper after the start of the service, with the tunnel up.
    fn started<'a>(config: &'a Config, session_only: bool, log: &mut TestLog) -> Keeper<'a, Fake> {
        started_without(&[], config, session_only, log)
    }

    /// The same when some programs are missing.
    fn started_without<'a>(
        absent: &[&str],
        config: &'a Config,
        session_only: bool,
        log: &mut TestLog,
    ) -> Keeper<'a, Fake> {
        let fake = Fake::default();
        fake.state().absent = absent.iter().map(PathBuf::from).collect();
        let mut keeper = Keeper::new(config, session_only, fake);
        keeper.install_baseline(&mut log.log).unwrap();
        keeper.see(up(), &mut log.log);
        keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap();
        keeper
    }

    /// All rules of "normal internet".
    fn normal(config: &Config) -> Plan {
        let policy = Policy::build(config, Mode::Normal, TunnelState::Down);
        Plan::build(&policy, &Environment::default())
    }

    /// A minute later.
    fn check(keeper: &mut Keeper<'_, Fake>, log: &mut TestLog) -> Result<(), String> {
        keeper.system.state().now += CHECK_INTERVAL;
        keeper.check(Mode::TunnelOnly, &mut log.log)
    }

    #[test]
    fn lost_filters_are_counted() {
        let installed = BaselineReport {
            persistent: 14,
            boot_time: 14,
            ..BaselineReport::default()
        };
        let there = |persistent, boot_time, dynamic| Inventory {
            persistent,
            boot_time,
            dynamic,
            ..Inventory::default()
        };
        let lost = |persistent, boot_time, session| Lost {
            persistent,
            boot_time,
            session,
        };
        let find = |found| Lost::find(&installed, 6, &found);
        assert_eq!(find(there(14, 14, 6)), None);
        // More than expected is not a loss.
        assert_eq!(find(there(15, 28, 7)), None);
        assert_eq!(find(there(13, 14, 6)), Some(lost(1, 0, 0)));
        assert_eq!(find(there(14, 0, 6)), Some(lost(0, 14, 0)));
        assert_eq!(find(there(14, 14, 5)), Some(lost(0, 0, 1)));
        // One kind does not make up for another.
        assert_eq!(find(there(0, 28, 20)), Some(lost(14, 0, 0)));
        assert!(!lost(0, 0, 1).baseline());
        assert!(lost(1, 0, 0).baseline() && lost(0, 1, 0).baseline());

        // Session-only: nothing persistent is expected.
        let none = BaselineReport::default();
        assert_eq!(Lost::find(&none, 20, &there(0, 0, 20)), None);
        // The boot-time copies could not be installed.
        let no_copies = BaselineReport {
            boot_time: 0,
            ..installed
        };
        assert_eq!(Lost::find(&no_copies, 6, &there(14, 0, 6)), None);
    }

    #[test]
    fn filters_are_checked_once_a_minute() {
        let config = config();
        let mut log = TestLog::new("interval");
        let mut keeper = started(&config, false, &mut log);
        let before = log.text();
        for _ in 0..90 {
            keeper.system.state().now += Duration::from_secs(2);
            keeper.check(Mode::TunnelOnly, &mut log.log).unwrap();
        }
        assert_eq!(keeper.system.state().checks, 3);
        // All there: nothing is touched and nothing is written.
        assert_eq!(keeper.system.state().baselines, 1);
        assert_eq!(keeper.system.state().sessions.len(), 1);
        assert_eq!(log.text(), before);
    }

    #[test]
    fn a_missing_baseline_is_installed_again() {
        let config = config();
        let mut log = TestLog::new("lost-baseline");
        let mut keeper = started(&config, false, &mut log);
        keeper.system.state().there.persistent -= 1;
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.state().baselines, 2);
        // The session is complete and stays.
        assert_eq!(keeper.system.state().sessions.len(), 1);
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.state().baselines, 2);
        let text = log.text();
        let missing = "filters are missing: 1 persistent, 0 boot-time, 0 session";
        assert_eq!(text.matches(missing).count(), 1, "{text}");
        assert_eq!(text.matches("baseline installed").count(), 2, "{text}");
    }

    #[test]
    fn everything_missing_is_installed_again() {
        let config = config();
        let mut log = TestLog::new("lost-all");
        let mut keeper = started(&config, false, &mut log);
        let complete = keeper.system.state().there.inventory();
        keeper.system.state().there = Objects::default();
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.state().there.inventory(), complete);

        // Without a baseline of its own the session has all rules.
        let mut keeper = started(&config, true, &mut log);
        let complete = keeper.system.state().there.inventory();
        keeper.system.state().there = Objects::default();
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.state().there.inventory(), complete);
        assert_eq!(keeper.system.state().baselines, 0);
    }

    #[test]
    fn unknown_filters_are_removed_within_a_minute() {
        let config = config();
        let mut log = TestLog::new("unknown");
        for session_only in [false, true] {
            let mut keeper = started(&config, session_only, &mut log);
            let complete = keeper.system.state().there.inventory();
            keeper.system.state().add_unknown(&normal(&config), false);
            assert!(keeper.system.state().there.permit_everything());
            check(&mut keeper, &mut log).unwrap();
            assert!(!keeper.system.state().there.permit_everything());
            assert_eq!(keeper.system.state().there.inventory(), complete);

            // Clean: the next check has nothing to do.
            check(&mut keeper, &mut log).unwrap();
            assert_eq!(keeper.system.state().sessions.len(), 2);

            // Those of another session stay, so the service ends.
            keeper.system.state().add_unknown(&normal(&config), true);
            assert!(check(&mut keeper, &mut log).is_err());
        }
        let text = log.text();
        assert_eq!(text.matches("unknown filters: ").count(), 4, "{text}");
    }

    #[test]
    fn missing_copies_for_the_boot_are_no_reason_to_repeat() {
        let config = config();
        let mut log = TestLog::new("boot-time");
        let mut keeper = started(&config, false, &mut log);
        // Gone, and they cannot be installed again: one attempt is enough.
        keeper.system.state().there.boot_time = 0;
        keeper.system.state().no_boot_time = true;
        for _ in 0..3 {
            check(&mut keeper, &mut log).unwrap();
        }
        assert_eq!(keeper.system.state().baselines, 2);
    }

    #[test]
    fn a_baseline_that_cannot_return_ends_the_service() {
        let config = config();
        let mut log = TestLog::new("no-return");
        let mut keeper = started(&config, false, &mut log);
        keeper.system.state().there = Objects::default();
        keeper.system.state().failures = VecDeque::from([31; 9]);
        let error = check(&mut keeper, &mut log).unwrap_err();
        assert!(
            error.starts_with("cannot install the baseline: "),
            "{error}"
        );
    }

    #[test]
    fn a_change_of_the_rules_brings_a_lost_baseline_back() {
        let config = config();
        let mut log = TestLog::new("no-sublayer");
        for code in [FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND] {
            let mut keeper = started(&config, false, &mut log);
            keeper.system.state().there = Objects::default();
            keeper.system.state().failures = VecDeque::from([code]);
            keeper.apply(Mode::Proxy, &mut log.log).unwrap();
            assert_eq!(keeper.system.state().baselines, 2);
            assert!(keeper.system.state().there.persistent > 0);
            check(&mut keeper, &mut log).unwrap();
            assert_eq!(keeper.system.state().baselines, 2);
        }

        // Other errors do not touch it.
        let mut keeper = started(&config, false, &mut log);
        keeper.system.state().failures = VecDeque::from([31]);
        keeper.apply(Mode::Proxy, &mut log.log).unwrap();
        assert_eq!(keeper.system.state().baselines, 1);
        // Nor is there one to install in session-only mode.
        let mut keeper = started(&config, true, &mut log);
        keeper.system.state().failures = VecDeque::from([FWP_E_SUBLAYER_NOT_FOUND; 9]);
        assert!(keeper.apply(Mode::Proxy, &mut log.log).is_err());
        assert_eq!(keeper.system.state().baselines, 0);
    }

    #[test]
    fn a_direct_app_gets_its_rules_when_it_turns_up() {
        let config = config();
        let mut log = TestLog::new("direct-app");
        let mut complete = started(&config, false, &mut log);
        let all = complete.system.inventory().unwrap();

        let mut keeper = started_without(&[GAME, DAEMON], &config, false, &mut log);
        assert_eq!(keeper.skipped_apps(), 2);
        let before = log.text();
        assert!(keeper.system.state().there.persistent < all.persistent);
        for _ in 0..3 {
            check(&mut keeper, &mut log).unwrap();
        }
        // Still missing: no change and not a word every minute.
        assert_eq!(keeper.system.state().baselines, 1);
        assert_eq!(keeper.system.state().sessions.len(), 1);
        assert_eq!(log.text(), before);

        keeper.system.state().absent.remove(Path::new(GAME));
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.state().baselines, 2);
        assert_eq!(keeper.system.state().sessions.len(), 1);
        assert_eq!(keeper.skipped_apps(), 1);
        assert_eq!(keeper.system.state().there.persistent, all.persistent);
        assert_eq!(keeper.system.state().there.boot_time, all.boot_time);
        assert!(log.text().contains("app game.exe found"));
        assert!(!log.text().contains(r"C:\games"));
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.state().baselines, 2);
    }

    #[test]
    fn a_complete_baseline_that_cannot_grow_is_no_reason_to_end() {
        let config = config();
        let mut log = TestLog::new("cannot-grow");
        let mut keeper = started_without(&[GAME], &config, false, &mut log);
        keeper.system.state().absent.clear();
        keeper.system.state().failures = VecDeque::from([31; 3]);
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.state().baselines, 1);
        assert_eq!(keeper.skipped_apps(), 1);
        assert!(log.text().contains("trying again in a minute"));
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.state().baselines, 2);
        assert_eq!(keeper.skipped_apps(), 0);
    }

    #[test]
    fn an_app_of_the_client_gets_its_rules_when_it_turns_up() {
        let config = config();
        let mut log = TestLog::new("client-app");
        let mut keeper = started_without(&[DAEMON], &config, false, &mut log);
        let before = keeper.system.state().there.dynamic.len();
        keeper.system.state().absent.clear();
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.state().sessions.len(), 2);
        assert_eq!(keeper.system.state().there.dynamic.len(), before + 4);
        assert_eq!(keeper.system.state().baselines, 1);
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.state().sessions.len(), 2);
    }

    #[test]
    fn a_program_of_two_rules_is_skipped_once() {
        let config = config();
        let mut log = TestLog::new("skipped-once");
        // DHCP needs it in the baseline, DNS in proxy mode in the session.
        let svchost = SYSTEM_SERVICES_APP;
        let mut keeper = started_without(&[svchost], &config, false, &mut log);
        keeper.see(NOT_SEEN, &mut log.log);
        keeper.apply(Mode::Proxy, &mut log.log).unwrap();
        assert_eq!(keeper.baseline.skipped_apps, [PathBuf::from(svchost)]);
        assert_eq!(keeper.session.skipped_apps, [PathBuf::from(svchost)]);
        assert_eq!(keeper.skipped_apps(), 1);
    }

    #[test]
    fn checks_may_fail_twice_in_a_row() {
        let config = config();
        let mut log = TestLog::new("failed-checks");
        let mut keeper = started(&config, false, &mut log);
        for _ in 0..3 {
            keeper.system.state().failing_checks = 2;
            for _ in 0..3 {
                check(&mut keeper, &mut log).unwrap();
            }
        }
        keeper.system.state().failing_checks = 3;
        check(&mut keeper, &mut log).unwrap();
        check(&mut keeper, &mut log).unwrap();
        let error = check(&mut keeper, &mut log).unwrap_err();
        assert!(error.starts_with("cannot check the filters: "), "{error}");
        assert_eq!(keeper.system.state().baselines, 1);
    }

    #[test]
    fn a_note_about_the_tunnel_is_written_once() {
        let config = config();
        let mut log = TestLog::new("notes");
        let mut keeper = Keeper::new(&config, false, Fake::default());
        let mut broken = up();
        broken.note = Some("cannot read the addresses".into());
        keeper.see(broken.clone(), &mut log.log);
        keeper.see(broken.clone(), &mut log.log);
        assert_eq!(log.text().matches("cannot read").count(), 1);
        keeper.see(up(), &mut log.log);
        keeper.see(broken, &mut log.log);
        assert_eq!(log.text().matches("cannot read").count(), 2);
    }
}
