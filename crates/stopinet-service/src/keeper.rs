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
use stopinet_win::{
    ApplyReport, BaselineReport, Environment, Firewall, Inventory, Observation, Plan, WfpError,
};

use crate::log::Log;

/// Pauses before the second and the third attempt to change the filters.
const RETRY_PAUSES: [Duration; 2] = [Duration::from_millis(200), Duration::from_millis(500)];

/// No further attempt after this time, because an attempt can take long by
/// itself. Until one succeeds, the previous rules hold, and those of "normal
/// internet" permit everything. Giving up is the safer end: the session
/// closes with the service, and the baseline blocks.
const RETRY_LIMIT: Duration = Duration::from_secs(2);

/// How often the filters are checked, see [`Keeper::check`].
const CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Checks that may fail in a row. After that the service cannot know what is
/// in place and starts over.
const MAX_FAILED_CHECKS: u32 = 3;

/// What the keeper needs from Windows.
pub trait System {
    /// Installs the persistent rules of the plan, replacing earlier ones.
    fn install_baseline(&mut self, plan: &Plan) -> Result<BaselineReport, WfpError>;
    /// Replaces the filters of the dynamic session with those of the plan.
    fn apply(&mut self, plan: &Plan) -> Result<ApplyReport, WfpError>;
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
pub struct Windows {
    session_only: bool,
    /// Opened with the first rules: a session on top of the baseline needs
    /// the baseline to be there.
    firewall: Option<Firewall>,
}

impl Windows {
    /// Opens nothing yet.
    pub fn new(session_only: bool) -> Self {
        Self {
            session_only,
            firewall: None,
        }
    }
}

impl System for Windows {
    fn install_baseline(&mut self, plan: &Plan) -> Result<BaselineReport, WfpError> {
        persistent::install_baseline(plan)
    }

    fn apply(&mut self, plan: &Plan) -> Result<ApplyReport, WfpError> {
        let firewall = match &mut self.firewall {
            Some(firewall) => firewall,
            closed => closed.insert(if self.session_only {
                Firewall::open_dynamic()?
            } else {
                Firewall::attach()?
            }),
        };
        firewall.apply(plan)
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
pub struct Keeper<'a, S> {
    config: &'a Config,
    session_only: bool,
    system: S,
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
            seen: NOT_SEEN,
            applied: None,
            baseline: BaselineReport::default(),
            session: ApplyReport::default(),
            next_check,
            failed_checks: 0,
        }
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
        let report = retry(
            &mut self.system,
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
        // Session rules need the sublayer of the baseline. When it is gone,
        // the baseline is gone too and nothing blocks, so it comes first.
        let baseline = (!self.session_only).then(|| self.baseline_plan());
        let mut installed = None;
        let result = retry(
            &mut self.system,
            |system, previous| {
                if let Some(baseline) = &baseline
                    && previous.is_some_and(WfpError::is_foundation_missing)
                {
                    installed = Some(system.install_baseline(baseline)?);
                }
                system.apply(&plan)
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

    /// Once a minute looks whether the filters are still there, and puts them
    /// back if another program removed them. Programs that were not found
    /// get their filters when they have turned up. Call it as often as
    /// convenient.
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
        let baseline_apps = self.found(&self.baseline.skipped_apps);
        let session_apps = self.found(&self.session.skipped_apps);
        for app in baseline_apps.union(&session_apps) {
            log.write(format_args!("app {} found", file_name(app)));
        }

        if lost.is_some_and(Lost::baseline) || !baseline_apps.is_empty() {
            self.install_baseline(log)?;
        }
        if lost.is_some_and(|l| l.session > 0) || !session_apps.is_empty() {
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

/// Tries a change up to three times, with short pauses. An attempt gets the
/// error of the previous one. `failed` hears about every error that is
/// followed by another attempt.
fn retry<S: System, T>(
    system: &mut S,
    mut attempt: impl FnMut(&mut S, Option<&WfpError>) -> Result<T, WfpError>,
    mut failed: impl FnMut(&WfpError),
) -> Result<T, WfpError> {
    let started = system.now();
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
    use std::fs;

    use stopinet_core::policy::SYSTEM_SERVICES_APP;

    use super::*;

    const LUID: u64 = 7;
    const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
    const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;

    /// The Base Filtering Engine of the tests.
    #[derive(Debug)]
    struct Fake {
        now: Instant,
        /// Error codes of the next calls that change filters.
        failures: VecDeque<u32>,
        /// Time that every such call takes.
        delay: Duration,
        /// The boot-time copies cannot be installed.
        no_boot_time: bool,
        /// Programs whose files are missing.
        absent: BTreeSet<PathBuf>,
        /// Filters in place.
        there: Inventory,
        /// The next checks fail.
        failing_checks: usize,
        checks: usize,
        baselines: usize,
        /// Plans of the session, the last one is in place.
        sessions: Vec<Plan>,
        pauses: Vec<Duration>,
    }

    impl Default for Fake {
        fn default() -> Self {
            Self {
                now: Instant::now(),
                failures: VecDeque::new(),
                delay: Duration::ZERO,
                no_boot_time: false,
                absent: BTreeSet::new(),
                there: Inventory::default(),
                failing_checks: 0,
                checks: 0,
                baselines: 0,
                sessions: Vec::new(),
                pauses: Vec::new(),
            }
        }
    }

    impl Fake {
        fn call(&mut self) -> Result<(), WfpError> {
            self.now += self.delay;
            match self.failures.pop_front() {
                Some(code) => Err(WfpError {
                    operation: "FwpmTest0",
                    code,
                }),
                None => Ok(()),
            }
        }

        /// Filters of the plan that can be installed, and the programs that
        /// the others need.
        fn resolve(&self, plan: &Plan) -> (usize, Vec<PathBuf>) {
            let missing = |path: &PathBuf| self.absent.contains(path);
            let skipped: Vec<&PathBuf> = plan
                .filters
                .iter()
                .filter_map(|f| f.app_path())
                .filter(|path| missing(path))
                .collect();
            let apps: BTreeSet<&PathBuf> = skipped.iter().copied().collect();
            (
                plan.filters.len() - skipped.len(),
                apps.into_iter().cloned().collect(),
            )
        }
    }

    impl System for Fake {
        fn install_baseline(&mut self, plan: &Plan) -> Result<BaselineReport, WfpError> {
            self.call()?;
            self.baselines += 1;
            assert_eq!(plan, &plan.only(Scope::Persistent));
            let (filters, skipped_apps) = self.resolve(plan);
            self.there.persistent = filters;
            self.there.boot_time = if self.no_boot_time { 0 } else { filters };
            Ok(BaselineReport {
                persistent: self.there.persistent,
                boot_time: self.there.boot_time,
                skipped_apps,
                warnings: Vec::new(),
            })
        }

        fn apply(&mut self, plan: &Plan) -> Result<ApplyReport, WfpError> {
            self.call()?;
            self.sessions.push(plan.clone());
            let (filters, skipped_apps) = self.resolve(plan);
            self.there.dynamic = filters;
            Ok(ApplyReport {
                filters,
                skipped_apps,
                warnings: Vec::new(),
            })
        }

        fn inventory(&mut self) -> Result<Inventory, WfpError> {
            self.checks += 1;
            if self.failing_checks > 0 {
                self.failing_checks -= 1;
                return Err(WfpError {
                    operation: "FwpmTest0",
                    code: 31,
                });
            }
            Ok(self.there.clone())
        }

        fn app_exists(&self, path: &Path) -> bool {
            !self.absent.contains(path)
        }

        fn now(&self) -> Instant {
            self.now
        }

        fn pause(&mut self, time: Duration) {
            self.now += time;
            self.pauses.push(time);
        }
    }

    /// A log in the temporary folder, deleted at the end of the test.
    struct TestLog {
        path: PathBuf,
        log: Log,
    }

    impl TestLog {
        fn new(test: &str) -> Self {
            let name = format!("stopinet-keeper-{test}-{}.log", std::process::id());
            let path = std::env::temp_dir().join(name);
            let _ = fs::remove_file(&path);
            Self {
                log: Log::open(&path),
                path,
            }
        }

        fn text(&self) -> String {
            fs::read_to_string(&self.path).unwrap()
        }
    }

    impl Drop for TestLog {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    const DAEMON: &str = r"C:\vpn\daemon.exe";
    const GAME: &str = r"C:\games\game.exe";

    fn config() -> Config {
        Config::from_toml(&format!(
            r#"
[tunnel]
adapter_name = "vpn-tun"
driver = "Wintun"

[client]
tunnel_apps = ['{DAEMON}']

[direct]
apps = ['{GAME}']
"#
        ))
        .unwrap()
    }

    fn up() -> Observation {
        Observation {
            state: TunnelState::Up,
            luid: Some(LUID),
            addresses: vec![IpAddr::from([10, 6, 7, 1])],
            note: None,
        }
    }

    #[test]
    fn rules_are_rebuilt_only_when_something_changed() {
        let config = config();
        let mut log = TestLog::new("rebuild");
        let mut keeper = Keeper::new(&config, false, Fake::default());
        keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap();
        keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap();
        assert_eq!(keeper.system.sessions.len(), 1);
        assert_eq!(keeper.tunnel(), TunnelState::Down);

        keeper.see(up(), &mut log.log);
        assert_eq!(keeper.tunnel(), TunnelState::Up);
        keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap();
        keeper.see(up(), &mut log.log);
        keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap();
        assert_eq!(keeper.system.sessions.len(), 2);

        // The mode alone, with the same look at the tunnel.
        keeper.apply(Mode::Normal, &mut log.log).unwrap();
        assert_eq!(keeper.system.sessions.len(), 3);

        // Happ gives the adapter its address a moment after bringing it up.
        let mut moved = up();
        moved.addresses = vec![IpAddr::from([10, 6, 7, 2])];
        keeper.see(moved, &mut log.log);
        keeper.apply(Mode::Normal, &mut log.log).unwrap();
        assert_eq!(keeper.system.sessions.len(), 4);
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
            assert_eq!(keeper.system.baselines, usize::from(!session_only));
            let has_baseline = keeper.system.sessions[0]
                .filters
                .iter()
                .any(|f| f.scope == Scope::Persistent);
            assert_eq!(has_baseline, session_only);
        }
    }

    #[test]
    fn one_error_does_not_end_the_service() {
        let config = config();
        let mut log = TestLog::new("one-error");
        let mut keeper = Keeper::new(&config, false, Fake::default());
        keeper.system.failures = VecDeque::from([31]);
        keeper.install_baseline(&mut log.log).unwrap();
        assert_eq!(keeper.system.baselines, 1);
        keeper.system.failures = VecDeque::from([31, 31]);
        keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap();
        assert_eq!(keeper.system.sessions.len(), 1);
        assert_eq!(
            keeper.system.pauses,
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
        keeper.apply(Mode::Normal, &mut log.log).unwrap();
        keeper.system.failures = VecDeque::from([31; 9]);
        let error = keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap_err();
        assert!(error.starts_with("cannot apply the rules: "), "{error}");
        // Three attempts, and the change does not count as made.
        assert_eq!(keeper.system.failures.len(), 6);
        assert_eq!(keeper.applied.as_ref().unwrap().0, Mode::Normal);
        assert!(keeper.install_baseline(&mut log.log).is_err());
        assert_eq!(keeper.system.failures.len(), 3);
    }

    #[test]
    fn slow_errors_are_not_repeated() {
        let mut fake = Fake {
            failures: VecDeque::from([31; 9]),
            delay: RETRY_LIMIT,
            ..Fake::default()
        };
        let result = retry(
            &mut fake,
            |fake, _| fake.call(),
            |_| panic!("no second attempt"),
        );
        assert!(result.is_err());
        assert_eq!(fake.failures.len(), 8);
        assert!(fake.pauses.is_empty());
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
        let fake = Fake {
            absent: absent.iter().map(PathBuf::from).collect(),
            ..Fake::default()
        };
        let mut keeper = Keeper::new(config, session_only, fake);
        keeper.install_baseline(&mut log.log).unwrap();
        keeper.see(up(), &mut log.log);
        keeper.apply(Mode::TunnelOnly, &mut log.log).unwrap();
        keeper
    }

    /// A minute later.
    fn check(keeper: &mut Keeper<'_, Fake>, log: &mut TestLog) -> Result<(), String> {
        keeper.system.now += CHECK_INTERVAL;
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
            keeper.system.now += Duration::from_secs(2);
            keeper.check(Mode::TunnelOnly, &mut log.log).unwrap();
        }
        assert_eq!(keeper.system.checks, 3);
        // All there: nothing is touched and nothing is written.
        assert_eq!(keeper.system.baselines, 1);
        assert_eq!(keeper.system.sessions.len(), 1);
        assert_eq!(log.text(), before);
    }

    #[test]
    fn a_missing_baseline_is_installed_again() {
        let config = config();
        let mut log = TestLog::new("lost-baseline");
        let mut keeper = started(&config, false, &mut log);
        keeper.system.there.persistent -= 1;
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.baselines, 2);
        // The session is complete and stays.
        assert_eq!(keeper.system.sessions.len(), 1);
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.baselines, 2);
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
        let complete = keeper.system.there.clone();
        keeper.system.there = Inventory::default();
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.there, complete);

        // Without a baseline of its own the session has all rules.
        let mut keeper = started(&config, true, &mut log);
        let complete = keeper.system.there.clone();
        keeper.system.there = Inventory::default();
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.there, complete);
        assert_eq!(keeper.system.baselines, 0);
    }

    #[test]
    fn missing_copies_for_the_boot_are_no_reason_to_repeat() {
        let config = config();
        let mut log = TestLog::new("boot-time");
        let mut keeper = started(&config, false, &mut log);
        // Gone, and they cannot be installed again: one attempt is enough.
        keeper.system.there.boot_time = 0;
        keeper.system.no_boot_time = true;
        for _ in 0..3 {
            check(&mut keeper, &mut log).unwrap();
        }
        assert_eq!(keeper.system.baselines, 2);
    }

    #[test]
    fn a_baseline_that_cannot_return_ends_the_service() {
        let config = config();
        let mut log = TestLog::new("no-return");
        let mut keeper = started(&config, false, &mut log);
        keeper.system.there = Inventory::default();
        keeper.system.failures = VecDeque::from([31; 9]);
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
            keeper.system.there = Inventory::default();
            keeper.system.failures = VecDeque::from([code]);
            keeper.apply(Mode::Proxy, &mut log.log).unwrap();
            assert_eq!(keeper.system.baselines, 2);
            assert!(keeper.system.there.persistent > 0);
            check(&mut keeper, &mut log).unwrap();
            assert_eq!(keeper.system.baselines, 2);
        }

        // Other errors do not touch it.
        let mut keeper = started(&config, false, &mut log);
        keeper.system.failures = VecDeque::from([31]);
        keeper.apply(Mode::Proxy, &mut log.log).unwrap();
        assert_eq!(keeper.system.baselines, 1);
        // Nor is there one to install in session-only mode.
        let mut keeper = started(&config, true, &mut log);
        keeper.system.failures = VecDeque::from([FWP_E_SUBLAYER_NOT_FOUND; 3]);
        assert!(keeper.apply(Mode::Proxy, &mut log.log).is_err());
        assert_eq!(keeper.system.baselines, 0);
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
        assert!(keeper.system.there.persistent < all.persistent);
        for _ in 0..3 {
            check(&mut keeper, &mut log).unwrap();
        }
        // Still missing: no change and not a word every minute.
        assert_eq!(keeper.system.baselines, 1);
        assert_eq!(keeper.system.sessions.len(), 1);
        assert_eq!(log.text(), before);

        keeper.system.absent.remove(Path::new(GAME));
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.baselines, 2);
        assert_eq!(keeper.system.sessions.len(), 1);
        assert_eq!(keeper.skipped_apps(), 1);
        assert_eq!(keeper.system.there.persistent, all.persistent);
        assert_eq!(keeper.system.there.boot_time, all.boot_time);
        assert!(log.text().contains("app game.exe found"));
        assert!(!log.text().contains(r"C:\games"));
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.baselines, 2);
    }

    #[test]
    fn an_app_of_the_client_gets_its_rules_when_it_turns_up() {
        let config = config();
        let mut log = TestLog::new("client-app");
        let mut keeper = started_without(&[DAEMON], &config, false, &mut log);
        let before = keeper.system.there.dynamic;
        keeper.system.absent.clear();
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.sessions.len(), 2);
        assert_eq!(keeper.system.there.dynamic, before + 4);
        assert_eq!(keeper.system.baselines, 1);
        check(&mut keeper, &mut log).unwrap();
        assert_eq!(keeper.system.sessions.len(), 2);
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
            keeper.system.failing_checks = 2;
            for _ in 0..3 {
                check(&mut keeper, &mut log).unwrap();
            }
        }
        keeper.system.failing_checks = 3;
        check(&mut keeper, &mut log).unwrap();
        check(&mut keeper, &mut log).unwrap();
        let error = check(&mut keeper, &mut log).unwrap_err();
        assert!(error.starts_with("cannot check the filters: "), "{error}");
        assert_eq!(keeper.system.baselines, 1);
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
