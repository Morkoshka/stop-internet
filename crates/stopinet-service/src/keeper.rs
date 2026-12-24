//! Keeps the filters in line with the mode and the tunnel.
//!
//! The [`Keeper`] decides what has to be in the Base Filtering Engine and
//! what to do when a call fails. It reaches Windows only through [`System`],
//! so that the tests can put a stand-in there.

use std::net::IpAddr;
use std::thread;
use std::time::{Duration, Instant};

use stopinet_core::config::Config;
use stopinet_core::policy::{Mode, Policy, Scope, TunnelState};
use stopinet_win::persistent;
use stopinet_win::{
    ApplyReport, BaselineReport, Environment, Firewall, Observation, Plan, WfpError,
};

use crate::log::Log;

/// Pauses before the second and the third attempt to change the filters.
const RETRY_PAUSES: [Duration; 2] = [Duration::from_millis(200), Duration::from_millis(500)];

/// No further attempt after this time, because an attempt can take long by
/// itself. Until one succeeds, the previous rules hold, and those of "normal
/// internet" permit everything. Giving up is the safer end: the session
/// closes with the service, and the baseline blocks.
const RETRY_LIMIT: Duration = Duration::from_secs(2);

/// What the keeper needs from Windows.
pub trait System {
    /// Installs the persistent rules of the plan, replacing earlier ones.
    fn install_baseline(&mut self, plan: &Plan) -> Result<BaselineReport, WfpError>;
    /// Replaces the filters of the dynamic session with those of the plan.
    fn apply(&mut self, plan: &Plan) -> Result<ApplyReport, WfpError>;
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

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn pause(&mut self, time: Duration) {
        thread::sleep(time);
    }
}

/// What the session rules depend on: mode, tunnel state, adapter and its
/// addresses.
type Situation = (Mode, TunnelState, Option<u64>, Vec<IpAddr>);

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
}

impl<'a, S: System> Keeper<'a, S> {
    /// Changes nothing yet. The tunnel counts as down until
    /// [`see`](Self::see).
    pub fn new(config: &'a Config, session_only: bool, system: S) -> Self {
        Self {
            config,
            session_only,
            system,
            seen: Observation {
                state: TunnelState::Down,
                luid: None,
                addresses: Vec::new(),
                note: None,
            },
            applied: None,
        }
    }

    /// The tunnel as last seen.
    pub fn tunnel(&self) -> TunnelState {
        self.seen.state
    }

    /// Installs the persistent part of the policy. It is the same for every
    /// mode and tunnel state. In session-only mode there is none.
    pub fn install_baseline(&mut self, log: &mut Log) -> Result<(), String> {
        if self.session_only {
            return Ok(());
        }
        let policy = Policy::build(self.config, Mode::TunnelOnly, TunnelState::Down);
        let plan = Plan::build(&policy, &Environment::default());
        let report = retry(
            &mut self.system,
            |system| system.install_baseline(&plan),
            |error| {
                log.write(format_args!(
                    "cannot install the baseline, trying again: {error}"
                ));
            },
        )
        .map_err(|e| format!("cannot install the baseline: {}", explain(&e)))?;
        log.write(format_args!(
            "baseline installed: {} persistent filters, {} boot-time copies",
            report.persistent, report.boot_time
        ));
        write_notes(&report.warnings, log);
        Ok(())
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
        let report = retry(
            &mut self.system,
            |system| system.apply(&plan),
            |error| {
                log.write(format_args!(
                    "cannot apply the rules, trying again: {error}"
                ));
            },
        )
        .map_err(|e| format!("cannot apply the rules: {}", explain(&e)))?;
        log.write(format_args!(
            "mode {mode:?}, tunnel {}: {} filters in the session",
            self.seen.state.word(),
            report.filters
        ));
        write_notes(&report.warnings, log);
        self.applied = Some(situation);
        Ok(())
    }
}

/// Tries a change up to three times, with short pauses. `failed` hears about
/// every error that is followed by another attempt.
fn retry<S: System, T>(
    system: &mut S,
    mut attempt: impl FnMut(&mut S) -> Result<T, WfpError>,
    mut failed: impl FnMut(&WfpError),
) -> Result<T, WfpError> {
    let started = system.now();
    for pause in RETRY_PAUSES {
        match attempt(system) {
            Err(error) if system.now() + pause < started + RETRY_LIMIT => failed(&error),
            result => return result,
        }
        system.pause(pause);
    }
    attempt(system)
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
    use std::path::PathBuf;

    use super::*;

    const LUID: u64 = 7;

    /// The Base Filtering Engine of the tests.
    #[derive(Debug)]
    struct Fake {
        now: Instant,
        /// Error codes of the next calls that change filters.
        failures: VecDeque<u32>,
        /// Time that every such call takes.
        delay: Duration,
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
    }

    impl System for Fake {
        fn install_baseline(&mut self, plan: &Plan) -> Result<BaselineReport, WfpError> {
            self.call()?;
            self.baselines += 1;
            assert_eq!(plan, &plan.only(Scope::Persistent));
            Ok(BaselineReport {
                persistent: plan.filters.len(),
                boot_time: plan.filters.len(),
                warnings: Vec::new(),
            })
        }

        fn apply(&mut self, plan: &Plan) -> Result<ApplyReport, WfpError> {
            self.call()?;
            self.sessions.push(plan.clone());
            Ok(ApplyReport {
                filters: plan.filters.len(),
                warnings: Vec::new(),
            })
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

    fn config() -> Config {
        Config::from_toml(
            r#"
[tunnel]
adapter_name = "vpn-tun"
driver = "Wintun"

[client]
tunnel_apps = ['C:\vpn\daemon.exe']

[direct]
apps = ['C:\games\game.exe']
"#,
        )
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
        let result = retry(&mut fake, Fake::call, |_| panic!("no second attempt"));
        assert!(result.is_err());
        assert_eq!(fake.failures.len(), 8);
        assert!(fake.pauses.is_empty());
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
