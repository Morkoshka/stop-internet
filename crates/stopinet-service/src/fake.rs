//! Stand-ins for the tests of the service: the Base Filtering Engine, the
//! log and a configuration.

use std::cell::{RefCell, RefMut};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use stopinet_core::config::Config;
use stopinet_core::policy::{Action, Scope, TunnelState};
use stopinet_win::plan::FilterSpec;
use stopinet_win::wfp::Session;
use stopinet_win::{BaselineReport, Inventory, Lifetime, Observation, Plan, WfpError};

use crate::keeper::System;
use crate::log::Log;

const LUID: u64 = 7;
/// A session that is not from the service.
const FOREIGN: u64 = 0;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_GEN_FAILURE: u32 = 31;
pub const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
pub const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
pub const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
pub const FWP_E_WRONG_SESSION: u32 = 0x8032_000C;
const FWP_E_NO_TXN_IN_PROGRESS: u32 = 0x8032_000D;
const FWP_E_TXN_IN_PROGRESS: u32 = 0x8032_000E;

fn failed<T>(code: u32) -> Result<T, WfpError> {
    Err(WfpError {
        operation: "FwpmTest0",
        code,
    })
}

/// Windows as the tests see it. Its [`State`] is shared with the clones and
/// with the sessions that the service opens, so do not hold it while the
/// service works.
#[derive(Debug, Clone, Default)]
pub struct Fake(Rc<RefCell<State>>);

impl Fake {
    pub fn state(&self) -> RefMut<'_, State> {
        self.0.borrow_mut()
    }
}

/// The Base Filtering Engine, the clock and the files.
#[derive(Debug)]
pub struct State {
    pub now: Instant,
    /// Error codes of the next calls that change filters. Nothing changes
    /// then.
    pub failures: VecDeque<u32>,
    /// The next commits report an error.
    pub bad_commits: VecDeque<BadCommit>,
    /// The next lists of dynamic filters cannot be read.
    pub failing_lists: usize,
    /// The lists still show what the same transaction has deleted.
    pub stale_lists: bool,
    /// Calls of any kind that fail.
    pub faults: Option<Faults>,
    /// Sessions stay open when the service closes them.
    pub stuck_sessions: bool,
    /// The error for deleting a filter of another session.
    pub foreign_filter: u32,
    /// Time that every call that changes filters takes.
    pub delay: Duration,
    /// The boot-time copies cannot be installed.
    pub no_boot_time: bool,
    /// Programs whose files are missing.
    pub absent: BTreeSet<PathBuf>,
    /// Objects in place.
    pub there: Objects,
    /// The next checks fail.
    pub failing_checks: usize,
    pub checks: usize,
    pub baselines: usize,
    /// Dynamic filters after every change of the session rules.
    pub sessions: Vec<Vec<FilterSpec>>,
    pub pauses: Vec<Duration>,
    /// What was in place during each of them.
    pub there_in_pauses: Vec<Inventory>,
    /// The last id given to a session or a filter.
    last_id: u64,
}

impl Default for State {
    fn default() -> Self {
        Self {
            now: Instant::now(),
            failures: VecDeque::new(),
            bad_commits: VecDeque::new(),
            failing_lists: 0,
            stale_lists: false,
            faults: None,
            stuck_sessions: false,
            foreign_filter: FWP_E_WRONG_SESSION,
            delay: Duration::ZERO,
            no_boot_time: false,
            absent: BTreeSet::new(),
            there: Objects::default(),
            failing_checks: 0,
            checks: 0,
            baselines: 0,
            sessions: Vec::new(),
            pauses: Vec::new(),
            there_in_pauses: Vec::new(),
            last_id: 0,
        }
    }
}

/// What a commit has done when it reports an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadCommit {
    /// Made the changes all the same.
    Made,
    /// Dropped the changes.
    Dropped,
    /// Nothing: the transaction is still open.
    LeftOpen,
}

/// Calls that report an error, one after the other. The search for a program
/// is not among them: without the program its filters are left out.
#[derive(Debug, Clone, Copy)]
pub struct Faults {
    /// Number of calls before them.
    pub after: usize,
    pub count: usize,
    /// They do their work all the same.
    pub done: bool,
}

/// What stop-internet has in the Base Filtering Engine.
#[derive(Debug, Clone, Default)]
pub struct Objects {
    provider: Option<Owner>,
    sublayer: Option<Owner>,
    /// Number of persistent filters.
    pub persistent: usize,
    /// Number of boot-time copies.
    pub boot_time: usize,
    /// Filters of the dynamic sessions.
    pub dynamic: Vec<DynamicFilter>,
}

/// What a provider or a sublayer lives with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owner {
    Baseline,
    /// The dynamic session with this id.
    Session(u64),
}

#[derive(Debug, Clone)]
pub struct DynamicFilter {
    id: u64,
    session: u64,
    spec: FilterSpec,
}

impl Objects {
    pub fn inventory(&self) -> Inventory {
        let lifetime = |owner| match owner {
            Owner::Baseline => Lifetime::Persistent,
            Owner::Session(_) => Lifetime::Dynamic,
        };
        Inventory {
            provider: self.provider.map(lifetime),
            sublayer: self.sublayer.map(lifetime),
            persistent: self.persistent,
            boot_time: self.boot_time,
            dynamic: self.dynamic.len(),
        }
    }

    /// The rules of the dynamic sessions.
    pub fn rules(&self) -> Vec<FilterSpec> {
        self.dynamic.iter().map(|f| f.spec.clone()).collect()
    }

    /// Number of dynamic filters that are not from the service.
    pub fn foreign(&self) -> usize {
        let foreign = |f: &&DynamicFilter| f.session == FOREIGN;
        self.dynamic.iter().filter(foreign).count()
    }

    /// The rule of "normal internet" is in place.
    pub fn permit_everything(&self) -> bool {
        self.dynamic
            .iter()
            .any(|f| f.spec.action == Action::Permit && f.spec.conditions.is_empty())
    }
}

impl State {
    pub fn call(&mut self) -> Result<(), WfpError> {
        self.now += self.delay;
        self.failures.pop_front().map_or(Ok(()), failed)
    }

    /// Does the work of a call, unless it is one of the [`Faults`].
    fn carry_out<T>(
        &mut self,
        work: impl FnOnce(&mut Self) -> Result<T, WfpError>,
    ) -> Result<T, WfpError> {
        let Some(faults) = &mut self.faults else {
            return work(self);
        };
        if faults.after > 0 {
            faults.after -= 1;
            return work(self);
        }
        let done = faults.done;
        faults.count -= 1;
        if faults.count == 0 {
            self.faults = None;
        }
        if done {
            work(self)?;
        }
        failed(ERROR_GEN_FAILURE)
    }

    fn new_id(&mut self) -> u64 {
        self.last_id += 1;
        self.last_id
    }

    /// Adds the filters of a plan without the knowledge of the service: to
    /// its own session or to another one.
    pub fn add_unknown(&mut self, plan: &Plan, foreign: bool) {
        let session = if foreign {
            FOREIGN
        } else {
            self.there.dynamic[0].session
        };
        for spec in &plan.filters {
            let filter = DynamicFilter {
                id: self.new_id(),
                session,
                spec: spec.clone(),
            };
            self.there.dynamic.push(filter);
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
    type Session = FakeSession;

    fn install_baseline(&mut self, plan: &Plan) -> Result<BaselineReport, WfpError> {
        self.state().carry_out(|state| {
            state.call()?;
            if matches!(state.there.provider, Some(Owner::Session(_))) {
                return failed(FWP_E_ALREADY_EXISTS);
            }
            state.baselines += 1;
            assert_eq!(plan, &plan.only(Scope::Persistent));
            let (filters, skipped_apps) = state.resolve(plan);
            state.there.provider = Some(Owner::Baseline);
            state.there.sublayer = Some(Owner::Baseline);
            state.there.persistent = filters;
            state.there.boot_time = if state.no_boot_time { 0 } else { filters };
            Ok(BaselineReport {
                persistent: state.there.persistent,
                boot_time: state.there.boot_time,
                skipped_apps,
                warnings: Vec::new(),
            })
        })
    }

    fn open_session(&mut self) -> Result<FakeSession, WfpError> {
        let id = self.state().carry_out(|state| Ok(state.new_id()))?;
        Ok(FakeSession {
            id,
            before: RefCell::default(),
            state: Rc::clone(&self.0),
        })
    }

    fn inventory(&mut self) -> Result<Inventory, WfpError> {
        self.state().carry_out(|state| {
            state.checks += 1;
            if state.failing_checks > 0 {
                state.failing_checks -= 1;
                return failed(ERROR_GEN_FAILURE);
            }
            Ok(state.there.inventory())
        })
    }

    fn app_exists(&self, path: &Path) -> bool {
        !self.state().absent.contains(path)
    }

    fn now(&self) -> Instant {
        self.state().now
    }

    fn pause(&mut self, time: Duration) {
        let mut state = self.state();
        state.now += time;
        state.pauses.push(time);
        let there = state.there.inventory();
        state.there_in_pauses.push(there);
    }
}

/// A dynamic session, with the rules that WFP has for them: its objects go
/// away with it, and it can neither delete nor refer to those of another
/// session.
#[derive(Debug)]
pub struct FakeSession {
    id: u64,
    /// What was there before the open transaction.
    before: RefCell<Option<Objects>>,
    state: Rc<RefCell<State>>,
}

impl FakeSession {
    fn call<T>(&self, work: impl FnOnce(&mut State) -> Result<T, WfpError>) -> Result<T, WfpError> {
        self.state.borrow_mut().carry_out(work)
    }

    fn roll_back(&self, state: &mut State) {
        if let Some(before) = self.before.take() {
            state.there = before;
        }
    }

    /// Whether a new filter can refer to a provider or a sublayer.
    fn refer(&self, to: Option<Owner>, not_found: u32) -> Result<(), WfpError> {
        match to {
            None => failed(not_found),
            Some(Owner::Session(id)) if id != self.id => failed(FWP_E_WRONG_SESSION),
            Some(_) => Ok(()),
        }
    }
}

impl Session for FakeSession {
    type App = ();

    fn begin(&self) -> Result<(), WfpError> {
        self.call(|state| {
            state.call()?;
            if self.before.borrow().is_some() {
                return failed(FWP_E_TXN_IN_PROGRESS);
            }
            self.before.replace(Some(state.there.clone()));
            Ok(())
        })
    }

    fn commit(&self) -> Result<(), WfpError> {
        self.call(|state| {
            let Some(before) = self.before.take() else {
                return failed(FWP_E_NO_TXN_IN_PROGRESS);
            };
            let bad = state.bad_commits.pop_front();
            match bad {
                Some(BadCommit::LeftOpen) => {
                    self.before.replace(Some(before));
                }
                Some(BadCommit::Dropped) => state.there = before,
                // Not the transaction that only registers the provider.
                _ if state.there.provider == before.provider => {
                    let rules = state.there.rules();
                    state.sessions.push(rules);
                }
                _ => {}
            }
            bad.map_or(Ok(()), |_| failed(ERROR_GEN_FAILURE))
        })
    }

    fn abort(&self) {
        // Nobody hears about an error here.
        let _ = self.call(|state| {
            self.roll_back(state);
            Ok(())
        });
    }

    fn app(&self, path: &Path) -> Result<(), WfpError> {
        if self.state.borrow().absent.contains(path) {
            return failed(ERROR_FILE_NOT_FOUND);
        }
        Ok(())
    }

    fn add_provider(&self, persistent: bool) -> Result<(), WfpError> {
        assert!(!persistent, "not in a dynamic session");
        self.call(|State { there, .. }| {
            if there.provider.is_some() {
                return failed(FWP_E_ALREADY_EXISTS);
            }
            there.provider = Some(Owner::Session(self.id));
            Ok(())
        })
    }

    fn add_sublayer(&self, persistent: bool) -> Result<(), WfpError> {
        assert!(!persistent, "not in a dynamic session");
        self.call(|State { there, .. }| {
            self.refer(there.provider, FWP_E_PROVIDER_NOT_FOUND)?;
            if there.sublayer.is_some() {
                return failed(FWP_E_ALREADY_EXISTS);
            }
            there.sublayer = Some(Owner::Session(self.id));
            Ok(())
        })
    }

    fn sublayer(&self) -> Result<Option<Lifetime>, WfpError> {
        self.call(|state| Ok(state.there.inventory().sublayer))
    }

    fn add_filter(
        &self,
        spec: &FilterSpec,
        apps: &HashMap<PathBuf, ()>,
        lifetime: Lifetime,
    ) -> Result<u64, WfpError> {
        assert_eq!(lifetime, Lifetime::Dynamic, "not in a dynamic session");
        assert!(spec.app_path().is_none_or(|app| apps.contains_key(app)));
        self.call(|state| {
            self.refer(state.there.provider, FWP_E_PROVIDER_NOT_FOUND)?;
            self.refer(state.there.sublayer, FWP_E_SUBLAYER_NOT_FOUND)?;
            let id = state.new_id();
            state.there.dynamic.push(DynamicFilter {
                id,
                session: self.id,
                spec: spec.clone(),
            });
            Ok(id)
        })
    }

    fn delete_filter(&self, id: u64) -> Result<(), WfpError> {
        self.call(|state| {
            let dynamic = &mut state.there.dynamic;
            let Some(index) = dynamic.iter().position(|f| f.id == id) else {
                return failed(FWP_E_FILTER_NOT_FOUND);
            };
            if dynamic[index].session != self.id {
                return failed(state.foreign_filter);
            }
            dynamic.remove(index);
            Ok(())
        })
    }

    fn dynamic_filters(&self) -> Result<Vec<u64>, WfpError> {
        let in_transaction = self.before.borrow().is_some();
        assert!(in_transaction, "the list may be out of date");
        self.call(|state| {
            if state.failing_lists > 0 {
                state.failing_lists -= 1;
                return failed(ERROR_GEN_FAILURE);
            }
            let before = self.before.borrow();
            let there = match &*before {
                Some(before) if state.stale_lists => before,
                _ => &state.there,
            };
            Ok(there.dynamic.iter().map(|f| f.id).collect())
        })
    }
}

impl Drop for FakeSession {
    fn drop(&mut self) {
        let state = &mut *self.state.borrow_mut();
        self.roll_back(state);
        if state.stuck_sessions {
            return;
        }
        let there = &mut state.there;
        there.dynamic.retain(|f| f.session != self.id);
        for owner in [&mut there.provider, &mut there.sublayer] {
            owner.take_if(|owner| *owner == Owner::Session(self.id));
        }
    }
}

/// A log in the temporary folder, deleted at the end of the test.
pub struct TestLog {
    path: PathBuf,
    pub log: Log,
}

impl TestLog {
    pub fn new(test: &str) -> Self {
        let name = format!("stopinet-keeper-{test}-{}.log", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = fs::remove_file(&path);
        Self {
            log: Log::open(&path),
            path,
        }
    }

    pub fn text(&self) -> String {
        fs::read_to_string(&self.path).unwrap()
    }
}

impl Drop for TestLog {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub const DAEMON: &str = r"C:\vpn\daemon.exe";
pub const GAME: &str = r"C:\games\game.exe";

pub fn config() -> Config {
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

pub fn up() -> Observation {
    Observation {
        state: TunnelState::Up,
        luid: Some(LUID),
        addresses: vec![IpAddr::from([10, 6, 7, 1])],
        note: None,
    }
}
