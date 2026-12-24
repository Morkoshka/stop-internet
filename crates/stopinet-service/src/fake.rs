//! Stand-ins for the tests of the service: the Base Filtering Engine, the
//! log and a configuration.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use stopinet_core::config::Config;
use stopinet_core::policy::{Scope, TunnelState};
use stopinet_win::{ApplyReport, BaselineReport, Inventory, Observation, Plan, WfpError};

use crate::keeper::System;
use crate::log::Log;

const LUID: u64 = 7;

/// The Base Filtering Engine of the tests.
#[derive(Debug)]
pub struct Fake {
    pub now: Instant,
    /// Error codes of the next calls that change filters.
    pub failures: VecDeque<u32>,
    /// Time that every such call takes.
    pub delay: Duration,
    /// The boot-time copies cannot be installed.
    pub no_boot_time: bool,
    /// Programs whose files are missing.
    pub absent: BTreeSet<PathBuf>,
    /// Filters in place.
    pub there: Inventory,
    /// The next checks fail.
    pub failing_checks: usize,
    pub checks: usize,
    pub baselines: usize,
    /// Plans of the session, the last one is in place.
    pub sessions: Vec<Plan>,
    pub pauses: Vec<Duration>,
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
    pub fn call(&mut self) -> Result<(), WfpError> {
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
