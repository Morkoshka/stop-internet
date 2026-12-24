//! The firewall: keeps the filters of the current plan in the Base Filtering
//! Engine and replaces them atomically when the plan changes.

use std::collections::{BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf, Prefix};

use stopinet_core::policy::SYSTEM_SERVICES_APP;
use windows_sys::Win32::Foundation::{FWP_E_ALREADY_EXISTS, FWP_E_SUBLAYER_NOT_FOUND};

use crate::plan::{FilterSpec, Plan};
use crate::wfp::{AppId, Engine, Lifetime, Session, WfpError, unless_gone};

/// Result of applying a plan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyReport {
    /// Number of filters now active.
    pub filters: usize,
    /// Programs without their filters, because the file was not found. See
    /// [`app_exists`].
    pub skipped_apps: Vec<PathBuf>,
    /// Rules or filters that were left out, with the reason.
    pub warnings: Vec<String>,
}

/// Firewall backed by a dynamic WFP session.
///
/// Every filter disappears when the firewall is dropped or the process
/// exits, so a mistake cannot leave the machine offline.
#[derive(Debug)]
pub struct Firewall<S = Engine> {
    session: S,
    /// The provider belongs to the session. Then so does every filter that
    /// names it: the Base Filtering Engine lets no other session refer to it.
    standalone: bool,
    active: Vec<u64>,
}

impl Firewall {
    /// Opens a dynamic session and makes it [`standalone`](Self::standalone).
    pub fn open_dynamic() -> Result<Self, WfpError> {
        Self::standalone(Engine::open_dynamic()?)
    }
}

impl<S: Session> Firewall<S> {
    /// Registers the provider and the sublayer in the dynamic session
    /// itself, so that nothing of stop-internet outlives the process. Used
    /// by trials and by the service in session-only mode.
    ///
    /// Fails with `FWP_E_ALREADY_EXISTS` when the provider is already
    /// registered: by a running trial, or persistently by the service.
    pub fn standalone(session: S) -> Result<Self, WfpError> {
        session.transaction(|s| {
            s.add_provider(false)?;
            s.add_sublayer(false)
        })?;
        Ok(Self {
            session,
            standalone: true,
            active: Vec::new(),
        })
    }

    /// Takes the dynamic session for the session rules on top of the
    /// persistent baseline. The persistent provider and sublayer must exist,
    /// see [`install_baseline`](crate::persistent::install_baseline).
    pub fn attach(session: S) -> Result<Self, WfpError> {
        match session.sublayer()? {
            Some(Lifetime::Persistent) => {}
            None => {
                return Err(WfpError {
                    operation: "FwpmSubLayerGetByKey0",
                    code: FWP_E_SUBLAYER_NOT_FOUND as u32,
                });
            }
            // A trial owns the sublayer.
            Some(_) => {
                return Err(WfpError {
                    operation: "FwpmSubLayerGetByKey0",
                    code: FWP_E_ALREADY_EXISTS as u32,
                });
            }
        }
        Ok(Self {
            session,
            standalone: false,
            active: Vec::new(),
        })
    }

    /// Replaces the active filters with the filters of `plan` in one
    /// transaction. Previous filters that are already gone do not matter.
    ///
    /// On error the previous filters usually stay in place. But the change
    /// may have been made all the same, and then there are filters that are
    /// not among the active ones, such as those of "normal internet". The
    /// next change of a [`standalone`](Self::standalone) firewall removes
    /// them. An [attached](Self::attach) one must not be used after an error:
    /// dropping it removes them.
    pub fn apply(&mut self, plan: &Plan) -> Result<ApplyReport, WfpError> {
        let Resolved {
            apps,
            skipped,
            mut warnings,
        } = resolve_with(&plan.filters, |path| self.session.app(path));
        warnings.extend(plan.skipped.iter().map(|s| s.reason.clone()));

        let previous = &self.active;
        let added = self.session.transaction(|session| {
            for &id in previous {
                unless_gone(session.delete_filter(id))?;
            }
            if self.standalone {
                for id in session.dynamic_filters()? {
                    unless_gone(session.delete_filter(id))?;
                }
            }
            add_filters(session, &plan.filters, &apps, Lifetime::Dynamic)
        })?;

        self.active = added;
        Ok(ApplyReport {
            filters: self.active.len(),
            skipped_apps: skipped,
            warnings,
        })
    }
}

/// Whether a program that was skipped can get its filters now.
///
/// It is always `false` for a program on a network share: looking for it can
/// take many seconds when the server does not answer, too long to repeat in
/// a running service.
pub fn app_exists(path: &Path) -> bool {
    !on_a_share(path) && AppId::for_path(path).is_ok()
}

fn on_a_share(path: &Path) -> bool {
    matches!(
        path.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::UNC(..) | Prefix::VerbatimUNC(..))
    )
}

/// The executables that filters refer to.
#[derive(Debug)]
pub(crate) struct Resolved<T> {
    /// What was found out about each executable.
    pub(crate) apps: HashMap<PathBuf, T>,
    /// Executables that could not be resolved.
    pub(crate) skipped: Vec<PathBuf>,
    /// The same for the log, with the reason.
    pub(crate) warnings: Vec<String>,
}

/// Looks up the application ids of every executable the filters refer to.
/// Executables that cannot be resolved, usually because the file does not
/// exist, are reported and their filters are left out by [`add_filters`].
pub(crate) fn resolve_apps(filters: &[FilterSpec]) -> Resolved<AppId> {
    resolve_with(filters, AppId::for_path)
}

fn resolve_with<T>(
    filters: &[FilterSpec],
    look_up: impl Fn(&Path) -> Result<T, WfpError>,
) -> Resolved<T> {
    let paths: BTreeSet<&PathBuf> = filters.iter().filter_map(|f| f.app_path()).collect();
    let mut resolved = Resolved {
        apps: HashMap::new(),
        skipped: Vec::new(),
        warnings: Vec::new(),
    };
    for path in paths {
        match look_up(path) {
            Ok(id) => {
                resolved.apps.insert(path.clone(), id);
            }
            Err(error) => {
                resolved.warnings.push(format!(
                    "app {} skipped: {error}{}",
                    file_name(path),
                    lost_rules(filters, path)
                ));
                resolved.skipped.push(path.clone());
            }
        }
    }
    resolved
}

/// What stops working without the process of the Windows services. An app of
/// the configuration has one rule, named after itself, but here the name of
/// the program does not tell that the computer gets no address any more.
fn lost_rules(filters: &[FilterSpec], path: &Path) -> String {
    if path != Path::new(SYSTEM_SERVICES_APP) {
        return String::new();
    }
    let rules: BTreeSet<&str> = filters
        .iter()
        .filter(|f| f.app_path().is_some_and(|app| app == path))
        .map(|f| f.name.as_str())
        .collect();
    let rules: Vec<&str> = rules.into_iter().collect();
    format!("; missing without it: {}", rules.join(", "))
}

/// Adds the filters whose executables are resolved and returns their ids.
pub(crate) fn add_filters<S: Session>(
    session: &S,
    filters: &[FilterSpec],
    apps: &HashMap<PathBuf, S::App>,
    lifetime: Lifetime,
) -> Result<Vec<u64>, WfpError> {
    let mut added = Vec::with_capacity(filters.len());
    for spec in filters {
        if spec.app_path().is_some_and(|path| !apps.contains_key(path)) {
            continue;
        }
        added.push(session.add_filter(spec, apps, lifetime)?);
    }
    Ok(added)
}

/// Only the file name, so that messages do not reveal user folders.
pub fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

#[cfg(test)]
mod tests {
    use stopinet_core::config::Config;
    use stopinet_core::policy::{Mode, Policy, TunnelState};
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;

    use super::*;
    use crate::plan::Environment;

    fn filters() -> Vec<FilterSpec> {
        let config = Config::from_toml(
            r#"
[tunnel]
adapter_name = "vpn-tun"
driver = "Wintun"

[client]
tunnel_apps = ['C:\vpn\daemon.exe']

[direct]
apps = ['C:\Users\someone\game.exe']
"#,
        )
        .unwrap();
        let policy = Policy::build(&config, Mode::Proxy, TunnelState::Down);
        Plan::build(&policy, &Environment::default()).filters
    }

    fn not_found<T>(_: &Path) -> Result<T, WfpError> {
        Err(WfpError {
            operation: "FwpmGetAppIdFromFileName0",
            code: ERROR_FILE_NOT_FOUND,
        })
    }

    #[test]
    fn a_missing_app_is_skipped_without_its_folder() {
        let found = resolve_with(&filters(), |path| {
            if path.ends_with("game.exe") {
                not_found(path)
            } else {
                Ok(())
            }
        });
        assert_eq!(found.apps.len(), 1);
        let skipped = PathBuf::from(r"C:\Users\someone\game.exe");
        assert_eq!(found.skipped, [skipped]);
        let warnings = found.warnings;
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].starts_with("app game.exe skipped: "));
        assert!(!warnings[0].contains("someone"), "{warnings:?}");
        assert!(!warnings[0].contains("missing without it"), "{warnings:?}");
    }

    #[test]
    fn network_shares_are_told_from_local_disks() {
        for path in [r"\\server\share\app.exe", r"\\?\UNC\server\share\app.exe"] {
            assert!(on_a_share(Path::new(path)), "{path}");
        }
        for path in [r"C:\games\game.exe", r"\\?\C:\games\game.exe", "game.exe"] {
            assert!(!on_a_share(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn the_log_says_what_is_missing_without_the_windows_services() {
        let Resolved {
            apps,
            skipped,
            warnings,
        } = resolve_with::<()>(&filters(), not_found);
        assert!(apps.is_empty());
        // Two rules need it, but it is one program.
        assert_eq!(skipped.len(), 2, "{skipped:?}");
        assert!(skipped.contains(&SYSTEM_SERVICES_APP.into()));
        let system: Vec<_> = warnings
            .iter()
            .filter(|w| w.starts_with("app svchost.exe skipped"))
            .collect();
        assert_eq!(system.len(), 1, "{warnings:?}");
        assert!(system[0].contains("permit DHCP and DHCPv6"), "{system:?}");
        assert!(system[0].contains("permit Windows DNS client"));
        assert!(!warnings.iter().any(|w| w.contains("someone")));
    }
}
