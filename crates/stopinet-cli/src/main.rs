//! `stopinet` command-line tool.
//!
//! - `policy` prints the rules for a mode and a tunnel state; it changes
//!   nothing.
//! - `trial` applies the rules for a limited time through a dynamic WFP
//!   session; they disappear when the trial ends or the process exits.
//! - `install`, `uninstall`, `panic` and `status` manage the service, see
//!   [`manage`].
//! - `mode` switches the mode of the running service, see [`mode`].
//!
//! Every command takes only its own options, see [`options_of`].

mod files;
mod install;
mod manage;
mod mode;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use stopinet_core::SESSION_ONLY_ARG;
use stopinet_core::config::{self, Config};
use stopinet_core::policy::{Mode, Policy, TunnelState};
use stopinet_win::{Firewall, Plan, WfpError, observe_tunnel};

pub(crate) const USAGE: &str = "\
Usage:
  stopinet policy [--config <file>] [--mode tunnel|proxy|normal] [--tunnel up|down]
      Print the firewall rules for a mode and a tunnel state. Changes nothing.

  stopinet trial [--config <file>] [--mode tunnel|proxy] [--seconds <10-900>]
      Apply the rules temporarily (default 120 s) and follow the tunnel.
      The rules disappear when the time is over, on Ctrl+C or when the
      window is closed. Needs an elevated terminal.

  stopinet install [--config <file>] [--session-only]
      Copy the programs to C:\\Program Files\\stop-internet, the configuration
      to C:\\ProgramData\\stop-internet, register the service and start it.
      The tray icon starts at every sign-in and right away.
      Without --config the installed configuration is kept. With
      --session-only the service keeps nothing persistent: stopping it
      removes every filter. Run again to update, or to switch between
      session-only and persistent. If a step fails, the earlier version
      comes back.

  stopinet uninstall
      Stop and remove the service, every filter, the tray icon and the
      programs. The configuration and the log stay, and so do the programs
      if a filter cannot be removed.

  stopinet panic
      Emergency: stop the service and remove every filter, the persistent
      ones included. Protection returns when the service starts again.

  stopinet status [--config <file>]
      Show the service, its mode, the filters of stop-internet and the tunnel.

  stopinet mode tunnel|proxy|normal [--minutes <0-1440>]
      Switch the mode of the running service. normal turns protection off
      for --minutes, by default the first of normal_mode.durations_min in
      the configuration; 0 means until reboot, sleep or sign-in. normal
      needs an elevated terminal.

  stopinet --version
      Print the version of this program.

install, uninstall and panic need an elevated terminal.";

const DEFAULT_TRIAL_SECONDS: u64 = 120;
const TRIAL_SECONDS: std::ops::RangeInclusive<u64> = 10..=900;
const POLL_INTERVAL: Duration = Duration::from_millis(500);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.split_first() {
        Some((command, rest)) => run(command, rest),
        None => help(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: &str, args: &[String]) -> Result<(), String> {
    if command == "mode" {
        return mode::run(args);
    }
    let options = parse(command, args)?;
    match command {
        "policy" => policy(&options),
        "trial" => trial(&options),
        "install" => manage::install(&options),
        "uninstall" => manage::uninstall(),
        "panic" => manage::panic(),
        "status" => manage::status(&options),
        "-V" | "--version" => {
            println!("stopinet {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => help(),
    }
}

fn help() -> Result<(), String> {
    println!("{USAGE}");
    Ok(())
}

/// The options that a command takes. `None` for an unknown command, and for
/// `mode`, which reads its own.
fn options_of(command: &str) -> Option<&'static [&'static str]> {
    Some(match command {
        "policy" => &["--config", "--mode", "--tunnel"],
        "trial" => &["--config", "--mode", "--seconds"],
        "install" => &["--config", SESSION_ONLY_ARG],
        "status" => &["--config"],
        "uninstall" | "panic" | "-V" | "--version" | "-h" | "--help" | "help" => &[],
        _ => return None,
    })
}

/// Options shared by the commands.
#[derive(Debug, PartialEq)]
struct Options {
    /// `--config`, if given.
    config: Option<PathBuf>,
    mode: Mode,
    tunnel: TunnelState,
    seconds: u64,
    session_only: bool,
}

impl Options {
    /// The configuration to read: `--config` or the installed one.
    fn config_path(&self) -> &Path {
        self.config
            .as_deref()
            .unwrap_or(Path::new(config::DEFAULT_PATH))
    }
}

/// Reads the options of a command. One that the command does not take is an
/// error, so that nobody takes `uninstall --mode proxy` for something it is
/// not.
fn parse(command: &str, args: &[String]) -> Result<Options, String> {
    let allowed =
        options_of(command).ok_or_else(|| format!("unknown command '{command}'\n\n{USAGE}"))?;
    let mut options = Options {
        config: None,
        mode: Mode::TunnelOnly,
        tunnel: TunnelState::Down,
        seconds: DEFAULT_TRIAL_SECONDS,
        session_only: false,
    };
    let mut args = args.iter();
    while let Some(option) = args.next() {
        if !allowed.contains(&option.as_str()) {
            return Err(format!(
                "unknown option '{option}' for {command}\n\n{USAGE}"
            ));
        }
        if option == SESSION_ONLY_ARG {
            options.session_only = true;
            continue;
        }
        let value = args
            .next()
            .ok_or_else(|| format!("option '{option}' needs a value"))?;
        match option.as_str() {
            "--config" => options.config = Some(PathBuf::from(value)),
            "--mode" => options.mode = value.parse()?,
            "--tunnel" => options.tunnel = value.parse()?,
            "--seconds" => {
                options.seconds = value
                    .parse()
                    .ok()
                    .filter(|s| TRIAL_SECONDS.contains(s))
                    .ok_or_else(|| {
                        format!(
                            "--seconds must be between {} and {}",
                            TRIAL_SECONDS.start(),
                            TRIAL_SECONDS.end()
                        )
                    })?;
            }
            other => return Err(format!("unknown option '{other}'\n\n{USAGE}")),
        }
    }
    Ok(options)
}

fn policy(options: &Options) -> Result<(), String> {
    let config = Config::load(options.config_path()).map_err(|e| e.to_string())?;
    let policy = Policy::build(&config, options.mode, options.tunnel);

    println!("mode: {:?}, tunnel: {:?}", options.mode, options.tunnel);
    println!("rules, highest precedence first:");
    for (index, rule) in policy.rules().iter().enumerate() {
        println!("{:>3}  {rule}", index + 1);
    }
    Ok(())
}

fn trial(options: &Options) -> Result<(), String> {
    if options.mode == Mode::Normal {
        return Err("a trial needs a protected mode: tunnel or proxy".into());
    }
    let config = Config::load(options.config_path()).map_err(|e| e.to_string())?;
    let mut firewall = Firewall::open_dynamic().map_err(explain)?;

    println!(
        "stop-internet trial: mode {:?}, adapter \"{}\".",
        options.mode, config.tunnel.adapter_name
    );
    println!(
        "All rules are temporary: they disappear after {} s, on Ctrl+C or when this window is closed.\n",
        options.seconds
    );

    let started = Instant::now();
    let deadline = started + Duration::from_secs(options.seconds);
    // Filters are rebuilt only when the tunnel state, adapter or addresses change;
    // a changed note alone is just printed.
    let mut applied: Option<(TunnelState, Option<u64>, Vec<IpAddr>)> = None;
    let mut last_note: Option<String> = None;

    while Instant::now() < deadline {
        let now = observe_tunnel(&config.tunnel);
        let elapsed = started.elapsed().as_secs();

        let key = (now.state, now.luid, now.addresses.clone());
        let changed = applied.as_ref() != Some(&key);
        if changed {
            let policy = Policy::build(&config, options.mode, now.state);
            let plan = Plan::build(&policy, &now.environment());
            let report = firewall.apply(&plan).map_err(explain)?;

            let state = match now.state {
                TunnelState::Up => "up",
                TunnelState::Down => "down",
            };
            println!(
                "[{elapsed:>4}s] tunnel {state}: {} filters active",
                report.filters
            );
            for line in &report.warnings {
                println!("         note: {line}");
            }
            applied = Some(key);
        }

        if now.note != last_note {
            if let Some(note) = &now.note {
                if changed {
                    println!("         note: {note}");
                } else {
                    println!("[{elapsed:>4}s] note: {note}");
                }
            }
            last_note = now.note;
        }
        thread::sleep(POLL_INTERVAL);
    }

    drop(firewall);
    println!(
        "[{:>4}s] trial over, all rules removed.",
        started.elapsed().as_secs()
    );
    Ok(())
}

fn explain(error: WfpError) -> String {
    if error.is_access_denied() {
        "administrator rights are needed: run this from an elevated terminal".into()
    } else if error.is_already_exists() {
        format!("another stop-internet trial or service is already active ({error})")
    } else {
        error.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every option with a value that is right for it.
    const OPTIONS: [(&str, Option<&str>); 5] = [
        ("--config", Some("some.toml")),
        ("--mode", Some("proxy")),
        ("--tunnel", Some("up")),
        ("--seconds", Some("60")),
        (SESSION_ONLY_ARG, None),
    ];

    fn read(command: &str, args: &[&str]) -> Result<Options, String> {
        let args: Vec<String> = args.iter().map(|&arg| arg.into()).collect();
        parse(command, &args)
    }

    #[test]
    fn every_command_takes_only_its_own_options() {
        for (command, expected) in [
            ("policy", &["--config", "--mode", "--tunnel"][..]),
            ("trial", &["--config", "--mode", "--seconds"]),
            ("install", &["--config", SESSION_ONLY_ARG]),
            ("status", &["--config"]),
            ("uninstall", &[]),
            ("panic", &[]),
            ("--version", &[]),
            ("-V", &[]),
            ("--help", &[]),
            ("-h", &[]),
            ("help", &[]),
        ] {
            assert!(read(command, &[]).is_ok(), "{command}");
            for (option, value) in OPTIONS {
                let args: Vec<&str> = [option].into_iter().chain(value).collect();
                let result = read(command, &args);
                if expected.contains(&option) {
                    assert!(result.is_ok(), "{command} {args:?}: {result:?}");
                } else {
                    let error = result.unwrap_err();
                    assert!(
                        error.starts_with(&format!("unknown option '{option}' for {command}\n")),
                        "{error}"
                    );
                }
            }
            for extra in ["proxy", "--help", "--force", ""] {
                assert!(read(command, &[extra]).is_err(), "{command} {extra:?}");
            }
        }
    }

    #[test]
    fn options_are_read() {
        let trial = read(
            "trial",
            &["--config", "my.toml", "--mode", "proxy", "--seconds", "60"],
        )
        .unwrap();
        assert_eq!(trial.config_path(), Path::new("my.toml"));
        assert_eq!((trial.mode, trial.seconds), (Mode::Proxy, 60));
        let policy = read("policy", &["--tunnel", "up"]).unwrap();
        assert_eq!(policy.tunnel, TunnelState::Up);
        assert_eq!(policy.config_path(), Path::new(config::DEFAULT_PATH));
        assert!(read("install", &[SESSION_ONLY_ARG]).unwrap().session_only);
        assert!(!read("install", &[]).unwrap().session_only);
    }

    #[test]
    fn a_missing_or_wrong_value_is_an_error() {
        for (command, args) in [
            ("install", &["--config"][..]),
            ("install", &[SESSION_ONLY_ARG, "--config"]),
            ("policy", &["--tunnel", "sideways"]),
            ("policy", &["--mode", "off"]),
            ("trial", &["--seconds", "9"]),
            ("trial", &["--seconds", "901"]),
            ("trial", &["--seconds", "soon"]),
        ] {
            assert!(read(command, args).is_err(), "{command} {args:?}");
        }
    }

    #[test]
    fn unknown_commands_are_refused() {
        for command in ["", "remove", "--session-only", "Panic"] {
            let error = read(command, &[]).unwrap_err();
            assert!(
                error.starts_with(&format!("unknown command '{command}'")),
                "{error}"
            );
        }
    }

    #[test]
    fn the_usage_names_every_command_and_option() {
        for command in [
            "policy",
            "trial",
            "install",
            "uninstall",
            "panic",
            "status",
            "--version",
        ] {
            let usage = USAGE
                .split("\n\n")
                .map(str::trim_start)
                .map(|block| block.trim_start_matches("Usage:\n").trim_start())
                .find(|block| block.split_whitespace().nth(1) == Some(command))
                .unwrap_or_else(|| panic!("{command} is not in the usage"));
            for option in options_of(command).unwrap() {
                assert!(usage.contains(option), "{command} {option}");
            }
        }
    }
}
