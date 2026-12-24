//! What the service does between start and stop.
//!
//! 1. Load the configuration.
//! 2. Install the persistent baseline (unless session-only) and open a
//!    dynamic WFP session for the session rules.
//! 3. Serve the named pipe for the tray icon and the CLI.
//! 4. Follow the tunnel adapter and its addresses, through notifications
//!    about interfaces and addresses and a periodic check, and the mode
//!    chosen by the user, and rebuild the session rules when either
//!    changes. "Normal internet" ends when its time is up, when the machine
//!    goes to sleep or wakes up and when a user logs on.
//! 5. On stop, close the dynamic session and then the pipe. The baseline
//!    keeps blocking (unless session-only).

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use stopinet_core::config::Config;
use stopinet_core::control::{Choice, Refusal, Selection};
use stopinet_core::protocol::{PIPE_NAME, Request, Response, Status};
use stopinet_win::{Caller, NetworkWatch, Observation, PipeServer, observe_tunnel};

use crate::keeper::{Keeper, System, Windows};
use crate::log::Log;

/// Safety net for missed notifications. It is also how often a timed
/// "normal internet" is checked, so it may end this much late.
const CHECK_INTERVAL: Duration = Duration::from_secs(2);

/// How long the pipe server waits for the main loop to carry out a request.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(5);

/// What the main loop reacts to.
#[derive(Debug)]
pub enum Event {
    /// The service control manager asks the service to stop.
    Stop,
    /// The machine is about to sleep or hibernate. The sender takes word that
    /// the rules for it are in place.
    Sleep(Sender<()>),
    /// The machine woke up from sleep or hibernation.
    Wake,
    /// A user logged on.
    Logon,
    /// An IP interface or a unicast address appeared, disappeared or
    /// changed.
    Network,
    /// A client of the named pipe sent a request.
    Request(Command),
}

/// A request from the named pipe, with the way back to its client.
#[derive(Debug)]
pub struct Command {
    /// What the client asks for.
    pub request: Request,
    /// Who asks.
    pub caller: Caller,
    /// Takes the answer.
    pub reply: Sender<Response>,
}

/// How the service was started.
#[derive(Debug, Clone)]
pub struct Options {
    /// Configuration file.
    pub config: PathBuf,
    /// Keep every filter in the dynamic session; install nothing persistent.
    pub session_only: bool,
}

/// Runs the service until [`Event::Stop`]. `running` is called once the
/// filters are in place. An error means the service must exit with a
/// failure, so that the service control manager restarts it.
pub fn run(
    options: &Options,
    log: &mut Log,
    sender: Sender<Event>,
    events: &Receiver<Event>,
    running: impl FnOnce(),
) -> Result<(), String> {
    let config = Config::load(&options.config).map_err(|e| e.to_string())?;
    log.write(format_args!(
        "configuration loaded, tunnel adapter \"{}\"",
        config.tunnel.adapter_name
    ));

    if options.session_only {
        log.write(
            "session-only mode: nothing persistent, all filters go away when the service stops",
        );
    }
    let mut keeper = Keeper::new(&config, options.session_only, Windows);
    keeper.install_baseline(log)?;

    let network_sender = sender.clone();
    let watch = match NetworkWatch::start(move || {
        let _ = network_sender.send(Event::Network);
    }) {
        Ok(watch) => Some(watch),
        Err(error) => {
            log.write(format_args!(
                "no network notifications ({error}), checking every {} s",
                CHECK_INTERVAL.as_secs()
            ));
            None
        }
    };

    let mut service = Service {
        config: &config,
        selection: Selection::default(),
        keeper,
    };
    service.round(Vec::new(), observe_tunnel(&config.tunnel), log)?;
    let inbox = Inbox::new(sender);
    let pipe = serve_pipe(inbox.clone(), log);
    running();
    log.write("running");

    let result = loop {
        let Some(batch) = next(events) else {
            break Ok(());
        };
        // One look at the adapters is enough for all events of the round.
        let tunnel = observe_tunnel(&config.tunnel);
        if let Err(error) = service.round(batch, tunnel, log) {
            break Err(error);
        }
    };

    shut_down(service, &inbox, events, pipe);
    drop(watch);
    result?;
    log.write(if options.session_only {
        "stopped, all filters removed"
    } else {
        "stopped, session rules removed, the baseline keeps blocking"
    });
    Ok(())
}

/// The mode chosen by the user and the filters that follow it.
struct Service<'a, S: System> {
    config: &'a Config,
    selection: Selection,
    keeper: Keeper<'a, S>,
}

impl<S: System> Service<'_, S> {
    /// One round of the main loop: carries out the events in the order they
    /// came, so that a request from before a wake-up does not outlive it, and
    /// brings the filters in line with the mode and the tunnel.
    fn round(
        &mut self,
        events: Vec<Event>,
        tunnel: Observation,
        log: &mut Log,
    ) -> Result<(), String> {
        if self.selection.expire(Instant::now()) {
            log.write("normal internet time is up, mode TunnelOnly");
        }
        self.keeper.see(tunnel, log);
        for event in events {
            match event {
                Event::Sleep(ready) => {
                    self.reset("going to sleep", log)?;
                    let _ = ready.send(());
                }
                Event::Wake => self.reset("woke up", log)?,
                Event::Logon => self.reset("user logged on", log)?,
                Event::Request(command) => self.answer(&command, log)?,
                // The look at the tunnel is all that they need.
                Event::Network | Event::Stop => {}
            }
        }
        self.keeper.apply(self.selection.mode(), log)?;
        self.keeper.check(self.selection.mode(), log)
    }

    /// Ends "normal internet". The rules are in place when it returns.
    fn reset(&mut self, why: &str, log: &mut Log) -> Result<(), String> {
        self.selection.reset();
        log.write(format_args!("{why}, mode {:?}", self.selection.mode()));
        self.keeper.apply(self.selection.mode(), log)
    }

    /// Carries out a request. The new rules are in place before the client
    /// hears about them.
    fn answer(&mut self, command: &Command, log: &mut Log) -> Result<(), String> {
        let result = carry_out(&mut self.selection, command, Instant::now(), log);
        self.keeper.apply(self.selection.mode(), log)?;
        let response = match result {
            Ok(()) => Response::Status(Status {
                mode: self.selection.mode(),
                tunnel: self.keeper.tunnel(),
                left: self.selection.remaining(Instant::now()),
                durations: self.config.normal_mode.durations_min.clone(),
                skipped: self.keeper.skipped_apps(),
                version: Some(env!("CARGO_PKG_VERSION").into()),
            }),
            Err(refusal) => Response::Refused(refusal),
        };
        let _ = command.reply.send(response);
        Ok(())
    }
}

/// Ends the service, also after an error. The session goes first and with it
/// the rules of "normal internet". Then nobody carries out requests any
/// more, so they are dropped, those that come later too, and no client waits
/// in vain. The pipe finishes with its client before it closes: one that
/// waits would hold up the restart after an error for [`ANSWER_TIMEOUT`], and
/// until the restart a session-only service leaves the network open.
fn shut_down<S, P>(service: S, inbox: &Inbox, events: &Receiver<Event>, pipe: P) {
    drop(service);
    inbox.close(events);
    drop(pipe);
}

/// The way of the requests from the named pipe to the main loop. It is
/// closed when the main loop has ended.
#[derive(Debug, Clone)]
struct Inbox(Arc<Mutex<Option<Sender<Event>>>>);

impl Inbox {
    fn new(sender: Sender<Event>) -> Self {
        Self(Arc::new(Mutex::new(Some(sender))))
    }

    /// Returns `false` if nobody is left to take the event.
    fn send(&self, event: Event) -> bool {
        let sender = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        sender.as_ref().is_some_and(|s| s.send(event).is_ok())
    }

    /// Drops what is in the queue and lets nothing in any more. Nothing can
    /// come in between, because the lock is held for both.
    fn close(&self, events: &Receiver<Event>) {
        let mut sender = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *sender = None;
        for _ in events.try_iter() {}
    }
}

/// Tells the main loop that the machine is about to sleep and waits until the
/// rules for it are in place, but no longer than `wait`. Returns whether they
/// are; if not, the wake-up ends "normal internet".
pub fn before_sleep(sender: &Sender<Event>, wait: Duration) -> bool {
    let (ready, done) = mpsc::channel();
    sender.send(Event::Sleep(ready)).is_ok() && done.recv_timeout(wait).is_ok()
}

/// Starts the named pipe. Without it the service still protects, so a
/// failure is only logged.
fn serve_pipe(inbox: Inbox, log: &mut Log) -> Option<PipeServer> {
    let handler = move |line: &str, caller: Caller| {
        let response = match Request::parse(line) {
            Ok(request) => forward(&inbox, request, caller),
            Err(_) => Response::Refused(Refusal::BadRequest),
        };
        response.to_string()
    };
    match PipeServer::start(PIPE_NAME, handler) {
        Ok(server) => Some(server),
        Err(error) => {
            log.write(format_args!(
                "named pipe not available ({error}): the tray icon and `stopinet mode` \
                 will not work until the service restarts"
            ));
            None
        }
    }
}

/// Hands a request to the main loop and waits for the answer.
fn forward(inbox: &Inbox, request: Request, caller: Caller) -> Response {
    let (reply, answer) = mpsc::channel();
    let command = Command {
        request,
        caller,
        reply,
    };
    if !inbox.send(Event::Request(command)) {
        return Response::Refused(Refusal::Unavailable);
    }
    answer
        .recv_timeout(ANSWER_TIMEOUT)
        .unwrap_or(Response::Refused(Refusal::Unavailable))
}

/// Applies a mode change and logs it. A status request changes nothing.
fn carry_out(
    selection: &mut Selection,
    command: &Command,
    now: Instant,
    log: &mut Log,
) -> Result<(), Refusal> {
    let Request::Choose(choice) = command.request else {
        return Ok(());
    };
    let result = selection.choose(choice, command.caller.admin, now);
    match (result, choice) {
        (Ok(()), Choice::Normal { minutes: 0 }) => {
            log.write("normal internet until reboot, sleep or logon, asked by an administrator");
        }
        (Ok(()), Choice::Normal { minutes }) => log.write(format_args!(
            "normal internet for {minutes} min, asked by an administrator"
        )),
        (Ok(()), choice) => log.write(format_args!("mode {:?} asked", choice.mode())),
        (Err(Refusal::NotElevated), _) => {
            log.write("normal internet refused: the client is not an elevated administrator");
        }
        (Err(refusal), _) => log.write(format_args!("request refused: {refusal:?}")),
    }
    result
}

/// Waits for the next event or the periodic check, then takes every event
/// already queued, so that a burst of notifications costs one check. `None`
/// means stop; the other events do not matter then.
fn next(events: &Receiver<Event>) -> Option<Vec<Event>> {
    let first = match events.recv_timeout(CHECK_INTERVAL) {
        Ok(event) => Some(event),
        Err(RecvTimeoutError::Timeout) => None,
        Err(RecvTimeoutError::Disconnected) => return None,
    };
    let mut batch = Vec::new();
    for event in first.into_iter().chain(events.try_iter()) {
        match event {
            Event::Stop => return None,
            Event::Network => {}
            event => batch.push(event),
        }
    }
    Some(batch)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::mpsc::TryRecvError;
    use std::thread;

    use stopinet_core::policy::{Mode, TunnelState};

    use super::*;
    use crate::fake::{Fake, TestLog, config, up};

    const USER: Caller = Caller { admin: false };
    const ADMIN: Caller = Caller { admin: true };
    const NORMAL: Request = Request::Choose(Choice::Normal { minutes: 0 });

    fn command(request: Request) -> (Command, Receiver<Response>) {
        let (reply, answer) = mpsc::channel();
        let command = Command {
            request,
            caller: USER,
            reply,
        };
        (command, answer)
    }

    /// The service after its start, with the tunnel up.
    fn service<'a>(config: &'a Config, log: &mut TestLog) -> Service<'a, Fake> {
        let mut keeper = Keeper::new(config, false, Fake::default());
        keeper.install_baseline(&mut log.log).unwrap();
        let mut service = Service {
            config,
            selection: Selection::default(),
            keeper,
        };
        service.round(Vec::new(), up(), &mut log.log).unwrap();
        service
    }

    /// A request of an administrator as an event, and its answer.
    fn ask(request: Request) -> (Event, Receiver<Response>) {
        let (mut command, answer) = command(request);
        command.caller = ADMIN;
        (Event::Request(command), answer)
    }

    /// Mode of the rules in place, as far as the tests need it.
    fn permits_everything(service: &mut Service<'_, Fake>) -> bool {
        service.keeper.system().state().there.permit_everything()
    }

    #[test]
    fn normal_internet_ends_before_the_machine_sleeps() {
        let config = config();
        let mut log = TestLog::new("sleep");
        let mut service = service(&config, &mut log);
        let (normal, answer) = ask(NORMAL);
        service.round(vec![normal], up(), &mut log.log).unwrap();
        assert!(matches!(
            answer.try_recv(),
            Ok(Response::Status(Status {
                mode: Mode::Normal,
                tunnel: TunnelState::Up,
                ..
            }))
        ));
        assert!(permits_everything(&mut service));

        let (ready, done) = mpsc::channel();
        service
            .round(vec![Event::Sleep(ready)], up(), &mut log.log)
            .unwrap();
        assert_eq!(done.try_recv(), Ok(()));
        assert!(!permits_everything(&mut service));
        assert!(log.text().contains("going to sleep, mode TunnelOnly"));
    }

    #[test]
    fn sleep_a_wake_up_and_a_logon_end_normal_internet_only() {
        let config = config();
        let mut log = TestLog::new("resets");
        let mut service = service(&config, &mut log);
        let resets: [fn() -> Event; 3] = [
            || Event::Sleep(mpsc::channel().0),
            || Event::Wake,
            || Event::Logon,
        ];
        for reset in resets {
            let round = vec![ask(NORMAL).0, reset()];
            service.round(round, up(), &mut log.log).unwrap();
            assert_eq!(service.selection.mode(), Mode::TunnelOnly);
            assert!(!permits_everything(&mut service));

            let round = vec![ask(Request::Choose(Choice::Proxy)).0, reset()];
            service.round(round, up(), &mut log.log).unwrap();
            assert_eq!(service.selection.mode(), Mode::Proxy);
        }
    }

    #[test]
    fn events_are_carried_out_in_their_order() {
        let config = config();
        let mut log = TestLog::new("order");
        let mut service = service(&config, &mut log);
        // Chosen after the wake-up, it stays; from before, it does not.
        let round = vec![Event::Wake, ask(NORMAL).0];
        service.round(round, up(), &mut log.log).unwrap();
        assert_eq!(service.selection.mode(), Mode::Normal);
        let round = vec![ask(NORMAL).0, Event::Wake];
        service.round(round, up(), &mut log.log).unwrap();
        assert_eq!(service.selection.mode(), Mode::TunnelOnly);
    }

    #[test]
    fn nobody_hears_of_rules_that_are_not_in_place() {
        let config = config();
        let mut log = TestLog::new("no-rules");
        let mut service = service(&config, &mut log);
        service.keeper.system().state().failures = [31; 9].into();
        let (proxy, answer) = ask(Request::Choose(Choice::Proxy));
        assert!(service.round(vec![proxy], up(), &mut log.log).is_err());
        assert!(answer.recv().is_err());

        let (normal, _) = ask(NORMAL);
        service.keeper.system().state().failures.clear();
        service.round(vec![normal], up(), &mut log.log).unwrap();
        service.keeper.system().state().failures = [31; 9].into();
        let (ready, done) = mpsc::channel();
        let sleep = vec![Event::Sleep(ready)];
        assert!(service.round(sleep, up(), &mut log.log).is_err());
        assert!(done.recv().is_err());
    }

    #[test]
    fn the_rules_go_before_the_pipe_closes() {
        /// Notes when it is dropped, and whether a client still waits then.
        struct Part<'a>(
            &'a str,
            &'a RefCell<Vec<(String, bool)>>,
            &'a Receiver<Response>,
        );
        impl Drop for Part<'_> {
            fn drop(&mut self) {
                let waits = self.2.try_recv() == Err(TryRecvError::Empty);
                self.1.borrow_mut().push((self.0.into(), waits));
            }
        }
        let (sender, events) = mpsc::channel();
        let (event, answer) = ask(Request::Status);
        sender.send(event).unwrap();
        let order = RefCell::new(Vec::new());
        shut_down(
            Part("rules", &order, &answer),
            &Inbox::new(sender),
            &events,
            Part("pipe", &order, &answer),
        );
        assert_eq!(
            order.into_inner(),
            [("rules".to_owned(), true), ("pipe".to_owned(), false)]
        );
    }

    #[test]
    fn a_client_that_comes_too_late_does_not_hold_up_the_end() {
        /// A pipe that gets one more request while it closes.
        struct Pipe<'a>(&'a Inbox, &'a RefCell<Option<Response>>);
        impl Drop for Pipe<'_> {
            fn drop(&mut self) {
                *self.1.borrow_mut() = Some(forward(self.0, Request::Status, USER));
            }
        }
        // The control handler of the service still has a sender.
        let (sender, events) = mpsc::channel();
        let inbox = Inbox::new(sender.clone());
        let answer = RefCell::new(None);
        let started = Instant::now();
        shut_down((), &inbox, &events, Pipe(&inbox, &answer));
        assert!(started.elapsed() < ANSWER_TIMEOUT);
        let refused = Response::Refused(Refusal::Unavailable);
        assert_eq!(answer.into_inner(), Some(refused));
        drop(sender);
    }

    #[test]
    fn going_to_sleep_waits_for_the_rules_but_not_for_long() {
        let (sender, events) = mpsc::channel();
        let main_loop = thread::spawn(move || {
            let Ok(Event::Sleep(ready)) = events.recv() else {
                panic!("expected sleep");
            };
            ready.send(()).unwrap();
            events
        });
        assert!(before_sleep(&sender, Duration::from_secs(60)));

        // The main loop is busy.
        let events = main_loop.join().unwrap();
        assert!(!before_sleep(&sender, Duration::from_millis(1)));
        // It has stopped.
        drop(events);
        assert!(!before_sleep(&sender, Duration::from_secs(60)));
    }

    #[test]
    fn a_burst_of_events_is_one_check() {
        let (sender, events) = mpsc::channel();
        for _ in 0..5 {
            sender.send(Event::Network).unwrap();
        }
        sender.send(Event::Wake).unwrap();
        let batch = next(&events).unwrap();
        assert!(matches!(batch.as_slice(), [Event::Wake]), "{batch:?}");
        assert!(events.try_recv().is_err());
    }

    #[test]
    fn events_keep_their_order() {
        let (sender, events) = mpsc::channel();
        sender
            .send(Event::Request(command(Request::Status).0))
            .unwrap();
        sender.send(Event::Logon).unwrap();
        sender
            .send(Event::Request(command(Request::Choose(Choice::Proxy)).0))
            .unwrap();
        let batch = next(&events).unwrap();
        let [Event::Request(first), Event::Logon, Event::Request(second)] = batch.as_slice() else {
            panic!("{batch:?}");
        };
        assert_eq!(first.request, Request::Status);
        assert_eq!(second.request, Request::Choose(Choice::Proxy));
    }

    #[test]
    fn stop_wins_over_queued_events() {
        let (sender, events) = mpsc::channel();
        sender.send(Event::Network).unwrap();
        sender.send(Event::Stop).unwrap();
        sender.send(Event::Wake).unwrap();
        assert!(next(&events).is_none());
    }

    #[test]
    fn a_closed_channel_stops() {
        let (sender, events) = mpsc::channel::<Event>();
        drop(sender);
        assert!(next(&events).is_none());
    }

    #[test]
    fn requests_reach_the_main_loop_and_come_back() {
        let (sender, events) = mpsc::channel();
        let main_loop = thread::spawn(move || {
            let Ok(Event::Request(command)) = events.recv() else {
                panic!("expected a request");
            };
            assert_eq!(command.request, Request::Status);
            command
                .reply
                .send(Response::Refused(Refusal::BadRequest))
                .unwrap();
        });
        assert_eq!(
            forward(&Inbox::new(sender), Request::Status, USER),
            Response::Refused(Refusal::BadRequest)
        );
        main_loop.join().unwrap();
    }

    #[test]
    fn a_stopped_main_loop_is_unavailable() {
        let (sender, events) = mpsc::channel();
        drop(events);
        assert_eq!(
            forward(&Inbox::new(sender), Request::Status, USER),
            Response::Refused(Refusal::Unavailable)
        );

        // Dropping a queued request answers its client at once.
        let (sender, events) = mpsc::channel();
        let dropper = thread::spawn(move || drop(events.recv()));
        assert_eq!(
            forward(&Inbox::new(sender), Request::Status, USER),
            Response::Refused(Refusal::Unavailable)
        );
        dropper.join().unwrap();
    }

    #[test]
    fn normal_internet_needs_an_administrator() {
        let path =
            std::env::temp_dir().join(format!("stopinet-run-test-{}.log", std::process::id()));
        let mut log = Log::open(&path);
        let mut selection = Selection::default();
        let now = Instant::now();

        let (request, _) = command(Request::Choose(Choice::Normal { minutes: 15 }));
        assert_eq!(
            carry_out(&mut selection, &request, now, &mut log),
            Err(Refusal::NotElevated)
        );
        assert_eq!(selection.mode(), Mode::TunnelOnly);

        let (mut request, _) = command(Request::Choose(Choice::Normal { minutes: 15 }));
        request.caller = ADMIN;
        assert_eq!(carry_out(&mut selection, &request, now, &mut log), Ok(()));
        assert_eq!(selection.mode(), Mode::Normal);

        drop(log);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("normal internet refused"), "{text}");
        assert!(text.contains("normal internet for 15 min"), "{text}");
        std::fs::remove_file(&path).unwrap();
    }
}
