//! The poller against a scripted server and a counting executor. The server here is deliberately
//! worse than the real one: it redelivers a claimed task on every poll until a result arrives, even
//! after `start` (C7, R2), so only the agent's ledger stands between a redelivery and a second run.
//!
//! A "crash" is the poller stopping at a [`Point`] and being dropped with nothing more written, then a
//! new poller opening the same state directory, as a restarted agent would. Each step it relies on is
//! flushed before the call that wrote it returns, so this is what a kill at that point leaves on disk.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use super::*;
use crate::collect::contract::assert_conforms;
use crate::logging::capture::logs_of;
use crate::retry::{RetryPolicy, SplitMix64};
use crate::tasks::executor::Execution;
use crate::tasks::ledger::{DAMAGED_FILE, LEDGER_FILE};
use crate::test_support::TempDir;
use crate::update::record::StateFile;

thread_local! {
    static CRASH: Cell<Option<Point>> = const { Cell::new(None) };
    static CRASHED: Cell<bool> = const { Cell::new(false) };
}

/// Where a test makes the poller stop as if the agent were killed: just after this step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Point {
    /// `received` is on disk; nothing was decided.
    Received,
    /// `started` is on disk; `start` was not sent.
    Started,
    /// The server accepted `start`; the task did not run.
    Acknowledged,
    /// The task ran; `finished` was not written.
    Ran,
    /// `finished` is on disk; the result was not sent.
    Finished,
}

/// Whether the poller should stop here (tests only). Once it has, every later point stops too.
pub fn crash_at(point: Point) -> bool {
    crate::test_support::fault_hook();
    let crash = CRASHED.with(Cell::get) || CRASH.with(|c| c.get() == Some(point));
    if crash {
        CRASHED.with(|c| c.set(true));
    }
    crash
}

/// Whether the poller stopped at a crash point.
pub fn crashed() -> bool {
    CRASHED.with(Cell::get)
}

fn crash_next_at(point: Option<Point>) {
    CRASH.with(|c| c.set(point));
    CRASHED.with(|c| c.set(false));
}

const A: &str = "0b5c8a4e-1d6f-4a3b-9c2d-7e8f9a0b1c2d";
const B: &str = "1c6d9b5f-2e7a-4b4c-8d3e-8f9a0b1c2d3e";

fn task(id: &str, task_type: &str, parameters: Value) -> Delivered {
    Delivered {
        id: id.into(),
        task_type: task_type.into(),
        parameters,
        timeout_seconds: 300,
        catalog_version: 1,
    }
}

fn restart(id: &str) -> Delivered {
    task(id, "restart_service", json!({"service": "nginx.service"}))
}

/// A server that queues tasks and redelivers the claimed one until a result arrives.
#[derive(Default)]
struct Server {
    queue: RefCell<VecDeque<Delivered>>,
    claimed: RefCell<Option<Delivered>>,
    polls: Cell<usize>,
    starts: RefCell<Vec<String>>,
    results: RefCell<Vec<(String, Value)>>,
    fail_polls: Cell<u32>,
    /// The error the next poll answers with, once.
    poll_error: RefCell<Option<ApiError>>,
    /// Polls whose reply is lost after the server claimed the task: a kill mid-poll (P3-X03).
    lose_polls: Cell<u32>,
    fail_starts: Cell<u32>,
    start_error: RefCell<Option<ApiError>>,
    fail_results: Cell<u32>,
    reject_start: Cell<bool>,
    /// The state `start` answers with when it rejects (`cancelled` unless set).
    reject_start_state: RefCell<Option<String>>,
    reject_result: Cell<bool>,
    poll_seconds: Cell<Option<u64>>,
    progress: RefCell<Vec<String>>,
    cancel: Cell<bool>,
}

impl Server {
    fn with(tasks: Vec<Delivered>) -> Self {
        let server = Self::default();
        server.queue.borrow_mut().extend(tasks);
        server
    }

    fn results(&self) -> Vec<(String, Value)> {
        self.results.borrow().clone()
    }

    fn down() -> ApiError {
        ApiError::Transport("connection refused".into())
    }
}

impl Server {
    fn poll_task(&self) -> Result<wire::PollReply, ApiError> {
        self.polls.set(self.polls.get() + 1);
        if let Some(error) = self.poll_error.borrow_mut().take() {
            return Err(error);
        }
        if self.fail_polls.get() > 0 {
            self.fail_polls.set(self.fail_polls.get() - 1);
            return Err(Self::down());
        }
        let mut claimed = self.claimed.borrow_mut();
        if claimed.is_none() {
            *claimed = self.queue.borrow_mut().pop_front();
        }
        if self.lose_polls.get() > 0 {
            self.lose_polls.set(self.lose_polls.get() - 1);
            return Err(Self::down());
        }
        Ok(claimed.clone().into())
    }
}

impl TaskApi for Server {
    fn poll(&self) -> Result<wire::PollReply, ApiError> {
        let mut reply = self.poll_task()?;
        reply.poll_seconds = self.poll_seconds.get();
        Ok(reply)
    }

    fn progress(&self, id: &str, percent: Option<u8>) -> Result<wire::ProgressReply, ApiError> {
        assert!(percent.is_none_or(|p| p <= 100));
        self.progress.borrow_mut().push(id.into());
        Ok(wire::ProgressReply {
            state: "running".into(),
            cancel: self.cancel.get(),
        })
    }

    fn start(&self, id: &str, started_at: &str) -> Result<Reply, ApiError> {
        assert!(
            started_at.ends_with('Z') && started_at.len() == 24,
            "{started_at}"
        );
        if let Some(error) = self.start_error.borrow().clone() {
            return Err(error);
        }
        if self.fail_starts.get() > 0 {
            self.fail_starts.set(self.fail_starts.get() - 1);
            return Err(Self::down());
        }
        if self.reject_start.get() {
            let state = self
                .reject_start_state
                .borrow()
                .clone()
                .unwrap_or_else(|| "cancelled".into());
            // A requeued task stays this host's to be delivered again; a cancelled one is gone.
            if state != "queued" {
                *self.claimed.borrow_mut() = None;
            }
            return Ok(Reply::Rejected(state));
        }
        self.starts.borrow_mut().push(id.into());
        Ok(Reply::Accepted)
    }

    fn result(&self, id: &str, body: &Value) -> Result<Reply, ApiError> {
        if self.fail_results.get() > 0 {
            self.fail_results.set(self.fail_results.get() - 1);
            return Err(Self::down());
        }
        self.results.borrow_mut().push((id.into(), body.clone()));
        let mut claimed = self.claimed.borrow_mut();
        if claimed.as_ref().is_some_and(|t| t.id == id) {
            *claimed = None;
        }
        if self.reject_result.get() {
            return Ok(Reply::Rejected("conflict".into()));
        }
        Ok(Reply::Accepted)
    }
}

/// Counts every run, per task id: the canary that proves what was executed.
struct Counting {
    implements: Vec<&'static str>,
    runs: Mutex<HashMap<String, u32>>,
    /// `run` returns `None`, as when a unit is left running at shutdown.
    detach: std::sync::atomic::AtomicBool,
    /// What `recover` answers.
    recovered: Mutex<Option<crate::tasks::executor::Recovered>>,
    /// Whether the control said cancel during the run.
    saw_cancel: std::sync::atomic::AtomicBool,
}

impl Counting {
    fn new(implements: &[&'static str]) -> Self {
        Self {
            implements: implements.to_vec(),
            runs: Mutex::default(),
            detach: Default::default(),
            recovered: Mutex::default(),
            saw_cancel: Default::default(),
        }
    }

    fn runs(&self, id: &str) -> u32 {
        self.runs.lock().unwrap().get(id).copied().unwrap_or(0)
    }

    fn total(&self) -> u32 {
        self.runs.lock().unwrap().values().sum()
    }
}

impl Executor for Counting {
    fn implements(&self, task_type: &str) -> bool {
        self.implements.contains(&task_type)
    }

    fn check(&self, task: &Delivered) -> Result<(), &'static str> {
        if task.parameters.get("bad").is_some() {
            return Err(reason::INVALID_PARAMS);
        }
        if task.parameters.get("off_profile").is_some() {
            return Err(crate::tasks::executor::NOT_IN_FLEET_PROFILE);
        }
        Ok(())
    }

    fn refusal_output(&self, reason: &str) -> String {
        if reason == crate::tasks::executor::NOT_IN_FLEET_PROFILE {
            "this VM runs Ubuntu 26.10, outside the fleet profile".into()
        } else {
            String::new()
        }
    }

    fn recover(&self, _: &crate::tasks::ledger::Task) -> crate::tasks::executor::Recovered {
        self.recovered
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(crate::tasks::executor::Recovered::Nothing)
    }

    fn run(&self, task: &Delivered, control: &dyn Control) -> Option<Execution> {
        if control.cancel_requested() {
            self.saw_cancel
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if self.detach.load(std::sync::atomic::Ordering::SeqCst) {
            *self
                .runs
                .lock()
                .unwrap()
                .entry(task.id.clone())
                .or_insert(0) += 1;
            return None;
        }
        *self
            .runs
            .lock()
            .unwrap()
            .entry(task.id.clone())
            .or_insert(0) += 1;
        Some(Execution {
            outcome: Outcome::Succeeded,
            reason: None,
            exit_status: Some(0),
            started_at: wall(),
            finished_at: wall() + Duration::from_secs(2),
            output: "restarted\n".into(),
            output_truncated: false,
            details: serde_json::Map::new(),
        })
    }
}

fn wall() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_767_268_800)
}

fn settings(text: &str) -> TaskSettings {
    let table: toml::Table = toml::from_str(text).unwrap();
    TaskSettings::from_value(table.get("tasks"))
}

fn all_enabled() -> TaskSettings {
    settings(
        "[tasks]\nenabled = [\"refresh_reports\", \"restart_service\"]\nallowed_services = [\"nginx.service\"]\n",
    )
}

fn interval() -> Interval {
    Interval {
        start: Duration::from_secs(30),
        min: Duration::from_secs(10),
        max: Duration::from_secs(300),
    }
}

struct Rig {
    _tmp: TempDir,
    dir: PathBuf,
    settings: TaskSettings,
    shutdown: Shutdown,
    hint: TaskHint,
}

impl Rig {
    fn new(settings: TaskSettings) -> Self {
        let tmp = TempDir::new();
        let dir = tmp.path("state");
        crate::state::ensure_dir(&dir).unwrap();
        Self {
            _tmp: tmp,
            dir,
            settings,
            shutdown: Shutdown::default(),
            hint: TaskHint::default(),
        }
    }

    fn poller<'a>(
        &'a self,
        executor: &'a dyn Executor,
        updater: Option<&'a Updater>,
    ) -> Poller<'a, SplitMix64> {
        self.poller_every(executor, updater, interval())
    }

    fn poller_every<'a>(
        &'a self,
        executor: &'a dyn Executor,
        updater: Option<&'a Updater>,
        interval: Interval,
    ) -> Poller<'a, SplitMix64> {
        let policy = RetryPolicy {
            base: Duration::from_millis(1),
            cap: Duration::from_millis(2),
            ..RetryPolicy::default()
        };
        Poller::new(
            &self.dir,
            &self.settings,
            executor,
            updater,
            &self.shutdown,
            &self.hint,
            interval,
            Backoff::new(policy, SplitMix64::new(1)),
        )
    }
}

/// Ticks `poller` `n` times, a poll interval apart, so every tick may poll.
fn ticks(poller: &mut Poller<'_, SplitMix64>, server: &Server, n: usize) {
    let start = Instant::now();
    for i in 0..n {
        poller.tick(
            server,
            start + Duration::from_secs(31 * i as u64 + 1),
            wall(),
        );
    }
}

#[test]
fn a_task_runs_once_after_started_and_the_servers_acceptance_and_its_result_is_reported() {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A)]);
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 3);
    assert_eq!(executor.runs(A), 1);
    assert_eq!(*server.starts.borrow(), [A]);
    let results = server.results();
    assert_eq!(results.len(), 1);
    let (id, body) = &results[0];
    assert_eq!(id, A);
    assert_eq!(body["outcome"], "succeeded");
    assert_eq!(body["exit_status"], 0);
    assert_eq!(body["output"], "restarted\n");
    assert_eq!(
        poller.ledger().unwrap().task(A).unwrap().state,
        State::Reported
    );
}

#[test]
fn duplicate_delivery_of_one_id_runs_it_once() {
    // P3-A02 AC: the server sends the same id again (after a result, and in another process).
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A), restart(A), restart(A)]);
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 4);
    drop(poller);
    server.queue.borrow_mut().push_back(restart(A));
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 3);
    assert_eq!(executor.runs(A), 1);
    assert_eq!(server.starts.borrow().len(), 1);
    // Each later delivery of the id is closed, never run: it ran, so `failed`/`agent_error` ("ran,
    // or may have run"), which a server that really held it claimed would accept (#31).
    let results = server.results();
    assert_eq!(results[0].1["outcome"], "succeeded");
    assert!(results.len() > 1);
    for (id, body) in &results[1..] {
        assert_eq!(id, A);
        assert_eq!(
            (&body["outcome"], &body["reason"]),
            (&json!("failed"), &json!("agent_error"))
        );
    }
}

/// Runs task A up to `point`, "kills" the agent there, and restarts it with the server still
/// redelivering A. Returns the executor's run count, what the server received, and the starts.
fn crash_and_restart(point: Point) -> (u32, Vec<(String, Value)>, Vec<String>) {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A)]);
    crash_next_at(Some(point));
    let mut poller = rig.poller(&executor, None);
    poller.tick(&server, Instant::now(), wall());
    assert!(crashed(), "{point:?} was reached");
    drop(poller);
    crash_next_at(None);
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 4);
    let results = server.results();
    let starts = server.starts.borrow().clone();
    (executor.total(), results, starts)
}

#[test]
fn killed_after_received_reports_not_run_and_never_runs_it() {
    // `start` was never sent, so the server holds it claimed and accepts `not_run` (#31).
    let (runs, results, starts) = crash_and_restart(Point::Received);
    assert_eq!(runs, 0);
    assert!(starts.is_empty());
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1["outcome"], "failed");
    assert_eq!(results[0].1["reason"], "not_run");
}

#[test]
fn killed_after_started_reports_interrupted_and_never_runs_it() {
    // AC-3.3, P3-A02 AC: killed after `started` is written.
    for point in [Point::Started, Point::Acknowledged] {
        let (runs, results, _) = crash_and_restart(point);
        assert_eq!(runs, 0, "{point:?}");
        assert_eq!(results.len(), 1, "{point:?}");
        assert_eq!(results[0].0, A);
        assert_eq!(results[0].1["outcome"], "failed", "{point:?}");
        assert_eq!(results[0].1["reason"], "interrupted", "{point:?}");
        assert!(results[0].1["started_at"].is_string(), "{point:?}");
    }
}

#[test]
fn killed_mid_run_reports_interrupted_and_never_runs_it_again() {
    let (runs, results, starts) = crash_and_restart(Point::Ran);
    assert_eq!(runs, 1, "the one run before the kill");
    assert_eq!(starts.len(), 1);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1["reason"], "interrupted");
}

#[test]
fn killed_after_finished_sends_the_stored_result_unchanged() {
    let (runs, results, _) = crash_and_restart(Point::Finished);
    assert_eq!(runs, 1);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1["outcome"], "succeeded");
    assert_eq!(results[0].1["output"], "restarted\n");
}

#[test]
fn a_result_is_retried_until_accepted_with_the_same_body_across_a_restart() {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A)]);
    server.fail_results.set(3);
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 2);
    drop(poller);
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 4);
    assert_eq!(executor.runs(A), 1);
    let results = server.results();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1["output"], "restarted\n");
    assert!(server.claimed.borrow().is_none());
}

#[test]
fn every_local_refusal_is_reported_with_its_reason_and_nothing_starts() {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let ids = [
        "00000000-0000-4000-8000-000000000001",
        "00000000-0000-4000-8000-000000000002",
        "00000000-0000-4000-8000-000000000003",
        "00000000-0000-4000-8000-000000000004",
        "00000000-0000-4000-8000-000000000005",
    ];
    let server = Server::with(vec![
        task(ids[0], "reboot", json!({})),
        task(ids[1], "apply_package_updates", json!({})),
        task(ids[2], "refresh_reports", json!({})),
        task(ids[3], "restart_service", json!({"bad": true})),
        task(
            ids[4],
            "restart_service",
            json!({"service": "x".repeat(ledger::MAX_PARAMETERS_BYTES)}),
        ),
    ]);
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 7);
    assert_eq!(executor.total(), 0);
    assert!(server.starts.borrow().is_empty());
    let got: Vec<(String, String, String)> = server
        .results()
        .into_iter()
        .map(|(id, body)| {
            (
                id,
                body["outcome"].as_str().unwrap().to_owned(),
                body["reason"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let expected = [
        "unknown_type",
        "not_enabled_locally",
        "not_supported",
        "invalid_params",
        "invalid_params",
    ];
    assert_eq!(got.len(), 5);
    for ((id, outcome, why), (want_id, want)) in got.iter().zip(ids.iter().zip(expected)) {
        assert_eq!(
            (id.as_str(), outcome.as_str(), why.as_str()),
            (*want_id, "refused", want)
        );
    }
    // None of them was recorded as started, so none can be reported `interrupted` later.
    for id in ids {
        assert!(!poller.ledger().unwrap().task(id).unwrap().started);
    }
}

#[test]
fn this_build_polls_for_refresh_reports_by_default_and_refuses_what_is_not_enabled() {
    // #36: refresh_reports is implemented and on by default (DEC-14), so a default agent polls.
    let rig = Rig::new(TaskSettings::default());
    let executor = super::super::executor::Registry::production(
        TaskSettings::default(),
        std::sync::Arc::new(crate::report::Refresh::new()),
        crate::libc_watch::LibcWatch::new(std::path::Path::new("/nonexistent")),
    );
    let poller = rig.poller(&executor, None);
    assert!(poller.polls());
    // #37: apply_package_updates is implemented but off unless enabled here (DEC-14): refused before
    // anything is recorded started.
    assert_eq!(
        poller.refusal(&task(A, "apply_package_updates", json!({})), wall()),
        Some((Outcome::Refused, reason::NOT_ENABLED_LOCALLY))
    );
    // Enabled here, it is accepted for its own checks.
    let rig = Rig::new(settings(
        "[tasks]\nenabled = [\"refresh_reports\", \"apply_package_updates\"]\n",
    ));
    let poller = rig.poller(&executor, None);
    assert!(poller.polls());
    assert_ne!(
        poller.refusal(&task(A, "apply_package_updates", json!({})), wall()),
        Some((Outcome::Refused, reason::NOT_ENABLED_LOCALLY))
    );
    // And with nothing enabled there is nothing to poll for.
    let rig = Rig::new(settings("[tasks]\nenabled = []\n"));
    let poller = rig.poller(&executor, None);
    assert!(!poller.polls());
}

#[test]
fn a_refused_start_runs_nothing() {
    // L3: cancelled between `started` and `start`.
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A)]);
    server.reject_start.set(true);
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 3);
    assert_eq!(executor.total(), 0);
    // It is recorded as not run and answered; there is no result to send (P3-S03).
    assert!(server.results().is_empty());
    assert_eq!(
        poller.ledger().unwrap().task(A).unwrap().state,
        State::Reported
    );
    // Delivered again, it is still never run.
    server.reject_start.set(false);
    server.queue.borrow_mut().push_back(restart(A));
    ticks(&mut poller, &server, 2);
    assert_eq!(executor.total(), 0);
}

#[test]
fn start_is_retried_and_the_task_runs_only_once_accepted() {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A)]);
    server.fail_starts.set(2);
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 2);
    assert_eq!(executor.runs(A), 1);
    assert_eq!(server.starts.borrow().len(), 1);
}

#[test]
fn a_result_the_server_refuses_for_good_is_dropped_and_the_task_still_never_reruns() {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A), restart(B)]);
    server.reject_result.set(true);
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 4);
    assert_eq!(executor.runs(A), 1);
    assert_eq!(executor.runs(B), 1);
    assert_eq!(server.results().len(), 2);
    server.queue.borrow_mut().push_back(restart(A));
    ticks(&mut poller, &server, 2);
    assert_eq!(executor.runs(A), 1);
}

#[test]
fn a_damaged_ledger_holds_every_task() {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A)]);
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 2);
    drop(poller);
    let path = rig.dir.join(LEDGER_FILE);
    let mut text: Vec<String> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    text[0].insert(20, 'x');
    std::fs::write(&path, text.join("\n") + "\n").unwrap();

    server.queue.borrow_mut().push_back(restart(B));
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 3);
    assert!(rig.dir.join(DAMAGED_FILE).exists());
    assert_eq!(executor.runs(B), 0);
    let (id, body) = server.results().last().unwrap().clone();
    assert_eq!(id, B);
    // "Ran, or may have run": the lost records could have been this task's.
    assert_eq!(body["outcome"], "failed");
    assert_eq!(body["reason"], reason::AGENT_ERROR);
}

#[test]
fn polls_on_the_interval_and_at_once_on_a_hint() {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::default();
    let mut poller = rig.poller(&executor, None);
    let t0 = Instant::now();
    poller.tick(&server, t0, wall());
    assert_eq!(server.polls.get(), 1);
    // Not again before the interval...
    poller.tick(&server, t0 + Duration::from_secs(10), wall());
    assert_eq!(server.polls.get(), 1);
    // ...unless a heartbeat says a task is waiting.
    rig.hint.raise();
    poller.tick(&server, t0 + Duration::from_secs(11), wall());
    assert_eq!(server.polls.get(), 2);
    poller.tick(&server, t0 + Duration::from_secs(40), wall());
    assert_eq!(server.polls.get(), 2);
    poller.tick(&server, t0 + Duration::from_secs(41), wall());
    assert_eq!(server.polls.get(), 3);
    // A wait never exceeds the hint check, so a hint is never missed for long.
    assert!(poller.tick(&server, t0 + Duration::from_secs(50), wall()) <= HINT_CHECK);
}

#[test]
fn every_body_sent_conforms_to_the_contract() {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![
        restart(A),
        task(B, "reboot", json!({})),
        task(
            "00000000-0000-4000-8000-000000000003",
            "refresh_reports",
            json!({}),
        ),
    ]);
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 5);
    let mut bodies: Vec<Value> = server.results().into_iter().map(|(_, b)| b).collect();
    for point in [Point::Received, Point::Started, Point::Ran, Point::Finished] {
        bodies.extend(crash_and_restart(point).1.into_iter().map(|(_, b)| b));
    }
    assert!(bodies.len() >= 7);
    for body in bodies {
        crate::collect::contract::assert_conforms("v1", "task-result.request", &body);
    }
}

#[test]
fn a_failed_poll_backs_off() {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A)]);
    server.fail_polls.set(1);
    let mut poller = rig.poller(&executor, None);
    let t0 = Instant::now();
    poller.tick(&server, t0, wall());
    assert_eq!(executor.total(), 0);
    poller.tick(&server, t0 + Duration::from_secs(1), wall());
    assert_eq!(executor.runs(A), 1);
}

#[test]
fn a_429_holds_polling_for_at_most_15_minutes_and_only_when_it_is_the_servers() {
    // #223: the server's own 429 rate_limited is waited out, for at most 15 minutes plus the spread
    // however long its Retry-After; a 429 from a proxy in front of it is an ordinary failure.
    let limited = |code: &str| ApiError::RateLimited {
        code: code.into(),
        retry_after: Some(Duration::from_secs(86_400)),
        request_id: None,
    };
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A)]);
    *server.poll_error.borrow_mut() = Some(limited("rate_limited"));
    let mut poller = rig.poller(&executor, None);
    let t0 = Instant::now();
    logs_of(|| poller.tick(&server, t0, wall()));
    let held = poller.retry_after.unwrap() - t0;
    assert!(
        held >= Duration::from_secs(900) && held <= Duration::from_secs(960),
        "{held:?}"
    );
    poller.tick(&server, t0 + Duration::from_secs(899), wall());
    assert_eq!(server.polls.get(), 1, "no poll before Retry-After");
    poller.tick(&server, t0 + Duration::from_secs(961), wall());
    assert_eq!(executor.runs(A), 1);

    // A second rig: the first poller holds its ledger.
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(B)]);
    *server.poll_error.borrow_mut() = Some(limited(""));
    let mut poller = rig.poller(&executor, None);
    let (_, logs) = logs_of(|| poller.tick(&server, t0, wall()));
    assert!(
        logs.contains("not the fleet server's own rate limit"),
        "{logs}"
    );
    // The rig's backoff is at most 2 ms.
    assert!(poller.retry_after.unwrap() - t0 <= Duration::from_millis(2));
    poller.tick(&server, t0 + Duration::from_secs(1), wall());
    assert_eq!(executor.runs(B), 1);
}

#[test]
fn an_update_in_progress_blocks_polling_and_the_slot_is_free_after_the_task() {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let updater = Updater::inert(&rig.dir);
    let server = Server::with(vec![restart(A)]);
    crate::update::record::tests::record()
        .write(&rig.dir)
        .unwrap();
    let mut poller = rig.poller(&executor, Some(&updater));
    ticks(&mut poller, &server, 2);
    assert_eq!(server.polls.get(), 0);
    crate::update::record::Record::remove(&rig.dir).unwrap();
    // The next poll is an interval after the last blocked one.
    ticks(&mut poller, &server, 4);
    assert_eq!(executor.runs(A), 1);
    assert!(updater.task_slot().is_ok());
}

#[test]
fn an_unusable_state_directory_means_no_poll() {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A)]);
    std::fs::remove_dir(&rig.dir).unwrap();
    let mut poller = rig.poller(&executor, None);
    assert_eq!(poller.tick(&server, Instant::now(), wall()), LEDGER_RETRY);
    assert_eq!(server.polls.get(), 0);
}

#[test]
fn a_known_id_delivered_again_waits_the_interval_instead_of_polling_in_a_loop() {
    // Review of #166.
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A)]);
    server.reject_result.set(true);
    let mut poller = rig.poller(&executor, None);
    let t0 = Instant::now();
    poller.tick(&server, t0, wall());
    // The server keeps the claim and redelivers A, which this agent already has.
    *server.claimed.borrow_mut() = Some(restart(A));
    poller.tick(&server, t0 + Duration::from_secs(1), wall());
    let polls = server.polls.get();
    for s in 2..29 {
        poller.tick(&server, t0 + Duration::from_secs(s), wall());
    }
    assert_eq!(server.polls.get(), polls, "no poll before the interval");
    poller.tick(&server, t0 + Duration::from_secs(32), wall());
    assert_eq!(server.polls.get(), polls + 1);
    assert_eq!(executor.runs(A), 1);
}

#[test]
fn a_start_only_an_upgrade_can_fix_releases_the_task_slot_and_runs_nothing() {
    // Review of #166: a 426 on start must not hold back the update it needs.
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let updater = Updater::inert(&rig.dir);
    let server = Server::with(vec![restart(A)]);
    *server.start_error.borrow_mut() = Some(ApiError::AgentVersionUnsupported {
        message: "upgrade".into(),
        request_id: None,
    });
    let mut poller = rig.poller(&executor, Some(&updater));
    poller.tick(&server, Instant::now(), wall());
    assert_eq!(executor.total(), 0);
    assert!(
        updater.task_slot().is_ok(),
        "the slot is free for the update"
    );
    // After the upgrade (here: the error goes away), recovery reports it and it never runs.
    *server.start_error.borrow_mut() = None;
    let later = Instant::now() + Duration::from_secs(3600);
    for i in 0..3 {
        poller.tick(&server, later + Duration::from_secs(31 * i), wall());
    }
    assert_eq!(executor.total(), 0);
    let results = server.results();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1["reason"], "interrupted");
}

#[test]
fn a_result_rebuilt_from_the_ledger_is_stored_and_sent_unchanged() {
    // Review of #166: the same report_id and finished_at on every retry, across restarts.
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A)]);
    server.fail_results.set(1);
    let mut poller = rig.poller(&executor, None);
    poller.tick(&server, Instant::now(), wall());
    drop(poller);
    std::fs::remove_file(rig.dir.join(ledger::RESULT_FILE)).unwrap();
    server.fail_results.set(2);
    let mut poller = rig.poller(&executor, None);
    poller.tick(&server, Instant::now(), wall());
    let stored = poller.ledger().unwrap().result(A).unwrap();
    drop(poller);
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 3);
    let results = server.results();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1, stored);
    assert_eq!(executor.runs(A), 1);
}

#[test]
fn a_start_the_server_answers_queued_is_closed_not_run_and_never_run() {
    // #31, threat model L2: the claim lapsed before `start` arrived. The agent closes the task with
    // failed/not_run at once, and again if the server delivers it anyway; it never runs it.
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A)]);
    server.reject_start.set(true);
    *server.reject_start_state.borrow_mut() = Some("queued".into());
    let mut poller = rig.poller(&executor, None);
    poller.tick(&server, Instant::now(), wall());
    assert_eq!(executor.total(), 0);
    let results = server.results();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1["outcome"], "failed");
    assert_eq!(results[0].1["reason"], "not_run");
    assert_eq!(results[0].1["started_at"], Value::Null);
    let task = poller.ledger().unwrap().task(A).unwrap().clone();
    assert_eq!(task.state, State::Reported);
    assert!(task.started && !task.executed);
    // Delivered again (the close was lost): closed again, with the same reason, and still not run.
    server.reject_start.set(false);
    server.queue.borrow_mut().push_back(restart(A));
    ticks(&mut poller, &server, 2);
    assert_eq!(executor.total(), 0);
    let results = server.results();
    assert_eq!(results.len(), 2);
    assert_eq!(results[1].1["reason"], "not_run");
    for (_, body) in results {
        assert_conforms("v1", "task-result.request", &body);
    }
}

#[test]
fn the_servers_poll_hint_sets_the_interval_within_the_configured_bounds() {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::default();
    server.poll_seconds.set(Some(120));
    let mut poller = rig.poller(&executor, None);
    let t0 = Instant::now();
    poller.tick(&server, t0, wall());
    for s in 1..120 {
        poller.tick(&server, t0 + Duration::from_secs(s), wall());
    }
    assert_eq!(
        server.polls.get(),
        1,
        "the 120 s hint replaced the 30 s interval"
    );
    poller.tick(&server, t0 + Duration::from_secs(121), wall());
    assert_eq!(server.polls.get(), 2);
    // Above the configured maximum (300 s): clamped to it.
    server.poll_seconds.set(Some(300));
    drop(poller);
    let mut poller = rig.poller(&executor, None);
    poller.tick(&server, t0, wall());
    assert_eq!(poller.interval(), Duration::from_secs(300));
}

#[test]
fn a_running_task_sends_progress_and_hears_the_servers_cancel() {
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::with(vec![restart(A)]);
    server.cancel.set(true);
    let mut poller = rig.poller(&executor, None);
    poller.set_progress_every(Duration::from_millis(1));
    poller.tick(&server, Instant::now(), wall());
    assert_eq!(*server.progress.borrow(), [A]);
    assert!(
        executor
            .saw_cancel
            .load(std::sync::atomic::Ordering::SeqCst)
    );
    assert!(poller.ledger().unwrap().task(A).unwrap().executed);
}

#[test]
fn a_task_left_running_in_its_unit_is_waited_for_after_a_restart_and_then_reported() {
    // Threat model L8: the agent stopped while a task that cannot be interrupted ran on.
    use crate::tasks::executor::Recovered;
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    executor
        .detach
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let server = Server::with(vec![restart(A), restart(B)]);
    let mut poller = rig.poller(&executor, None);
    poller.tick(&server, Instant::now(), wall());
    assert!(
        server.results().is_empty(),
        "nothing is reported for a task still running"
    );
    drop(poller);
    // Restarted: the unit still runs, so nothing is reported and nothing new is polled.
    executor
        .detach
        .store(false, std::sync::atomic::Ordering::SeqCst);
    *executor.recovered.lock().unwrap() = Some(Recovered::Running);
    *server.claimed.borrow_mut() = None;
    let polls = server.polls.get();
    let mut poller = rig.poller(&executor, None);
    let wait = poller.tick(&server, Instant::now(), wall());
    assert_eq!(wait, RECOVERY_CHECK);
    assert_eq!(server.polls.get(), polls);
    assert!(server.results().is_empty());
    // It ended: what it did is reported, then polling resumes.
    *executor.recovered.lock().unwrap() = Some(Recovered::Ended(Execution {
        outcome: Outcome::Failed,
        reason: Some("nonzero_exit"),
        exit_status: Some(100),
        started_at: wall(),
        finished_at: wall() + Duration::from_secs(60),
        output: "E: broken\n".into(),
        output_truncated: false,
        details: serde_json::Map::new(),
    }));
    ticks(&mut poller, &server, 2);
    let results = server.results();
    assert_eq!(results[0].0, A);
    assert_eq!(results[0].1["exit_status"], 100);
    assert_eq!(results[0].1["output"], "E: broken\n");
    assert_eq!(executor.runs(A), 1);
    assert_eq!(executor.runs(B), 1);
}

#[test]
fn a_canary_proves_refused_tasks_run_nothing_and_an_accepted_one_runs() {
    // AC-3.1 (agent half), P3-A03 AC: the real registry and spawn path, with a test type whose only
    // effect is creating a canary file.
    use crate::tasks::catalog::Privilege;
    use crate::tasks::executor::tests::{Fixed, fake_units, leak, program, registry};
    let tmp = TempDir::new();
    let canary = tmp.path("canary");
    let touch = || {
        program(
            "/usr/bin/touch",
            Box::leak(vec![leak(canary.display().to_string())].into_boxed_slice()),
            Privilege::ReadOnly,
        )
    };
    let restart = Fixed {
        type_id: "restart_service",
        programs: vec![touch()],
        service: true,
    };
    let executor = registry(
        vec![Fixed::new("refresh_reports", vec![touch()]), restart],
        fake_units(),
    );
    let rig = Rig::new(settings(
        "[tasks]\nenabled = [\"refresh_reports\"]\nallowed_services = [\"nginx.service\"]\n",
    ));
    let hostile = [
        task("00000000-0000-4000-8000-0000000000c1", "reboot", json!({})),
        task(
            "00000000-0000-4000-8000-0000000000c2",
            "refresh_reports",
            json!({"extra": true}),
        ),
        task(
            "00000000-0000-4000-8000-0000000000c3",
            "refresh_reports",
            json!({"command": "id"}),
        ),
        task(
            "00000000-0000-4000-8000-0000000000c4",
            "restart_service",
            json!({"service": "nginx.service"}),
        ),
        task(
            "00000000-0000-4000-8000-0000000000c5",
            "apply_package_updates",
            json!({}),
        ),
    ];
    let server = Server::with(hostile.to_vec());
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 8);
    let results = server.results();
    let reasons: Vec<&str> = results
        .iter()
        .map(|(_, b)| b["reason"].as_str().unwrap())
        .collect();
    assert_eq!(
        reasons,
        [
            "unknown_type",
            "invalid_params",
            "invalid_params",
            "not_enabled_locally",
            "not_enabled_locally"
        ]
    );
    assert!(results.iter().all(|(_, b)| b["outcome"] == "refused"));
    assert!(server.starts.borrow().is_empty());
    assert!(!canary.exists(), "a refused task ran something");
    server
        .queue
        .borrow_mut()
        .push_back(task(B, "refresh_reports", json!({})));
    rig.hint.raise();
    ticks(&mut poller, &server, 2);
    assert!(canary.exists(), "the accepted task did not run");
    assert_eq!(server.results().last().unwrap().1["outcome"], "succeeded");
}

/// What one run of the kill-point matrix saw: how often each id ran, the starts the server
/// accepted, and the results it received.
type MatrixRun = (Vec<(String, u32)>, Vec<String>, Vec<(String, Value)>);

/// One run of the kill-point matrix (P3-X03): a seeded random number of tasks, server faults, and
/// lives, each life "killed" at a random point (or not at all), then a last life with no faults.
fn kill_matrix_run(seed: u64) -> MatrixRun {
    use crate::retry::Rng;
    let mut rng = SplitMix64::new(seed);
    let mut pick = |n: u64| rng.next_u64() % n;
    let points = [
        None,
        Some(Point::Received),
        Some(Point::Started),
        Some(Point::Acknowledged),
        Some(Point::Ran),
        Some(Point::Finished),
    ];
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let ids: Vec<String> = (0..=pick(3))
        .map(|n| format!("00000000-0000-4000-8000-{:08x}{n:04x}", seed))
        .collect();
    let server = Server::with(ids.iter().map(|id| restart(id)).collect());
    for _ in 0..=pick(5) {
        // A hostile server also replays ids it delivered before, finished or not (C7).
        for id in &ids {
            if pick(3) == 0 {
                server.queue.borrow_mut().push_back(restart(id));
            }
        }
        server.fail_polls.set(pick(3) as u32);
        server.lose_polls.set(pick(3) as u32);
        server.fail_starts.set(pick(3) as u32);
        server.fail_results.set(pick(3) as u32);
        crash_next_at(points[pick(points.len() as u64) as usize]);
        let mut poller = rig.poller(&executor, None);
        let start = Instant::now();
        for i in 0..=pick(6) {
            poller.tick(&server, start + Duration::from_secs(31 * i + 1), wall());
            if crashed() {
                break;
            }
        }
        drop(poller);
    }
    // The agent comes back for good: no faults, no kill.
    crash_next_at(None);
    for fault in [
        &server.fail_polls,
        &server.lose_polls,
        &server.fail_starts,
        &server.fail_results,
    ] {
        fault.set(0);
    }
    server
        .queue
        .borrow_mut()
        .extend(ids.iter().map(|id| restart(id)));
    let mut poller = rig.poller(&executor, None);
    let start = Instant::now();
    // The ticks' times are made up, so the 200 take a few real milliseconds. A ledger that did not
    // open (#242: a released lock looked held while a child another test forked had not yet exec'd)
    // would use them all up. The lock no longer can (`fsx::Lock`), but should the ledger not open,
    // the next tick waits a little real time, within a real limit, instead of the run failing on
    // timing alone.
    let patience = Instant::now() + Duration::from_secs(10);
    for i in 0..200 {
        if server.queue.borrow().is_empty() && server.claimed.borrow().is_none() {
            break;
        }
        poller.tick(&server, start + Duration::from_secs(31 * i + 1), wall());
        if poller.ledger().is_none() && Instant::now() < patience {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let runs = ids
        .iter()
        .map(|id| (id.clone(), executor.runs(id)))
        .collect();
    let starts = server.starts.borrow().clone();
    (runs, starts, server.results())
}

#[test]
fn no_kill_point_in_a_hundred_and_twenty_randomised_runs_runs_a_task_twice() {
    // AC-3.3, P3-X03 AC: at least 100 randomised runs. Each run kills the agent at a random point of
    // the lifecycle (after received, after started, after the server's acceptance, mid-run, after
    // finished, or not at all), loses poll replies after the server claimed (a kill mid-poll), and
    // fails polls, starts, and results, several times over, against a server that redelivers a
    // claimed task until its result arrives and replays ids it delivered before, finished or not.
    // The seed is in every message, so a failure replays.
    let mut kills = HashMap::new();
    for seed in 0..120 {
        let (runs, starts, results) = kill_matrix_run(seed);
        for (id, ran) in &runs {
            assert!(*ran <= 1, "seed {seed}: {id} ran {ran} times");
            if *ran == 1 {
                assert!(
                    starts.contains(id),
                    "seed {seed}: {id} ran without an accepted start"
                );
            }
            let first = results
                .iter()
                .find(|(r, _)| r == id)
                .unwrap_or_else(|| panic!("seed {seed}: {id} was never reported"));
            let outcome = first.1["outcome"].as_str().unwrap();
            if *ran == 0 {
                assert_ne!(
                    outcome, "succeeded",
                    "seed {seed}: {id} succeeded without running"
                );
            }
            *kills.entry(outcome.to_owned()).or_insert(0) += 1;
        }
    }
    // The matrix reaches both ends: tasks that ran to success, and tasks a kill stopped.
    assert!(
        kills.get("succeeded").copied().unwrap_or(0) > 0,
        "{kills:?}"
    );
    assert!(kills.get("failed").copied().unwrap_or(0) > 0, "{kills:?}");
}

/// The server's default `poll_seconds`, from the `task-poll.response` schema's `default`. The server's
/// specs check that `tasks.poll_seconds` defaults to the same value, so either side drifting from
/// the shared contract fails a test (#190).
fn server_poll_seconds() -> u64 {
    crate::collect::contract::schema("v1", "task-poll.response")["properties"]["poll_seconds"]
        ["default"]
        .as_u64()
        .expect("task-poll.response documents a default poll_seconds")
}

/// What one simulated run of an agent with the default config saw.
struct Timeline {
    /// Polls sent in the run.
    polls: usize,
    /// Seconds from creating the task to the agent's `start`, if it started.
    start_after: Option<u64>,
}

/// Runs a default-config agent (heartbeat 60 s, task poll 300 s) for `run` seconds against a server
/// that sends `poll_seconds` (`hint`; `None` sends none, so the agent's own default decides) and, as
/// the real one does (P3-S03), `tasks_available` on every heartbeat while a task is queued for the
/// host. The task is created `created` seconds in, and the heartbeats in `lost` (counted from 0)
/// never arrive. The poller is woken when its tick asks to be, as the agent's loop does.
fn simulate(hint: Option<u64>, created: Option<u64>, lost: &[u64], run: u64) -> Timeline {
    let config = crate::config::Config::from_toml(&crate::config::tests::minimal()).unwrap();
    let heartbeat = config.heartbeat.start.as_secs();
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let server = Server::default();
    server.poll_seconds.set(hint);
    let mut poller = rig.poller_every(&executor, None, config.task_poll);
    let t0 = Instant::now();
    // Heartbeats fall between the poller's wake-ups, the worst phase for a 5 s hint check.
    let phase = 7;
    let mut wake = 0;
    let mut start_after = None;
    for s in 0..run {
        if Some(s) == created {
            server.queue.borrow_mut().push_back(restart(A));
        }
        if s >= phase && (s - phase) % heartbeat == 0 {
            let beat = (s - phase) / heartbeat;
            if !lost.contains(&beat) && !server.queue.borrow().is_empty() {
                rig.hint.raise();
            }
        }
        if s >= wake {
            let wait = poller.tick(&server, t0 + Duration::from_secs(s), wall());
            assert!(wait <= HINT_CHECK, "a wait never hides a hint for long");
            wake = s + wait.as_secs().max(1);
        }
        if start_after.is_none() && !server.starts.borrow().is_empty() {
            start_after = Some(s - created.unwrap());
        }
    }
    Timeline {
        polls: server.polls.get(),
        start_after,
    }
}

#[test]
fn the_default_task_poll_is_five_minutes_and_matches_the_servers_default() {
    let config = crate::config::Config::from_toml(&crate::config::tests::minimal()).unwrap();
    assert_eq!(config.task_poll.start, Duration::from_secs(300));
    assert_eq!(
        Duration::from_secs(server_poll_seconds()),
        config.task_poll.start,
        "the agent's default is the server's documented default"
    );
    assert_eq!(
        config.task_poll.clamp_server_value(server_poll_seconds()),
        config.task_poll.start,
        "the server's default hint is within the agent's default bounds"
    );
    assert_eq!(config.heartbeat.start, Duration::from_secs(60));
}

#[test]
fn an_idle_agent_polls_twelve_times_an_hour_at_the_defaults() {
    // At 0, 300, ..., 3,300 s: 12 an hour, against 120 at the 30 s default before #190. First with
    // no poll_seconds from the server, so the agent's own default decides, then with the server's.
    assert_eq!(simulate(None, None, &[], 3_600).polls, 12);
    assert_eq!(
        simulate(Some(server_poll_seconds()), None, &[], 3_600).polls,
        12
    );
}

#[test]
fn a_task_starts_within_one_heartbeat_of_its_creation_with_tasks_available() {
    // Created at many points across the 300 s poll interval: the hint, not the poll, starts it.
    let heartbeat = 60;
    let mut worst = 0;
    for created in (301..=600).step_by(7) {
        let start = simulate(Some(server_poll_seconds()), Some(created), &[], 1_000)
            .start_after
            .expect("the task started");
        assert!(
            start <= heartbeat + HINT_CHECK.as_secs(),
            "created at {created} s, started {start} s later"
        );
        worst = worst.max(start);
    }
    assert!(worst > heartbeat - 10, "the sweep reached a late heartbeat");
}

#[test]
fn a_missed_hint_costs_one_heartbeat_and_no_hint_at_all_costs_at_most_the_poll_interval() {
    let poll = server_poll_seconds();
    // The server repeats tasks_available on every heartbeat while the task waits, so one lost
    // heartbeat only delays the start to the next one.
    let created = 400;
    let next_beat = (created - 7) / 60 + 1;
    let start = simulate(Some(poll), Some(created), &[next_beat], 1_000)
        .start_after
        .unwrap();
    assert!(start <= 2 * 60 + HINT_CHECK.as_secs(), "{start}");
    assert!(start > 60, "{start}");
    // With every heartbeat lost, the poll still finds it within one interval, wherever in the
    // interval the task was created.
    let all: Vec<u64> = (0..20).collect();
    let mut worst = 0;
    for created in (301..=600).step_by(7) {
        let start = simulate(Some(poll), Some(created), &all, 1_000)
            .start_after
            .unwrap();
        assert!(
            start <= poll,
            "created at {created} s, started {start} s later"
        );
        worst = worst.max(start);
    }
    assert!(
        worst > poll - 10,
        "the sweep reached the end of an interval: {worst}"
    );
}

#[test]
fn a_refusal_outside_the_fleet_profile_says_what_the_agent_found_and_nothing_starts() {
    // UB-TASKS: the refusal's output names what the agent read; the other refusals' output stays empty.
    let rig = Rig::new(all_enabled());
    let executor = Counting::new(&["restart_service"]);
    let ids = [
        "00000000-0000-4000-8000-000000000001",
        "00000000-0000-4000-8000-000000000002",
    ];
    let server = Server::with(vec![
        task(ids[0], "restart_service", json!({"off_profile": true})),
        task(ids[1], "restart_service", json!({"bad": true})),
    ]);
    let mut poller = rig.poller(&executor, None);
    ticks(&mut poller, &server, 4);
    assert_eq!(executor.total(), 0);
    assert!(server.starts.borrow().is_empty());
    let results = server.results();
    assert_eq!(results.len(), 2);
    let (_, off) = &results[0];
    assert_eq!(
        (off["outcome"].as_str(), off["reason"].as_str()),
        (Some("refused"), Some("not_in_fleet_profile"))
    );
    assert_eq!(
        off["output"],
        "this VM runs Ubuntu 26.10, outside the fleet profile"
    );
    crate::collect::contract::assert_conforms("v1", "task-result.request", off);
    let (_, bad) = &results[1];
    assert_eq!(bad["reason"], "invalid_params");
    assert!(bad["output"].as_str().is_none_or(str::is_empty), "{bad}");
    assert!(!poller.ledger().unwrap().task(ids[0]).unwrap().started);
}
