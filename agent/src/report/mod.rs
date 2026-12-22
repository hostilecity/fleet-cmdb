//! Heartbeats, inventory reports, configuration reports, and package reports (FR-1.2, FR-1.3, FR-2.1,
//! FR-2.3, P1-AGENT-REPORT, P2-A01, P2-AGENT-PACKAGES).
//!
//! [`run`] drives four loops until shutdown, each on its own thread so a slow collection or a hung
//! request never delays a heartbeat:
//!
//! - the heartbeat loop ([`heartbeat`]): a heartbeat at once, then every heartbeat interval;
//! - the inventory loop ([`inventory`]): a startup report, then on schedule and on stable-fact change;
//! - the config loop ([`config`]): the manifest and a startup report, then every 6 hours;
//! - the packages loop ([`packages`]): a startup package report, then on the config report's interval.
//!
//! **Startup splay** ([`StartupSplay`], #200). On a restart, each report loop waits a random time
//! before its startup report: up to [`INVENTORY_SPLAY`] for inventory and up to [`REPORT_SPLAY`] for
//! the heavier config and package reports, each at most its own interval. So a fleet restarted
//! together (a mass agent update, a reboot wave after patching) spreads its reports over minutes, not
//! seconds. The heartbeat is never delayed, nor is a report answering a `report_request` or a task. A
//! first start (no accepted inventory report on record, so a newly enrolled host) has no splay, so a
//! new host shows its facts in the dashboard at once.
//!
//! The server's `report_request` directive reaches the report loops through [`requests`]: the heartbeat
//! loop raises one request per episode and the report loops poll for it every [`REQUEST_POLL`]. The
//! `refresh_reports` task (P3-A04) reaches them the same way, through [`refresh`]: each loop takes the
//! task's ask with the directive's, so both are answered by the one report its reporter builds next.
//!
//! All wait with [`Shutdown::wait`], so `SIGTERM` ends them between requests; what is in flight
//! finishes first. The loops stop in parallel, so stopping takes as long as the slowest of them
//! (Rust practice review of #114):
//!
//! - heartbeat: the units check (two `systemctl show` calls, at most [`UNITS_CHECK_TIMEOUT`] each, #232),
//!   on the process's first heartbeat one more for its restart count (#251), and the request in flight
//!   (the client's 30 s timeout), at most about 60 s;
//! - config: the one request or collection call in flight, at most 30 s for a request, 10 s for a
//!   command, 5 s for a filesystem call. The reporter checks [`Shutdown`] itself: the collection
//!   starts nothing new, a report collected meanwhile is dropped, and nothing is fetched or sent
//!   after the stop request;
//! - packages: the listing in flight (at most 20 s, then dropped) or the request in flight (30 s);
//!   like the config reporter, it starts nothing after the stop request;
//! - inventory: a collection already started (about 10 s) and its send (30 s), about 40 s.
//!
//! So the agent stops within about 60 s, inside systemd's default 90 s stop timeout (the unit sets
//! no `TimeoutStopSec`). The state record is written atomically
//! after each accepted report, so stopping at any point loses nothing. If any loop ends unexpectedly
//! (a bug that panics), the others are stopped too and the agent exits with a failure, so systemd
//! restarts it rather than leaving it half working.
//!
//! The intervals in force are shared ([`intervals::Intervals`]): the heartbeat loop applies what the
//! server directs, and the inventory loop reads it.

mod config;
mod envelope;
mod heartbeat;
mod intervals;
mod inventory;
pub(crate) mod packages;
pub mod refresh;
mod requests;
mod time;

use std::collections::HashSet;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::client::{ApiError, ApiResponse, Client, Conditional};
use crate::collect::Collector;
use crate::config::Config;
use crate::facts::host::{Host, RealHost};
use crate::libc_watch::LibcWatch;
use crate::retry::{Backoff, RetryPolicy, Rng, SplitMix64};
use crate::shutdown::Shutdown;
use crate::tasks::executor::Registry;
use crate::tasks::poller::{Poller, TaskHint};
use crate::tasks::wire::Api as TasksApi;
use crate::update::Updater;

pub use heartbeat::{ACK_RECORD, Ack, HEARTBEAT_PATH, Heartbeat, HeartbeatRequest};
pub use intervals::Intervals;
pub use inventory::Reporter;
pub use refresh::Refresh;
use requests::ReportRequests;
pub use requests::ReportType;
pub use time::{parse_rfc3339, rfc3339};

/// How often a report loop looks for a `report_request` the heartbeat loop raised.
pub const REQUEST_POLL: Duration = Duration::from_secs(5);

/// The longest startup splay of the inventory report (#200).
pub const INVENTORY_SPLAY: Duration = Duration::from_secs(60);

/// The longest startup splay of the config and package reports (#200).
pub const REPORT_SPLAY: Duration = Duration::from_secs(10 * 60);

/// How long each report loop waits before its startup report (#200): zero on a first start, and on a
/// restart a random time in `[0, min(window, interval)]`, drawn separately for each loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupSplay {
    pub inventory: Duration,
    pub config: Duration,
    pub packages: Duration,
}

impl StartupSplay {
    /// No delay at all.
    pub const NONE: Self = Self {
        inventory: Duration::ZERO,
        config: Duration::ZERO,
        packages: Duration::ZERO,
    };

    /// The splay for this start. `restart` is whether an accepted inventory report is on record;
    /// `inventory` and `reports` are the inventory and config-report intervals.
    pub fn new(restart: bool, inventory: Duration, reports: Duration, rng: &mut impl Rng) -> Self {
        if !restart {
            return Self::NONE;
        }
        Self {
            inventory: splay(INVENTORY_SPLAY, inventory, rng),
            config: splay(REPORT_SPLAY, reports, rng),
            packages: splay(REPORT_SPLAY, reports, rng),
        }
    }

    /// Whether this start is a restart: an inventory report was accepted before (its record is in
    /// the state directory).
    pub fn is_restart(state_dir: &Path) -> bool {
        state_dir.join(inventory::RECORD_NAME).is_file()
    }
}

/// A uniformly random delay in `[0, min(window, interval)]`, to the millisecond.
fn splay(window: Duration, interval: Duration, rng: &mut impl Rng) -> Duration {
    let bound = window.min(interval).as_millis() as u64;
    Duration::from_millis(rng.next_u64() % (bound + 1))
}

/// Sends one JSON request. [`Client`] in production; a scripted fake in tests.
pub trait Transport {
    fn post(&self, path: &str, body: &serde_json::Value) -> Result<ApiResponse, ApiError>;

    /// POSTs a gzip-compressed JSON body with `Content-Encoding: gzip` (the package report). Required,
    /// like the GET below.
    fn post_gzip(&self, path: &str, gzipped: &[u8]) -> Result<ApiResponse, ApiError>;

    /// GETs a JSON document with an optional `If-None-Match` (the config manifest). Required, so a
    /// transport cannot forget it and fail only at run time.
    fn get_conditional(&self, path: &str, etag: Option<&str>) -> Result<Conditional, ApiError>;
}

impl Transport for Client {
    fn post(&self, path: &str, body: &serde_json::Value) -> Result<ApiResponse, ApiError> {
        self.post_json(path, body)
    }

    fn post_gzip(&self, path: &str, gzipped: &[u8]) -> Result<ApiResponse, ApiError> {
        self.post_gzip_json(path, gzipped)
    }

    fn get_conditional(&self, path: &str, etag: Option<&str>) -> Result<Conditional, ApiError> {
        self.get_json_conditional(path, etag)
    }
}

/// Runs all loops until `shutdown` is requested. Returns `false` if a loop ended unexpectedly.
pub fn run(
    config: &Config,
    client: &Client,
    shutdown: &Shutdown,
    started: Instant,
    updater: &Updater,
) -> bool {
    run_with(
        config,
        client,
        shutdown,
        started,
        &watching_libc(Collector::new(), LibcWatch::new(&config.state_dir)),
        &RealHost::new(),
        updater,
    )
}

/// `collector`, reporting what `watch` finds. The library is looked at here, before any loop starts, so the one recorded is
/// the one this boot started with, as nearly as the agent can tell (#487).
fn watching_libc(collector: Collector, watch: LibcWatch) -> Collector {
    if let Err(error) = watch.replaced() {
        tracing::warn!(%error, "cannot tell whether the C library is replaced while the VM runs");
    }
    collector.watching_libc(watch)
}

/// [`run`] with the transport, collector and fact reader's host given (tests).
fn run_with(
    config: &Config,
    transport: &(dyn Transport + Sync),
    shutdown: &Shutdown,
    started: Instant,
    collector: &Collector,
    host: &dyn Host,
    updater: &Updater,
) -> bool {
    let intervals = Intervals::new(config.heartbeat, config.inventory);
    let intervals = &intervals;
    let requests = ReportRequests::new();
    let requests = &requests;
    let hint = TaskHint::default();
    let hint = &hint;
    // P3-A04: the refresh_reports task asks the report loops through this.
    let refresh = Arc::new(Refresh::new());
    let refresh = &refresh;
    // #200: on a restart the startup reports wait a random splay; the heartbeat does not.
    let splay = StartupSplay::new(
        StartupSplay::is_restart(&config.state_dir),
        config.inventory.start,
        config.config_report.start,
        &mut seeded(10),
    );
    if splay != StartupSplay::NONE {
        tracing::info!(
            inventory_seconds = splay.inventory.as_secs(),
            config_seconds = splay.config.as_secs(),
            packages_seconds = splay.packages.as_secs(),
            "restarted: the startup reports wait a random delay so a fleet restarted together does not report together"
        );
    }
    let started_at = Instant::now();
    thread::scope(|scope| {
        let heartbeat = spawn_loop(scope, "heartbeat", || {
            let _stop = StopOnExit(shutdown);
            heartbeat_loop(
                intervals, config, transport, shutdown, started, updater, requests, hint,
            );
        });
        let inventory = spawn_loop(scope, "inventory", || {
            let _stop = StopOnExit(shutdown);
            inventory_loop(
                intervals,
                started_at + splay.inventory,
                &config.state_dir,
                collector,
                transport,
                shutdown,
                requests,
                refresh,
            );
        });
        let config_report = spawn_loop(scope, "config", || {
            let _stop = StopOnExit(shutdown);
            config_loop(
                config.config_report.start,
                started_at + splay.config,
                host,
                transport,
                shutdown,
                requests,
                refresh,
            );
        });
        // FR-2.3: packages on the same cadence as the configuration report.
        let packages_report = spawn_loop(scope, "packages", || {
            let _stop = StopOnExit(shutdown);
            packages_loop(
                config.config_report.start,
                started_at + splay.packages,
                host,
                transport,
                shutdown,
                requests,
                refresh,
                library_scan(config.library_scan),
                &config.state_dir,
            );
        });
        // P3-A02: the task poller. It opens the ledger and reports any task left unreported, and
        // polls only when a type is enabled here and implemented (`tasks::IMPLEMENTED`).
        let tasks = spawn_loop(scope, "tasks", || {
            let _stop = StopOnExit(shutdown);
            tasks_loop(config, transport, shutdown, updater, hint, refresh);
        });
        let handles = [
            ("heartbeat", heartbeat),
            ("inventory", inventory),
            ("config", config_report),
            ("packages", packages_report),
            ("tasks", tasks),
        ];
        // A loop that could not start never runs its StopOnExit, and the others (the heartbeat loop
        // above all) run until shutdown: stop them now, before waiting on any of them, so the agent
        // exits with a failure for systemd to restart instead of running half working (review of #117).
        if handles.iter().any(|(_, handle)| handle.is_err()) {
            shutdown.request();
        }
        let mut clean = true;
        for (name, handle) in handles {
            match handle {
                Ok(handle) => {
                    if handle.join().is_err() {
                        tracing::error!(
                            loop_name = name,
                            "the {name} loop failed; stopping the agent"
                        );
                        clean = false;
                    }
                }
                Err(e) => {
                    tracing::error!(loop_name = name, "cannot start the {name} loop: {e}");
                    shutdown.request();
                    clean = false;
                }
            }
        }
        clean
    })
}

/// Longest the heartbeat waits for each of its two `systemctl show` calls when it checks whether recovery mode
/// is set up (#232): up to 20 s in all.
const UNITS_CHECK_TIMEOUT: Duration = Duration::from_secs(10);

/// How soon recovery mode tries normal mode again when its last try did not stop it (the service could
/// not be started): it keeps heartbeating meanwhile.
pub const RECOVERY_RETRY_AGAIN: Duration = Duration::from_secs(60 * 60);

/// Longest an offer being worked on (`busy`) may put off the try of normal mode once it is due. A
/// server that sends a new offer on every heartbeat could otherwise keep the agent in recovery mode for
/// good (review of #222). An update record (an update past staging) still always defers it.
pub const RECOVERY_DEFER_AT_MOST: Duration = Duration::from_secs(60 * 60);

/// Recovery mode (#180, ADR 0030): the heartbeat loop alone, on the calling thread, until shutdown. No
/// collector, report, or task loop runs. Each heartbeat carries `status`; an `agent_update` directive
/// goes to `updater` as in normal mode, and its outcomes are posted. Once `retry_after` has passed and
/// no update is in progress, `try_normal` is called to start `fleet-agent.service` again, which ends
/// this mode (the watcher in `main::recover` sees the service running); if it does not, it is tried again
/// [`RECOVERY_RETRY_AGAIN`] later.
#[allow(clippy::too_many_arguments)]
pub fn run_recovery(
    config: &Config,
    transport: &dyn Transport,
    shutdown: &Shutdown,
    started: Instant,
    updater: &Updater,
    status: crate::recovery::Status,
    retry_after: Duration,
    try_normal: &dyn Fn() -> Result<(), String>,
) {
    let intervals = Intervals::new(config.heartbeat, config.inventory);
    let systemctl = crate::install::Systemctl::with_timeout(UNITS_CHECK_TIMEOUT);
    let mut heartbeat = Heartbeat::new(
        &intervals,
        Backoff::new(RetryPolicy::default(), seeded(1)),
        seeded(2),
        started,
    )
    .with_updater(updater)
    .with_units_in(
        std::path::PathBuf::from(crate::install::UNIT_DIR),
        &systemctl,
    )
    .with_process(process_start(config, started), &systemctl)
    .in_recovery(status);
    let mut retry_at = started + retry_after;
    while !shutdown.is_requested() {
        // Looked at before the beat: an offer the beat hands over sets `busy` at once.
        let idle = updater.idle();
        let hostname = crate::collect::hostname();
        let wait = heartbeat.beat(transport, hostname, Instant::now(), SystemTime::now());
        updater.tick(transport);
        let now = Instant::now();
        let overdue = now.saturating_duration_since(retry_at) >= RECOVERY_DEFER_AT_MOST;
        if now >= retry_at && (idle || (overdue && !updater.update_recorded())) {
            retry_at = now + RECOVERY_RETRY_AGAIN;
            heartbeat.set_recovery_retry_at(rfc3339(SystemTime::now() + RECOVERY_RETRY_AGAIN));
            match try_normal() {
                Ok(()) => tracing::warn!(
                    "trying normal mode again: started fleet-agent.service, which ends recovery mode"
                ),
                Err(e) => tracing::error!(
                    "cannot start fleet-agent.service to try normal mode again ({e}); staying in recovery mode"
                ),
            }
        }
        let until_retry = retry_at
            .saturating_duration_since(now)
            .max(Duration::from_secs(1));
        if shutdown.wait(wait.min(until_retry)) {
            break;
        }
    }
}

/// What the heartbeat's `process` object says of this process from its start (#251): its start by the wall
/// clock (`started` is when it started), and the record of the stop before it, read once here.
fn process_start(config: &Config, started: Instant) -> crate::process::Start {
    let now = SystemTime::now();
    let wall = now.checked_sub(started.elapsed()).unwrap_or(now);
    crate::process::Start::read(&config.state_dir, wall)
}

/// Starts the thread of one loop, `fleet-agent-<name>`.
fn spawn_loop<'scope, 'env>(
    scope: &'scope thread::Scope<'scope, 'env>,
    name: &'static str,
    f: impl FnOnce() + Send + 'scope,
) -> io::Result<thread::ScopedJoinHandle<'scope, ()>> {
    #[cfg(test)]
    if tests::FAIL_SPAWN.with(|fail| fail.get() == Some(name)) {
        return Err(io::Error::other("simulated: no thread could be started"));
    }
    thread::Builder::new()
        .name(format!("fleet-agent-{name}"))
        .spawn_scoped(scope, f)
}

/// Requests shutdown when dropped, including when a loop panics, so the other loop stops too.
struct StopOnExit<'a>(&'a Shutdown);

impl Drop for StopOnExit<'_> {
    fn drop(&mut self) {
        self.0.request();
    }
}

#[allow(clippy::too_many_arguments)]
fn heartbeat_loop(
    intervals: &Intervals,
    config: &Config,
    transport: &dyn Transport,
    shutdown: &Shutdown,
    started: Instant,
    updater: &Updater,
    requests: &ReportRequests,
    hint: &TaskHint,
) {
    let systemctl = crate::install::Systemctl::with_timeout(UNITS_CHECK_TIMEOUT);
    let mut heartbeat = Heartbeat::new(
        intervals,
        Backoff::new(RetryPolicy::default(), seeded(1)),
        seeded(2),
        started,
    )
    .record_first_ack_in(config.state_dir.clone())
    .with_updater(updater)
    .with_requests(requests)
    .with_capabilities(crate::tasks::Capabilities::of(&config.tasks))
    .with_units_in(
        std::path::PathBuf::from(crate::install::UNIT_DIR),
        &systemctl,
    )
    .with_process(process_start(config, started), &systemctl)
    .with_task_hint(hint);
    while !shutdown.is_requested() {
        let hostname = crate::collect::hostname();
        let wait = heartbeat.beat(transport, hostname, Instant::now(), SystemTime::now());
        // Outcomes of updates wait on disk until the server accepts them; an update in progress with
        // no supervisor gets one. Both are cheap when there is nothing to do.
        updater.tick(transport);
        if shutdown.wait(wait) {
            break;
        }
    }
}

fn tasks_loop(
    config: &Config,
    transport: &dyn Transport,
    shutdown: &Shutdown,
    updater: &Updater,
    hint: &TaskHint,
    refresh: &Arc<Refresh>,
) {
    // P3-A03: the registry of implemented task types (`tasks::IMPLEMENTED`).
    let executor = Registry::production(
        config.tasks.clone(),
        Arc::clone(refresh),
        LibcWatch::new(&config.state_dir),
    );
    let api = TasksApi(transport);
    let mut poller = Poller::new(
        &config.state_dir,
        &config.tasks,
        &executor,
        Some(updater),
        shutdown,
        hint,
        config.task_poll,
        Backoff::new(RetryPolicy::default(), seeded(9)),
    );
    while !shutdown.is_requested() {
        let wait = poller.tick(&api, Instant::now(), SystemTime::now());
        if shutdown.wait(wait) {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn inventory_loop(
    intervals: &Intervals,
    first_at: Instant,
    state_dir: &Path,
    collector: &Collector,
    transport: &dyn Transport,
    shutdown: &Shutdown,
    requests: &ReportRequests,
    refresh: &Refresh,
) {
    // The VM test's crash loop on a confirmed version (#180): only its fault build has this.
    #[cfg(fleet_vm_fault)]
    crate::vm_fault::check(state_dir);
    // The VM test's memory-limit kill (#251): only its fault build has this.
    #[cfg(fleet_vm_fault)]
    crate::vm_fault::leak(state_dir);
    let mut reporter = Reporter::new(
        intervals,
        state_dir.to_owned(),
        Backoff::new(RetryPolicy::reports(), seeded(3)),
        seeded(4),
    )
    .first_report_at(first_at);
    while !shutdown.is_requested() {
        // Both are taken: one report answers the directive and the task (P3-A04).
        let directive = requests.take(ReportType::Inventory).is_some();
        if refresh.take(ReportType::Inventory) | directive {
            reporter.request();
        }
        let wake = reporter.tick(Instant::now(), &mut || collector.collect(), transport);
        if reporter.take_answered() {
            requests.answered(ReportType::Inventory, Instant::now());
        }
        if let Some(done) = reporter.take_requested_done() {
            refresh.settle(ReportType::Inventory, done);
        }
        let wait = wake
            .saturating_duration_since(Instant::now())
            .min(REQUEST_POLL);
        if shutdown.wait(wait) {
            break;
        }
    }
}

fn config_loop(
    interval: Duration,
    first_at: Instant,
    host: &dyn Host,
    transport: &dyn Transport,
    shutdown: &Shutdown,
    requests: &ReportRequests,
    refresh: &Refresh,
) {
    let mut reporter = config::Reporter::new(
        host,
        interval,
        Backoff::new(RetryPolicy::reports(), seeded(5)),
        seeded(6),
    )
    .first_report_at(first_at)
    .stopping_on(shutdown);
    while !shutdown.is_requested() {
        // Both are taken: one report answers the directive and the task (P3-A04).
        let directive = requests.take(ReportType::Config).is_some();
        if refresh.take(ReportType::Config) | directive {
            reporter.request();
        }
        let wake = reporter.tick(Instant::now(), transport);
        if reporter.take_answered() {
            requests.answered(ReportType::Config, Instant::now());
        }
        if let Some(done) = reporter.take_requested_done() {
            refresh.settle(ReportType::Config, done);
        }
        let wait = wake
            .saturating_duration_since(Instant::now())
            .min(REQUEST_POLL);
        if shutdown.wait(wait) {
            break;
        }
    }
}

/// The library scan's setting (VT-A02): off, or on with this binary, which the scan unit runs.
fn library_scan(enabled: bool) -> crate::in_use::Scan {
    if !enabled {
        return crate::in_use::Scan::Off;
    }
    crate::in_use::Scan::On(
        std::env::current_exe()
            .map_err(|e| format!("the agent's own path cannot be read: {e}"))
            .and_then(|path| {
                path.to_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "the agent's own path is not valid UTF-8".to_owned())
            }),
    )
}

#[allow(clippy::too_many_arguments)]
fn packages_loop(
    interval: Duration,
    first_at: Instant,
    host: &dyn Host,
    transport: &dyn Transport,
    shutdown: &Shutdown,
    requests: &ReportRequests,
    refresh: &Refresh,
    scan: crate::in_use::Scan,
    state_dir: &std::path::Path,
) {
    let mut reporter = packages::Reporter::new(
        host,
        interval,
        Backoff::new(RetryPolicy::reports(), seeded(7)),
        seeded(8),
    )
    .first_report_at(first_at)
    .stopping_on(shutdown)
    .with_in_use(scan, state_dir);
    while !shutdown.is_requested() {
        // Both are taken: one report answers the directive and the task (P3-A04).
        let directive = requests.take(ReportType::Packages).is_some();
        if refresh.take(ReportType::Packages) | directive {
            reporter.request();
        }
        let wake = reporter.tick(Instant::now(), transport);
        if reporter.take_answered() {
            requests.answered(ReportType::Packages, Instant::now());
        }
        if let Some(done) = reporter.take_requested_done() {
            refresh.settle(ReportType::Packages, done);
        }
        let wait = wake
            .saturating_duration_since(Instant::now())
            .min(REQUEST_POLL);
        if shutdown.wait(wait) {
            break;
        }
    }
}

/// When a failure in a tick that began at the (simulated) `now` happened: `now` moved on by the real
/// time since `tick_started`. A backoff or `Retry-After` delay is a wait *after* the failure, so it is
/// counted from here; counted from `now`, a request that took its whole 30 s timeout would have used
/// up a 5 s backoff and been retried at once (review of #117). Tests drive `now` by hand and lose only
/// the few real milliseconds a tick takes.
fn failed_at(now: Instant, tick_started: Instant) -> Instant {
    now + tick_started.elapsed()
}

/// A jitter source per use, so the streams differ.
fn seeded(stream: u64) -> SplitMix64 {
    let mut base = SplitMix64::from_entropy();
    SplitMix64::new(base.next_u64() ^ stream.wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

/// `interval` minus a random amount up to 10% of it: spreads a fleet's requests without ever waiting
/// longer than the interval.
fn jittered(interval: Duration, rng: &mut impl Rng) -> Duration {
    let spread = (interval / 10).as_millis() as u64;
    if spread == 0 {
        return interval;
    }
    interval - Duration::from_millis(rng.next_u64() % (spread + 1))
}

/// A new report id: a random (version 4) UUID from the kernel's random source (`getrandom(2)`, so no
/// device file is needed under systemd sandboxing).
pub(crate) fn new_report_id() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(uuid_v4(bytes))
}

/// Formats 16 random bytes as a version 4, RFC 4122 variant UUID (RFC 9562, section 5.4).
fn uuid_v4(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let h = crate::release::hex(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// Remembers which messages were already logged, so a server that repeats an unknown directive on
/// every heartbeat produces one log line, not one a minute. Bounded: past the limit, nothing new is
/// remembered and repeats are logged again rather than growing memory.
#[derive(Default)]
struct Notes(HashSet<String>);

impl Notes {
    const LIMIT: usize = 256;

    /// `true` the first time `note` is seen.
    fn first(&mut self, note: &str) -> bool {
        if self.0.contains(note) {
            return false;
        }
        if self.0.len() < Self::LIMIT {
            self.0.insert(note.to_owned());
        }
        true
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::client::tests::trusting_client;
    use crate::config::tests as cfg;
    use crate::test_support::{TempDir, TestPki, TlsServer};
    use std::cell::RefCell;
    use std::collections::VecDeque;

    type Reply = Box<dyn FnOnce(&serde_json::Value) -> Result<ApiResponse, ApiError>>;

    /// A scripted transport: answers from a queue and records every request. With the queue empty it
    /// accepts the request as the real server would if `accepting`, and otherwise fails as if the
    /// server were down.
    pub struct FakeTransport {
        replies: RefCell<VecDeque<Reply>>,
        accepting: std::cell::Cell<bool>,
        sent: RefCell<Vec<(String, serde_json::Value)>>,
        gets: RefCell<VecDeque<Result<Conditional, ApiError>>>,
        /// The `If-None-Match` of every GET, in order.
        got: RefCell<Vec<Option<String>>>,
        /// The paths of the requests sent gzip-compressed, in order.
        gzipped: RefCell<Vec<String>>,
    }

    impl FakeTransport {
        pub fn new(replies: Vec<Result<ApiResponse, ApiError>>) -> Self {
            let transport = Self {
                replies: RefCell::default(),
                accepting: std::cell::Cell::new(false),
                sent: RefCell::default(),
                gets: RefCell::default(),
                got: RefCell::default(),
                gzipped: RefCell::default(),
            };
            for reply in replies {
                transport.push(reply);
            }
            transport
        }

        pub fn push(&self, reply: Result<ApiResponse, ApiError>) {
            self.push_with(move |_| reply);
        }

        /// Queues a reply computed from the request body.
        pub fn push_with(
            &self,
            reply: impl FnOnce(&serde_json::Value) -> Result<ApiResponse, ApiError> + 'static,
        ) {
            self.replies.borrow_mut().push_back(Box::new(reply));
        }

        pub fn set_accepting(&self, accepting: bool) {
            self.accepting.set(accepting);
        }

        /// Queues the answer to the next GET.
        pub fn push_get(&self, reply: Result<Conditional, ApiError>) {
            self.gets.borrow_mut().push_back(reply);
        }

        pub fn gets(&self) -> Vec<Option<String>> {
            self.got.borrow().clone()
        }

        pub fn sent(&self) -> Vec<(String, serde_json::Value)> {
            self.sent.borrow().clone()
        }

        /// The paths of the requests that were sent gzip-compressed.
        pub fn gzipped(&self) -> Vec<String> {
            self.gzipped.borrow().clone()
        }
    }

    impl Transport for FakeTransport {
        fn post(&self, path: &str, body: &serde_json::Value) -> Result<ApiResponse, ApiError> {
            self.sent.borrow_mut().push((path.to_owned(), body.clone()));
            let next = self.replies.borrow_mut().pop_front();
            match next {
                Some(reply) => reply(body),
                None if self.accepting.get() => {
                    if path == heartbeat::HEARTBEAT_PATH {
                        ok(
                            serde_json::json!({"server_time": "2026-01-01T12:00:00Z", "directives": {}}),
                        )
                    } else if path == config::CONFIG_PATH {
                        ok(serde_json::json!({
                            "report_id": body["report_id"],
                            "duplicate": false,
                            "manifest_version": body["manifest_version"],
                        }))
                    } else {
                        ok(serde_json::json!({"report_id": body["report_id"], "duplicate": false}))
                    }
                }
                None => Err(ApiError::Transport("connection refused".into())),
            }
        }

        /// Decompresses and parses the body as the server would, then answers like [`Self::post`]; a
        /// body that is not gzip of JSON fails the test.
        fn post_gzip(&self, path: &str, gzipped: &[u8]) -> Result<ApiResponse, ApiError> {
            use std::io::Read;
            let mut json = Vec::new();
            flate2::read::GzDecoder::new(gzipped)
                .read_to_end(&mut json)
                .expect("a gzip body");
            let body: serde_json::Value = serde_json::from_slice(&json).expect("gzip of JSON");
            self.gzipped.borrow_mut().push(path.to_owned());
            self.post(path, &body)
        }

        fn get_conditional(
            &self,
            _path: &str,
            etag: Option<&str>,
        ) -> Result<Conditional, ApiError> {
            self.got.borrow_mut().push(etag.map(str::to_owned));
            match self.gets.borrow_mut().pop_front() {
                Some(reply) => reply,
                None if self.accepting.get() && etag.is_some() => Ok(Conditional::NotModified),
                None if self.accepting.get() => Ok(Conditional::Modified {
                    body: crate::facts::fake::server_manifest(),
                    etag: Some("\"m1\"".into()),
                }),
                None => Err(ApiError::Transport("connection refused".into())),
            }
        }
    }

    pub fn ok(body: serde_json::Value) -> Result<ApiResponse, ApiError> {
        Ok(ApiResponse {
            status: 200,
            body,
            request_id: Some("00000000-0000-4000-8000-0000000000aa".into()),
        })
    }

    #[test]
    fn the_startup_splay_is_bounded_uniform_and_drawn_per_loop() {
        // #200: on a restart each report loop waits uniformly in [0, min(window, interval)].
        let inventory = Duration::from_secs(900);
        let reports = Duration::from_secs(21_600);
        let splays: Vec<StartupSplay> = (0..5_000u64)
            .map(|seed| StartupSplay::new(true, inventory, reports, &mut SplitMix64::new(seed)))
            .collect();
        let check = |name: &str, of: fn(&StartupSplay) -> Duration, bound: Duration| {
            let values: Vec<Duration> = splays.iter().map(of).collect();
            assert!(values.iter().all(|d| *d <= bound), "{name}: over {bound:?}");
            let mean = values.iter().sum::<Duration>() / values.len() as u32;
            assert!(
                mean >= bound * 45 / 100 && mean <= bound * 55 / 100,
                "{name}: mean {mean:?} of {bound:?}"
            );
            // Spread over the whole window: every tenth of it gets about its share.
            let mut buckets = [0u32; 10];
            for d in &values {
                buckets[((d.as_millis() * 10 / (bound.as_millis() + 1)) as usize).min(9)] += 1;
            }
            assert!(
                buckets.iter().all(|n| (400..=600).contains(n)),
                "{name}: {buckets:?}"
            );
        };
        check("inventory", |s| s.inventory, INVENTORY_SPLAY);
        check("config", |s| s.config, REPORT_SPLAY);
        check("packages", |s| s.packages, REPORT_SPLAY);
        // Drawn separately, so a host's config and package reports do not arrive together.
        assert!(splays.iter().filter(|s| s.config == s.packages).count() < 10);
        // Never longer than the interval itself.
        let short = StartupSplay::new(
            true,
            Duration::from_secs(30),
            Duration::from_secs(120),
            &mut SplitMix64::new(3),
        );
        assert!(short.inventory <= Duration::from_secs(30));
        assert!(short.config <= Duration::from_secs(120));
        assert!(short.packages <= Duration::from_secs(120));
        // A first start has none, so a newly enrolled host shows its facts at once.
        assert_eq!(
            StartupSplay::new(false, inventory, reports, &mut SplitMix64::new(4)),
            StartupSplay::NONE
        );
    }

    #[test]
    fn a_restart_is_an_inventory_report_on_record() {
        let dir = TempDir::new();
        let state = dir.path("state");
        crate::state::ensure_dir(&state).unwrap();
        assert!(!StartupSplay::is_restart(&state));
        std::fs::write(state.join(inventory::RECORD_NAME), b"{}").unwrap();
        assert!(StartupSplay::is_restart(&state));
    }

    #[test]
    fn report_ids_are_random_uuid_v4() {
        let pattern = |id: &str| {
            let b = id.as_bytes();
            id.len() == 36
                && [8, 13, 18, 23].iter().all(|&i| b[i] == b'-')
                && b[14] == b'4'
                && matches!(b[19], b'8' | b'9' | b'a' | b'b')
                && id
                    .chars()
                    .all(|c| c == '-' || c.is_ascii_digit() || ('a'..='f').contains(&c))
        };
        let ids: HashSet<String> = (0..1000).map(|_| new_report_id().unwrap()).collect();
        assert_eq!(ids.len(), 1000);
        assert!(ids.iter().all(|id| pattern(id)), "{ids:?}");
        assert_eq!(uuid_v4([0xff; 16]), "ffffffff-ffff-4fff-bfff-ffffffffffff");
        assert_eq!(uuid_v4([0; 16]), "00000000-0000-4000-8000-000000000000");
        // Python's uuid.UUID(bytes=...) of the same bytes, with the version and variant bits set.
        let counting: [u8; 16] = std::array::from_fn(|i| i as u8);
        assert_eq!(uuid_v4(counting), "00010203-0405-4607-8809-0a0b0c0d0e0f");
    }

    #[test]
    fn jitter_stays_within_ten_percent_below() {
        let mut rng = SplitMix64::new(5);
        let waits: Vec<_> = (0..500)
            .map(|_| jittered(Duration::from_secs(60), &mut rng))
            .collect();
        assert!(
            waits
                .iter()
                .all(|w| *w >= Duration::from_secs(54) && *w <= Duration::from_secs(60))
        );
        assert!(waits.iter().collect::<HashSet<_>>().len() > 100);
        assert_eq!(
            jittered(Duration::from_millis(5), &mut rng),
            Duration::from_millis(5)
        );
    }

    #[test]
    fn notes_are_bounded() {
        let mut notes = Notes::default();
        assert!(notes.first("a"));
        assert!(!notes.first("a"));
        for i in 0..1000 {
            notes.first(&i.to_string());
        }
        assert_eq!(notes.0.len(), Notes::LIMIT);
    }

    /// A [`TlsServer`] reply for whichever endpoint a request was for.
    fn reply_for(request: &str) -> String {
        let body = if request.starts_with("POST /api/v1/heartbeat ") {
            r#"{"server_time":"2026-01-01T12:00:00Z","directives":{}}"#.to_owned()
        } else if request.starts_with("GET /api/v1/manifest/config ") {
            return crate::test_support::http_reply(
                "200 OK",
                &["X-Request-Id: req-1", "ETag: \"m1\""],
                &crate::facts::fake::server_manifest().to_string(),
            );
        } else if request.starts_with("POST /api/v1/reports/config ") {
            let id = request
                .split("\"report_id\":\"")
                .nth(1)
                .and_then(|rest| rest.get(..36))
                .unwrap_or("");
            let version = crate::facts::fake::server_manifest()["manifest_version"].clone();
            format!(r#"{{"report_id":"{id}","duplicate":false,"manifest_version":{version}}}"#)
        } else {
            let id = request
                .split("\"report_id\":\"")
                .nth(1)
                .and_then(|rest| rest.get(..36))
                .unwrap_or("");
            format!(r#"{{"report_id":"{id}","duplicate":false}}"#)
        };
        crate::test_support::http_reply("200 OK", &["X-Request-Id: req-1"], &body)
    }

    #[test]
    fn the_c_library_is_recorded_before_the_first_report_which_then_says_when_it_is_replaced() {
        let host = crate::libc_watch::tests::Host::new();
        let collector = watching_libc(
            Collector::with(
                host.root().to_owned(),
                Arc::new(crate::collect::HostSystem),
                Duration::from_secs(5),
            ),
            host.watch(),
        );
        assert!(host.state().join(crate::libc_watch::RECORD_NAME).exists());
        // Replaced before the first report.
        let _old = host.upgrade("2.43-2");
        let inventory = collector.collect();
        assert_eq!(inventory.reboot_required, Some(true));
        assert_eq!(
            inventory.reboot_required_packages,
            Some(vec!["libc6".to_owned()])
        );
    }

    #[test]
    fn run_reports_over_https_at_once_and_stops_cleanly() {
        // The real client, a local TLS server, and this machine's collectors: the first heartbeat and
        // the startup report reach the server within seconds (AC: "first heartbeat within seconds").
        let pki = TestPki::generate();
        let dir = TempDir::new();
        let server = TlsServer::serve(&pki, 5, reply_for);
        let client = trusting_client(&server, &pki, &dir);
        let state_dir = dir.path("state");
        crate::state::ensure_dir(&state_dir).unwrap();
        // No task type enabled, so the poller sends nothing to this five-request server (the
        // refresh_reports task has its own test below).
        let config = Config {
            state_dir: state_dir.clone(),
            ..Config::from_toml(&format!("{}[tasks]\nenabled = []\n", cfg::minimal())).unwrap()
        };
        let shutdown = Shutdown::default();
        let started = Instant::now();
        let (clean, requests) = thread::scope(|scope| {
            let runner = scope.spawn(|| {
                run_with(
                    &config,
                    &client,
                    &shutdown,
                    started,
                    &Collector::new(),
                    &crate::facts::fake::FakeHost::debian13(),
                    &Updater::inert(&state_dir),
                )
            });
            let requests = server.finish();
            // Both requests arrived; the record is written right after the report is accepted.
            let deadline = Instant::now() + Duration::from_secs(10);
            while !state_dir.join(inventory::RECORD_NAME).exists() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            shutdown.request();
            (runner.join().unwrap(), requests)
        });
        assert!(clean);
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "took {:?}",
            started.elapsed()
        );
        assert_eq!(requests.len(), 5, "{requests:?}");
        let mut saw_config = false;
        let mut saw_packages = false;
        for request in &requests {
            let (head, body) = request.split_once("\r\n\r\n").unwrap();
            if head.starts_with("GET /api/v1/manifest/config ") {
                continue;
            }
            let body: serde_json::Value = serde_json::from_str(body).unwrap();
            if head.starts_with("POST /api/v1/heartbeat ") {
                crate::collect::contract::assert_conforms("v1", "heartbeat.request", &body);
            } else if head.starts_with("POST /api/v1/reports/config ") {
                // P2-A01: what the agent really sends over TLS conforms to the contract.
                crate::collect::contract::assert_conforms("v1", "config.request", &body);
                saw_config = true;
            } else if head.starts_with("POST /api/v1/reports/packages ") {
                // P2-AGENT-PACKAGES: compressed on the wire, and the fake host's dpkg listing in full.
                assert!(
                    head.to_ascii_lowercase().contains("content-encoding: gzip"),
                    "{head}"
                );
                crate::collect::contract::assert_conforms("v1", "packages.request", &body);
                assert_eq!(body["manager"], "dpkg");
                assert_eq!(body["packages"].as_array().unwrap().len(), 29);
                saw_packages = true;
            } else {
                assert!(
                    head.starts_with("POST /api/v1/reports/inventory "),
                    "{head}"
                );
                crate::collect::contract::assert_conforms("v1", "inventory.request", &body);
            }
        }
        assert!(saw_config && saw_packages, "{requests:?}");
        let record: inventory::Record =
            serde_json::from_slice(&std::fs::read(state_dir.join(inventory::RECORD_NAME)).unwrap())
                .unwrap();
        assert_eq!(record.agent_version, crate::AGENT_VERSION);
    }

    /// The whole agent API in memory, for the refresh_reports task end to end: accepts every report,
    /// and delivers one refresh_reports task once the three startup reports are in.
    #[derive(Default)]
    struct AgentApi {
        /// Every POST, as (path, body), in order.
        posts: std::sync::Mutex<Vec<(String, serde_json::Value)>>,
        delivered: std::sync::atomic::AtomicBool,
        /// When the task was delivered.
        delivered_at: std::sync::Mutex<Option<Instant>>,
    }

    const TASK_ID: &str = "00000000-0000-4000-8000-0000000000a1";

    impl AgentApi {
        fn reports(&self, path: &str) -> Vec<serde_json::Value> {
            let posts = self.posts.lock().unwrap();
            posts
                .iter()
                .filter(|(p, _)| p == path)
                .map(|(_, b)| b.clone())
                .collect()
        }

        fn result(&self) -> Option<serde_json::Value> {
            self.reports(&crate::tasks::wire::result_path(TASK_ID))
                .pop()
        }
    }

    impl Transport for AgentApi {
        fn post(&self, path: &str, body: &serde_json::Value) -> Result<ApiResponse, ApiError> {
            self.posts
                .lock()
                .unwrap()
                .push((path.to_owned(), body.clone()));
            let id = serde_json::json!(TASK_ID);
            if path == heartbeat::HEARTBEAT_PATH {
                return ok(
                    serde_json::json!({"server_time": "2026-01-01T12:00:00Z", "directives": {}}),
                );
            }
            if path == crate::tasks::wire::POLL_PATH {
                let startup_done = [
                    inventory::INVENTORY_PATH,
                    config::CONFIG_PATH,
                    packages::PACKAGES_PATH,
                ]
                .iter()
                .all(|p| !self.reports(p).is_empty());
                if startup_done
                    && !self
                        .delivered
                        .swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    *self.delivered_at.lock().unwrap() = Some(Instant::now());
                    return ok(serde_json::json!({"task": {
                        "id": TASK_ID, "type": "refresh_reports", "parameters": {},
                        "timeout_seconds": 600, "catalog_version": 1,
                    }}));
                }
                return ok(serde_json::json!({"task": null}));
            }
            if path == crate::tasks::wire::start_path(TASK_ID) {
                return ok(serde_json::json!({"id": id, "state": "running", "run": true}));
            }
            if path == crate::tasks::wire::progress_path(TASK_ID) {
                return ok(serde_json::json!({"id": id, "state": "running"}));
            }
            if path == crate::tasks::wire::result_path(TASK_ID) {
                return ok(serde_json::json!({
                    "id": id, "report_id": body["report_id"], "duplicate": false,
                    "applied": true, "state": body["outcome"],
                }));
            }
            if path == config::CONFIG_PATH {
                return ok(serde_json::json!({
                    "report_id": body["report_id"],
                    "duplicate": false,
                    "manifest_version": body["manifest_version"],
                }));
            }
            ok(serde_json::json!({"report_id": body["report_id"], "duplicate": false}))
        }

        fn post_gzip(&self, path: &str, gzipped: &[u8]) -> Result<ApiResponse, ApiError> {
            use std::io::Read;
            let mut json = Vec::new();
            flate2::read::GzDecoder::new(gzipped)
                .read_to_end(&mut json)
                .expect("a gzip body");
            self.post(path, &serde_json::from_slice(&json).expect("gzip of JSON"))
        }

        fn get_conditional(&self, _: &str, etag: Option<&str>) -> Result<Conditional, ApiError> {
            Ok(match etag {
                Some(_) => Conditional::NotModified,
                None => Conditional::Modified {
                    body: crate::facts::fake::server_manifest(),
                    etag: Some("\"m1\"".into()),
                },
            })
        }
    }

    #[test]
    fn a_refresh_reports_task_sends_one_fresh_report_of_each_type_through_the_report_loops() {
        // P3-A04 AC: fresh reports at the server and a succeeded result, and no second report beside
        // the one each loop sends anyway (one startup report and one for the task, per type).
        let dir = TempDir::new();
        let state_dir = dir.path("state");
        crate::state::ensure_dir(&state_dir).unwrap();
        let config = Config {
            state_dir: state_dir.clone(),
            ..Config::from_toml(&format!(
                "{}[task_poll]\ninterval_seconds = 5\nmin_seconds = 5\n",
                cfg::minimal()
            ))
            .unwrap()
        };
        let api = AgentApi::default();
        let shutdown = Shutdown::default();
        let clean = thread::scope(|scope| {
            let runner = scope.spawn(|| {
                run_with(
                    &config,
                    &api,
                    &shutdown,
                    Instant::now(),
                    &Collector::new(),
                    &crate::facts::fake::FakeHost::debian13(),
                    &Updater::inert(&state_dir),
                )
            });
            let deadline = Instant::now() + Duration::from_secs(60);
            while api.result().is_none() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(50));
            }
            shutdown.request();
            runner.join().unwrap()
        });
        assert!(clean);
        let result = api.result().expect("the task's result was sent");
        crate::collect::contract::assert_conforms("v1", "task-result.request", &result);
        assert_eq!(result["outcome"], "succeeded", "{result}");
        assert_eq!(
            result["details"]["reports_sent"],
            serde_json::json!(["config", "inventory", "packages"])
        );
        for path in [
            inventory::INVENTORY_PATH,
            config::CONFIG_PATH,
            packages::PACKAGES_PATH,
        ] {
            let reports = api.reports(path);
            assert_eq!(reports.len(), 2, "{path}: {reports:?}");
            assert_ne!(reports[0]["report_id"], reports[1]["report_id"], "{path}");
        }
    }

    #[test]
    fn a_failed_loop_stops_the_agent() {
        // A transport that panics stands in for a bug in one loop: the other loop must not keep the
        // agent half alive.
        struct Panicking;
        impl Transport for Panicking {
            fn post(&self, path: &str, _: &serde_json::Value) -> Result<ApiResponse, ApiError> {
                if path == heartbeat::HEARTBEAT_PATH {
                    panic!("simulated bug");
                }
                Err(ApiError::Transport("down".into()))
            }

            fn post_gzip(&self, _: &str, _: &[u8]) -> Result<ApiResponse, ApiError> {
                Err(ApiError::Transport("down".into()))
            }

            fn get_conditional(&self, _: &str, _: Option<&str>) -> Result<Conditional, ApiError> {
                Err(ApiError::Transport("down".into()))
            }
        }
        let dir = TempDir::new();
        let config = Config {
            state_dir: dir.path("state"),
            ..Config::from_toml(&cfg::minimal()).unwrap()
        };
        let shutdown = Shutdown::default();
        let collector = Collector::new();
        let started = Instant::now();
        let updater = Updater::inert(&config.state_dir);
        let host = crate::facts::fake::FakeHost::debian13();
        let clean = run_with(
            &config, &Panicking, &shutdown, started, &collector, &host, &updater,
        );
        assert!(!clean);
        assert!(shutdown.is_requested());
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    thread_local! {
        /// Makes [`spawn_loop`] fail for the loop of this name, on this thread, as a thread limit would.
        pub(super) static FAIL_SPAWN: std::cell::Cell<Option<&'static str>> =
            const { std::cell::Cell::new(None) };
    }

    #[test]
    fn a_loop_that_cannot_start_stops_the_agent_at_once() {
        // Review of #117: a failed spawn was only seen after joining the loops before it, and the
        // heartbeat loop runs until shutdown, so the agent kept running without that loop. Every loop
        // is tried, the heartbeat's included.
        struct Down;
        impl Transport for Down {
            fn post(&self, _: &str, _: &serde_json::Value) -> Result<ApiResponse, ApiError> {
                Err(ApiError::Transport("down".into()))
            }
            fn post_gzip(&self, _: &str, _: &[u8]) -> Result<ApiResponse, ApiError> {
                Err(ApiError::Transport("down".into()))
            }
            fn get_conditional(&self, _: &str, _: Option<&str>) -> Result<Conditional, ApiError> {
                Err(ApiError::Transport("down".into()))
            }
        }
        for name in ["heartbeat", "inventory", "config", "packages"] {
            let dir = TempDir::new();
            let config = Config {
                state_dir: dir.path("state"),
                ..Config::from_toml(&cfg::minimal()).unwrap()
            };
            let shutdown = Shutdown::default();
            let (done, finished) = std::sync::mpsc::channel();
            let outcome = thread::scope(|scope| {
                scope.spawn(|| {
                    FAIL_SPAWN.with(|fail| fail.set(Some(name)));
                    let collector = Collector::new();
                    let updater = Updater::inert(&config.state_dir);
                    let host = crate::facts::fake::FakeHost::debian13();
                    let clean = run_with(
                        &config,
                        &Down,
                        &shutdown,
                        Instant::now(),
                        &collector,
                        &host,
                        &updater,
                    );
                    let _ = done.send(clean);
                });
                let outcome = finished.recv_timeout(Duration::from_secs(20));
                // Unblock the run if it is still going (the old behaviour), so the test fails, not hangs.
                shutdown.request();
                outcome
            });
            assert_eq!(
                outcome,
                Ok(false),
                "the {name} loop could not start, but the agent kept running"
            );
        }
    }

    fn recovery_status() -> crate::recovery::Status {
        crate::recovery::Status {
            entered_at: "2026-01-01T12:00:00.000Z".into(),
            reason: "a loop of the agent failed: panicked in fleet-agent-inventory".into(),
            retry_at: "2026-01-01T13:00:00.000Z".into(),
        }
    }

    #[test]
    fn recovery_mode_only_heartbeats_and_hands_back_to_normal_mode_after_its_time() {
        // #180, ADR 0030: no collector, report, or task loop; every heartbeat says why; after
        // `retry_after`, with no update in progress, it starts the service again, which ends it.
        let dir = TempDir::new();
        let config = Config {
            state_dir: dir.path("state"),
            ..Config::from_toml(&cfg::minimal()).unwrap()
        };
        std::fs::create_dir(&config.state_dir).unwrap();
        let transport = FakeTransport::new(vec![]);
        transport.set_accepting(true);
        let shutdown = Shutdown::default();
        let updater = Updater::inert(&config.state_dir);
        let tries = std::cell::Cell::new(0);
        let try_normal = || {
            tries.set(tries.get() + 1);
            // Recovery mode's watcher stops it once the service runs.
            shutdown.request();
            Ok(())
        };
        let started = Instant::now();
        run_recovery(
            &config,
            &transport,
            &shutdown,
            started,
            &updater,
            recovery_status(),
            Duration::ZERO,
            &try_normal,
        );
        assert_eq!(tries.get(), 1);
        let sent = transport.sent();
        assert!(!sent.is_empty());
        for (path, body) in &sent {
            assert_eq!(path, heartbeat::HEARTBEAT_PATH, "recovery mode sent {path}");
            crate::collect::contract::assert_conforms("v1", "heartbeat.request", body);
            assert_eq!(body["recovery"]["reason"], recovery_status().reason);
            assert_eq!(body["recovery"]["entered_at"], "2026-01-01T12:00:00.000Z");
            assert_eq!(body["recovery"]["retry_at"], "2026-01-01T13:00:00.000Z");
            // No task is offered to a host in recovery mode.
            assert!(body.get("tasks").is_none());
        }
        // It confirms nothing: no record of an acknowledged heartbeat for `install` either.
        assert!(!config.state_dir.join(ACK_RECORD).exists());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn recovery_mode_does_not_try_normal_mode_during_an_update_or_before_its_time() {
        let dir = TempDir::new();
        let config = Config {
            state_dir: dir.path("state"),
            ..Config::from_toml(&cfg::minimal()).unwrap()
        };
        std::fs::create_dir(&config.state_dir).unwrap();
        let transport = FakeTransport::new(vec![]);
        transport.set_accepting(true);
        let updater = Updater::inert(&config.state_dir);
        let tries = std::cell::Cell::new(0);
        let try_normal = || {
            tries.set(tries.get() + 1);
            Err("start refused".to_owned())
        };
        let run_for = |retry_after: Duration| {
            let shutdown = Shutdown::default();
            let stopper = shutdown.clone();
            let stop = thread::spawn(move || {
                thread::sleep(Duration::from_millis(1_500));
                stopper.request();
            });
            run_recovery(
                &config,
                &transport,
                &shutdown,
                Instant::now(),
                &updater,
                recovery_status(),
                retry_after,
                &try_normal,
            );
            stop.join().unwrap();
        };
        // Not yet time.
        run_for(Duration::from_secs(3_600));
        assert_eq!(tries.get(), 0);
        // Time, but an update is in progress (its record exists): the service must not restart under it.
        std::fs::write(config.state_dir.join("update.json"), "{}").unwrap();
        assert!(!updater.idle());
        run_for(Duration::ZERO);
        assert_eq!(tries.get(), 0);
        // Time and idle: tried once, and after a failed try not again at once (an hour later).
        std::fs::remove_file(config.state_dir.join("update.json")).unwrap();
        assert!(updater.idle());
        run_for(Duration::ZERO);
        assert_eq!(tries.get(), 1);
    }

    #[test]
    fn offers_put_off_the_try_of_normal_mode_for_an_hour_at_most() {
        // Review of #222: a server that sends a new offer every heartbeat keeps `busy` set, which alone
        // must not keep the agent in recovery mode for good. An update record still always defers it.
        let dir = TempDir::new();
        let config = Config {
            state_dir: dir.path("state"),
            ..Config::from_toml(&cfg::minimal()).unwrap()
        };
        std::fs::create_dir(&config.state_dir).unwrap();
        let transport = FakeTransport::new(vec![]);
        transport.set_accepting(true);
        let updater = Updater::inert(&config.state_dir);
        let tries = std::cell::Cell::new(0);
        let try_normal = || {
            tries.set(tries.get() + 1);
            Err("start refused".to_owned())
        };
        let run_since = |started: Instant| {
            let shutdown = Shutdown::default();
            let stopper = shutdown.clone();
            let stop = thread::spawn(move || {
                thread::sleep(Duration::from_millis(1_500));
                stopper.request();
            });
            run_recovery(
                &config,
                &transport,
                &shutdown,
                started,
                &updater,
                recovery_status(),
                Duration::ZERO,
                &try_normal,
            );
            stop.join().unwrap();
        };
        let Some(long_ago) = Instant::now().checked_sub(RECOVERY_DEFER_AT_MOST * 2) else {
            return; // a clock that started less than two hours ago cannot express this
        };
        updater.set_busy(true);
        run_since(Instant::now());
        assert_eq!(tries.get(), 0, "due, but an offer is being worked on");
        run_since(long_ago);
        assert_eq!(tries.get(), 1, "overdue by more than the cap");
        std::fs::write(config.state_dir.join("update.json"), "{}").unwrap();
        run_since(long_ago);
        assert_eq!(tries.get(), 1, "an update record always defers it");
        updater.set_busy(false);
    }
}
