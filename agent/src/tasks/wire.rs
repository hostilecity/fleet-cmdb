//! The task API as the agent speaks it (P3-S03, P3-S04, P3-S05, `docs/api/README.md` "Tasks"):
//! `POST /api/v1/tasks/poll` (`task-poll.*`), `POST /api/v1/tasks/<id>/start` (`task-start.*`),
//! `POST /api/v1/tasks/<id>/progress` (`task-progress.*`), and `POST /api/v1/tasks/<id>/result`
//! (`task-result.*`). The tests check every request this module builds against the schemas and read
//! every example response.
//!
//! The poller sees only [`TaskApi`]. A response this agent cannot read is never a task: a poll reply
//! whose task is malformed, or a start reply without a readable `run`, is a failed request, so nothing
//! malformed is recorded or run. The poll's `poll_seconds` and `cancel` (#31) are hints: one that cannot
//! be read is ignored, never a reason to drop the task beside it.

use serde_json::{Map, Value, json};

use super::executor::Delivered;
use super::ledger::Outcome;
use crate::client::{ApiError, ApiResponse};
use crate::report::Transport;
use crate::{AGENT_SCHEMA_VERSION, AGENT_VERSION};

pub const POLL_PATH: &str = "/api/v1/tasks/poll";

pub fn start_path(id: &str) -> String {
    format!("/api/v1/tasks/{id}/start")
}

pub fn result_path(id: &str) -> String {
    format!("/api/v1/tasks/{id}/result")
}

pub fn progress_path(id: &str) -> String {
    format!("/api/v1/tasks/{id}/progress")
}

/// What a poll returned.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PollReply {
    /// The task, or none.
    pub task: Option<Delivered>,
    /// The poll interval the server wants (10 to 300 s), to be clamped to the configured bounds.
    pub poll_seconds: Option<u64>,
    /// The id of a running task the server asks the agent to stop (P3-S05).
    pub cancel: Option<String>,
}

impl From<Option<Delivered>> for PollReply {
    fn from(task: Option<Delivered>) -> Self {
        Self {
            task,
            ..Self::default()
        }
    }
}

/// What a progress report returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressReply {
    /// The task's state on the server.
    pub state: String,
    /// Whether the server asks the agent to stop this task.
    pub cancel: bool,
}

/// What `start` or `result` returned, when the request itself got an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// `start`: `run: true`. `result`: stored (also a duplicate, or a late annotation).
    Accepted,
    /// `start`: `run: false`, with the server's state. `result`: refused for good (`409 task_conflict`,
    /// `404 not_found`, `422`), with the error code. Sending it again cannot help.
    Rejected(String),
}

/// The task endpoints. [`Api`] over the agent's [`Transport`] in production; a fake in tests.
pub trait TaskApi {
    fn poll(&self) -> Result<PollReply, ApiError>;
    /// `started_at` is the `started` record's time (RFC 3339 UTC).
    fn start(&self, id: &str, started_at: &str) -> Result<Reply, ApiError>;
    fn result(&self, id: &str, body: &Value) -> Result<Reply, ApiError>;
    /// Reports a running task's progress (`percent`, if known) and reads the server's answer.
    fn progress(&self, id: &str, percent: Option<u8>) -> Result<ProgressReply, ApiError>;
}

/// [`TaskApi`] over a [`Transport`].
pub struct Api<'a>(pub &'a dyn Transport);

impl TaskApi for Api<'_> {
    fn poll(&self) -> Result<PollReply, ApiError> {
        let response = self.0.post(POLL_PATH, &poll_body())?;
        parse_poll(&response.body).map_err(ApiError::InvalidResponse)
    }

    fn start(&self, id: &str, started_at: &str) -> Result<Reply, ApiError> {
        match final_or_retry(self.0.post(&start_path(id), &start_body(started_at)))? {
            Ok(response) => parse_start(&response.body).map_err(ApiError::InvalidResponse),
            Err(rejected) => Ok(rejected),
        }
    }

    fn result(&self, id: &str, body: &Value) -> Result<Reply, ApiError> {
        let sent = match self.0.post(&result_path(id), body) {
            // A server older than UB-TASKS refuses the reason it does not know with 400. Retried as is, the result
            // would never be accepted: it goes once more as `not_supported`, the nearest code such a server knows,
            // with a line saying so before the output that names what the agent found (review of #436).
            Err(ApiError::Rejected { status: 400, .. })
                if body["reason"] == crate::tasks::executor::NOT_IN_FLEET_PROFILE =>
            {
                self.0.post(&result_path(id), &older_server_refusal(body))
            }
            sent => sent,
        };
        Ok(match final_or_retry(sent)? {
            Ok(_) => Reply::Accepted,
            Err(rejected) => rejected,
        })
    }

    fn progress(&self, id: &str, percent: Option<u8>) -> Result<ProgressReply, ApiError> {
        let response = self.0.post(&progress_path(id), &progress_body(percent))?;
        parse_progress(id, &response.body).map_err(ApiError::InvalidResponse)
    }
}

/// `body`, a `not_in_fleet_profile` refusal, as a server that predates the code takes it: `not_supported`, with
/// the reason named first in the output. Always the same for the same body, so a retry is a duplicate.
fn older_server_refusal(body: &Value) -> Value {
    let mut body = body.clone();
    body["reason"] = Value::from("not_supported");
    let output = body["output"].as_str().unwrap_or_default();
    body["output"] = Value::from(format!(
        "[fleet-agent: not_in_fleet_profile, sent as not_supported because this server does not know that code yet]\n{output}"
    ));
    body
}

/// An answered request (`Ok(Ok)`), a refusal that is final (`Ok(Err)`), or an error to retry.
fn final_or_retry(
    sent: Result<ApiResponse, ApiError>,
) -> Result<Result<ApiResponse, Reply>, ApiError> {
    match sent {
        Ok(response) => Ok(Ok(response)),
        Err(ApiError::Rejected {
            status: 404 | 409 | 422,
            code,
            ..
        }) => Ok(Err(Reply::Rejected(crate::logging::sanitize(&code, 64)))),
        Err(e) => Err(e),
    }
}

/// `task-poll.request`.
pub fn poll_body() -> Value {
    json!({"schema_version": AGENT_SCHEMA_VERSION, "agent_version": AGENT_VERSION})
}

/// `task-start.request`.
pub fn start_body(started_at: &str) -> Value {
    json!({
        "schema_version": AGENT_SCHEMA_VERSION,
        "agent_version": AGENT_VERSION,
        "started_at": started_at,
    })
}

/// `task-progress.request`.
pub fn progress_body(percent: Option<u8>) -> Value {
    json!({
        "schema_version": AGENT_SCHEMA_VERSION,
        "agent_version": AGENT_VERSION,
        "percent": percent.map(|p| p.min(100)),
    })
}

/// Reads `task-poll.response`.
pub fn parse_poll(body: &Value) -> Result<PollReply, String> {
    let object = body
        .as_object()
        .ok_or("the poll response is not an object")?;
    let task = match object.get("task") {
        Some(Value::Null) => None,
        Some(task) => Some(parse_task(task)?),
        None => return Err("the poll response has no task".into()),
    };
    let poll_seconds = object
        .get("poll_seconds")
        .and_then(Value::as_u64)
        .filter(|s| (10..=300).contains(s));
    Ok(PollReply {
        task,
        poll_seconds,
        cancel: cancel_id(object.get("cancel")),
    })
}

/// The id in a `cancel` directive, if it is one.
fn cancel_id(cancel: Option<&Value>) -> Option<String> {
    cancel?
        .get("id")?
        .as_str()
        .filter(|id| super::ledger::is_task_id(id))
        .map(str::to_owned)
}

/// Reads `task-progress.response` for task `id`.
pub fn parse_progress(id: &str, body: &Value) -> Result<ProgressReply, String> {
    let state = body
        .get("state")
        .and_then(Value::as_str)
        .ok_or("the progress response has no state")?;
    Ok(ProgressReply {
        state: crate::logging::sanitize(state, 32),
        cancel: cancel_id(body.get("cancel")).is_some_and(|c| c == id),
    })
}

fn parse_task(task: &Value) -> Result<Delivered, String> {
    let object = task.as_object().ok_or("the task is not an object")?;
    let text = |name: &str| -> Result<String, String> {
        object
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("the task has no `{name}` string"))
    };
    let number = |name: &str| -> Result<u64, String> {
        object
            .get(name)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("the task has no whole-number `{name}`"))
    };
    let id = text("id")?;
    if !super::ledger::is_task_id(&id) {
        return Err("the task id is not a lower-case UUID".into());
    }
    let task_type = text("type")?;
    if !super::catalog::is_type_id(&task_type) {
        return Err("the task type is not a type id".into());
    }
    let parameters = object
        .get("parameters")
        .filter(|p| p.is_object())
        .cloned()
        .ok_or("the task's parameters are not an object")?;
    let timeout_seconds = number("timeout_seconds")?;
    if !(1..=86_400).contains(&timeout_seconds) {
        return Err("the task's timeout_seconds is outside 1..=86400".into());
    }
    let catalog_version = u32::try_from(number("catalog_version")?)
        .map_err(|_| "the task's catalog_version is too large".to_owned())?;
    Ok(Delivered {
        id,
        task_type,
        parameters,
        timeout_seconds,
        catalog_version,
    })
}

/// Reads `task-start.response`: whether the agent may run the task.
pub fn parse_start(body: &Value) -> Result<Reply, String> {
    let run = body
        .get("run")
        .and_then(Value::as_bool)
        .ok_or("the start response has no `run` boolean")?;
    if run {
        return Ok(Reply::Accepted);
    }
    let state = body.get("state").and_then(Value::as_str).unwrap_or("");
    Ok(Reply::Rejected(crate::logging::sanitize(state, 32)))
}

/// What a result body says.
#[derive(Debug, Clone)]
pub struct ResultFields<'a> {
    pub outcome: Outcome,
    /// Required for `failed` and `refused`, absent otherwise.
    pub reason: Option<&'a str>,
    pub exit_status: Option<i32>,
    pub started_at: Option<String>,
    pub finished_at: String,
    pub output: String,
    pub output_truncated: bool,
    pub details: Map<String, Value>,
}

/// `task-result.request`, with a new `report_id`. The body is stored before it is first sent and sent
/// unchanged on every retry, so the `report_id` stays the same (P3-S04's idempotency).
pub fn result_body(fields: &ResultFields<'_>) -> Value {
    let report_id = crate::report::new_report_id().unwrap_or_else(|_| fallback_report_id());
    let mut body = Map::new();
    body.insert("schema_version".into(), json!(AGENT_SCHEMA_VERSION));
    body.insert("agent_version".into(), json!(AGENT_VERSION));
    body.insert("report_id".into(), json!(report_id));
    body.insert("outcome".into(), json!(fields.outcome.as_str()));
    let reason = match fields.outcome {
        Outcome::Failed | Outcome::Refused => fields.reason,
        _ => None,
    };
    body.insert("reason".into(), json!(reason));
    // The schema's range; a signal or anything odd is "no exit status".
    let exit_status = fields.exit_status.filter(|s| (0..=255).contains(s));
    body.insert("exit_status".into(), json!(exit_status));
    body.insert("started_at".into(), json!(fields.started_at));
    body.insert("finished_at".into(), json!(fields.finished_at));
    body.insert("details".into(), Value::Object(fields.details.clone()));
    body.insert("output".into(), json!(fields.output));
    body.insert("output_truncated".into(), json!(fields.output_truncated));
    Value::Object(body)
}

/// A report id when the kernel's random source fails: still a well-formed v4 UUID, from the clock.
fn fallback_report_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut bytes = nanos.to_be_bytes();
    bytes[0] ^= std::process::id() as u8;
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

/// The outcome and reason a stored result body says.
pub fn outcome_of(body: &Value) -> Option<(Outcome, Option<String>)> {
    let outcome: Outcome = serde_json::from_value(body.get("outcome")?.clone()).ok()?;
    let reason = body
        .get("reason")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some((outcome, reason))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::contract::assert_conforms;
    use crate::report::tests::{FakeTransport, ok};

    fn example(schema: &str, kind: &str) -> Vec<(String, Value)> {
        let dir = crate::collect::contract::root()
            .join("examples/v1")
            .join(schema)
            .join(kind);
        let mut out: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| {
                let path = e.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (
                    name,
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap(),
                )
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        assert!(!out.is_empty(), "no examples in {}", dir.display());
        out
    }

    #[test]
    fn requests_conform_to_the_contract() {
        assert_conforms("v1", "task-poll.request", &poll_body());
        assert_conforms(
            "v1",
            "task-start.request",
            &start_body("2026-01-01T12:00:00.000Z"),
        );
        let base = ResultFields {
            outcome: Outcome::Succeeded,
            reason: None,
            exit_status: Some(0),
            started_at: Some("2026-01-01T12:00:00.000Z".into()),
            finished_at: "2026-01-01T12:00:02.000Z".into(),
            output: "done\n".into(),
            output_truncated: false,
            details: Map::new(),
        };
        for (outcome, reason) in [
            (Outcome::Succeeded, None),
            (Outcome::Succeeded, Some("interrupted")),
            (Outcome::Failed, Some("interrupted")),
            (Outcome::Failed, Some("agent_error")),
            (Outcome::Refused, Some("not_supported")),
            (Outcome::Refused, Some("not_enabled_locally")),
            (Outcome::Refused, Some("unknown_type")),
            (Outcome::Refused, Some("invalid_params")),
            (Outcome::TimedOut, None),
            (Outcome::Cancelled, None),
        ] {
            for exit_status in [None, Some(0), Some(-9), Some(300)] {
                let body = result_body(&ResultFields {
                    outcome,
                    reason,
                    exit_status,
                    started_at: None,
                    ..base.clone()
                });
                assert_conforms("v1", "task-result.request", &body);
            }
        }
        // A new report id each time; a stored body keeps its own.
        assert_ne!(
            result_body(&base)["report_id"],
            result_body(&base)["report_id"]
        );
        let id = fallback_report_id();
        assert!(super::super::ledger::is_task_id(&id), "{id}");
    }

    #[test]
    fn every_poll_example_reads_as_the_contract_says() {
        for (name, body) in example("task-poll.response", "valid") {
            let reply = parse_poll(&body).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                reply.poll_seconds,
                body.get("poll_seconds").and_then(Value::as_u64),
                "{name}"
            );
            assert_eq!(
                reply.cancel.as_deref(),
                body.pointer("/cancel/id").and_then(Value::as_str),
                "{name}"
            );
            match &reply.task {
                None => assert!(
                    ["no-task.json", "cancel-running-task.json"].contains(&name.as_str()),
                    "{name}"
                ),
                Some(task) => {
                    assert_eq!(task.id, body["task"]["id"], "{name}");
                    assert_eq!(task.task_type, body["task"]["type"], "{name}");
                    assert_eq!(task.parameters, body["task"]["parameters"], "{name}");
                    assert_eq!(
                        task.timeout_seconds, body["task"]["timeout_seconds"],
                        "{name}"
                    );
                }
            }
        }
        // Every invalid example is refused before it becomes a task, except the ones about parameter
        // values, which the executor's typed checks refuse (`invalid_params`, P3-A03).
        let caught_by_executor = [
            "parameter-name-uppercase.json",
            "parameter-too-long.json",
            "parameter-list.json",
            "parameter-object.json",
        ];
        // A hint the agent cannot read is ignored, never a reason to drop a task beside it.
        let ignored_hints = ["cancel-without-id.json", "poll-seconds-below-ten.json"];
        for name in ignored_hints {
            let body = example("task-poll.response", "invalid")
                .into_iter()
                .find(|(n, _)| n == name)
                .unwrap_or_else(|| panic!("{name} is missing"))
                .1;
            let reply = parse_poll(&body).unwrap();
            assert_eq!((reply.poll_seconds, reply.cancel), (None, None), "{name}");
        }
        for (name, body) in example("task-poll.response", "invalid") {
            if caught_by_executor.contains(&name.as_str()) || ignored_hints.contains(&name.as_str())
            {
                continue;
            }
            assert!(parse_poll(&body).is_err(), "{name} was read as a task");
        }
    }

    #[test]
    fn progress_requests_conform_and_replies_carry_the_cancel() {
        for percent in [None, Some(0), Some(50), Some(100), Some(250)] {
            assert_conforms("v1", "task-progress.request", &progress_body(percent));
        }
        let id = "00000000-0000-4000-8000-0000000000a1";
        for (name, body) in example("task-progress.response", "valid") {
            let reply = parse_progress(id, &body).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(reply.state, body["state"], "{name}");
            assert_eq!(
                reply.cancel,
                body.get("cancel").is_some_and(|c| !c.is_null()),
                "{name}"
            );
        }
        // A cancel for another task is not one for this task.
        let other = json!({"id": id, "state": "running", "cancel": {"id": "1c6d9b5f-2e7a-4b4c-8d3e-8f9a0b1c2d3e"}});
        assert!(!parse_progress(id, &other).unwrap().cancel);
        assert!(parse_progress(id, &json!({"id": id})).is_err());
        let transport = FakeTransport::new(vec![ok(json!({"id": id, "state": "running"}))]);
        assert_eq!(
            Api(&transport).progress(id, Some(40)).unwrap(),
            ProgressReply {
                state: "running".into(),
                cancel: false
            }
        );
        assert_eq!(
            transport.sent()[0].0,
            format!("/api/v1/tasks/{id}/progress")
        );
    }

    #[test]
    fn start_examples_say_whether_to_run() {
        for (name, body) in example("task-start.response", "valid") {
            let reply = parse_start(&body).unwrap();
            assert_eq!(reply == Reply::Accepted, body["run"] == true, "{name}");
        }
        assert!(parse_start(&json!({"id": "x", "state": "running"})).is_err());
        assert_eq!(
            parse_start(&json!({"state": "cancelled", "run": false})).unwrap(),
            Reply::Rejected("cancelled".into())
        );
    }

    #[test]
    fn an_older_server_that_refuses_not_in_fleet_profile_gets_it_as_not_supported_once() {
        let id = "00000000-0000-4000-8000-0000000000a2";
        let refused = |reason: &str| {
            json!({"schema_version": 1, "agent_version": "0.3.0", "report_id": "00000000-0000-4000-8000-000000000001",
                   "outcome": "refused", "reason": reason, "started_at": null, "finished_at": "2026-01-01T12:00:01Z",
                   "output": "this VM runs Ubuntu 26.10", "output_truncated": false, "details": null})
        };
        let bad_request = || {
            Err(ApiError::Rejected {
                status: 400,
                code: "validation_failed".into(),
                message: String::new(),
                request_id: None,
            })
        };
        let transport = FakeTransport::new(vec![bad_request(), ok(json!({"applied": true}))]);
        assert_eq!(
            Api(&transport)
                .result(id, &refused("not_in_fleet_profile"))
                .unwrap(),
            Reply::Accepted
        );
        let sent = transport.sent();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].1["reason"], "not_in_fleet_profile");
        assert_eq!(sent[1].1["reason"], "not_supported");
        assert!(
            sent[1].1["output"]
                .as_str()
                .unwrap()
                .starts_with("[fleet-agent: not_in_fleet_profile, sent as not_supported")
        );
        assert!(
            sent[1].1["output"]
                .as_str()
                .unwrap()
                .ends_with("this VM runs Ubuntu 26.10")
        );
        assert_conforms("v1", "task-result.request", &sent[1].1);
        // Any other 400 is retried as before, and is never rewritten.
        let transport = FakeTransport::new(vec![bad_request()]);
        assert!(
            Api(&transport)
                .result(id, &refused("protected_service"))
                .is_err()
        );
        assert_eq!(transport.sent().len(), 1);
        // A current server never sees the fallback.
        let transport = FakeTransport::new(vec![ok(json!({"applied": true}))]);
        assert_eq!(
            Api(&transport)
                .result(id, &refused("not_in_fleet_profile"))
                .unwrap(),
            Reply::Accepted
        );
        assert_eq!(transport.sent().len(), 1);
    }

    #[test]
    fn requests_go_to_the_documented_paths_and_final_refusals_are_told_from_retries() {
        let id = "00000000-0000-4000-8000-0000000000a1";
        let transport = FakeTransport::new(vec![
            ok(json!({"task": null})),
            ok(json!({"id": id, "state": "running", "run": true})),
            Err(ApiError::Rejected {
                status: 409,
                code: "task_conflict".into(),
                message: String::new(),
                request_id: None,
            }),
            Err(ApiError::Server {
                status: 503,
                code: String::new(),
                retry_after: None,
                request_id: None,
            }),
            ok(json!({"task": {"id": "x"}})),
        ]);
        let api = Api(&transport);
        assert_eq!(api.poll().unwrap(), PollReply::default());
        assert_eq!(
            api.start(id, "2026-01-01T12:00:00.000Z").unwrap(),
            Reply::Accepted
        );
        assert_eq!(
            api.result(id, &json!({})).unwrap(),
            Reply::Rejected("task_conflict".into())
        );
        assert!(api.result(id, &json!({})).is_err());
        assert!(matches!(api.poll(), Err(ApiError::InvalidResponse(_))));
        let paths: Vec<String> = transport.sent().into_iter().map(|(p, _)| p).collect();
        assert_eq!(
            paths,
            [
                POLL_PATH.to_owned(),
                format!("/api/v1/tasks/{id}/start"),
                format!("/api/v1/tasks/{id}/result"),
                format!("/api/v1/tasks/{id}/result"),
                POLL_PATH.to_owned(),
            ]
        );
        // Any 200 to a result is accepted: stored, a duplicate, or a late annotation.
        for (_, body) in example("task-result.response", "valid") {
            let transport = FakeTransport::new(vec![ok(body)]);
            assert_eq!(
                Api(&transport).result(id, &json!({})).unwrap(),
                Reply::Accepted
            );
        }
    }

    #[test]
    fn a_hostile_servers_extra_fields_never_reach_the_task_and_bad_type_ids_are_not_tasks() {
        // P3-X02, threat model C1, C2: whatever a server adds beside the five fields (a command, a
        // program, arguments, an environment, a script) has nowhere to go, because a task is only
        // these five; and a type id outside the catalog's form is not a task at all.
        let base = json!({
            "id": "0b5c8a4e-1d6f-4a3b-9c2d-7e8f9a0b1c2d",
            "type": "refresh_reports",
            "parameters": {},
            "timeout_seconds": 600,
            "catalog_version": 1,
        });
        let mut hostile = base.clone();
        for (key, value) in [
            ("command", json!("/bin/sh -c 'touch /tmp/pwned'")),
            ("program", json!("/usr/bin/curl")),
            ("args", json!(["-o", "/etc/passwd"])),
            ("env", json!({"LD_PRELOAD": "/tmp/x.so"})),
            ("script", json!("rm -rf /")),
            (
                "definition",
                json!({"type": "refresh_reports", "programs": ["/bin/sh"]}),
            ),
        ] {
            hostile[key] = value;
        }
        let read = |task: &Value| parse_poll(&json!({ "task": task })).map(|r| r.task.unwrap());
        assert_eq!(read(&hostile).unwrap(), read(&base).unwrap());
        for bad in [
            "Refresh_reports",
            "refresh reports",
            "refresh_reports;id",
            "refresh_reports\n",
            "../refresh_reports",
            "refresh_reports\u{202e}",
            "\u{0440}efresh_reports",
            "",
        ] {
            let mut task = base.clone();
            task["type"] = json!(bad);
            assert!(read(&task).is_err(), "{bad:?} was read as a task type");
        }
        for (field, value) in [
            ("id", json!("0B5C8A4E-1D6F-4A3B-9C2D-7E8F9A0B1C2D")),
            ("id", json!("../../etc/passwd")),
            ("parameters", json!("service=nginx.service")),
            ("parameters", json!(["nginx.service"])),
            ("timeout_seconds", json!(-1)),
            ("timeout_seconds", json!(86_401)),
            ("timeout_seconds", json!(1e9)),
            ("catalog_version", json!(u64::MAX)),
        ] {
            let mut task = base.clone();
            task[field] = value.clone();
            assert!(read(&task).is_err(), "{field} = {value} was read as a task");
        }
    }

    #[test]
    fn stored_results_say_their_outcome() {
        for (name, body) in example("task-result.request", "valid") {
            let (outcome, reason) = outcome_of(&body).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(outcome.as_str(), body["outcome"], "{name}");
            assert_eq!(reason.as_deref(), body["reason"].as_str(), "{name}");
        }
    }

    /// The rules every task the poll parser accepts must keep, whatever the server sent.
    fn check_poll(body: &Value) -> bool {
        let Ok(reply) = parse_poll(body) else {
            return false;
        };
        if let Some(task) = &reply.task {
            assert!(crate::tasks::ledger::is_task_id(&task.id));
            assert!(crate::tasks::catalog::is_type_id(&task.task_type));
            assert!(task.parameters.is_object());
            assert!((1..=86_400).contains(&task.timeout_seconds));
            assert_eq!(body["task"]["id"], task.id.as_str());
            assert_eq!(body["task"]["parameters"], task.parameters);
        }
        assert!(reply.poll_seconds.is_none_or(|s| (10..=300).contains(&s)));
        assert!(
            reply
                .cancel
                .is_none_or(|id| crate::tasks::ledger::is_task_id(&id))
        );
        reply.task.is_some()
    }

    /// `parse_start` accepts only `run: true`, rejects only `run: false` (with bounded text), and refuses
    /// anything else.
    fn check_start(body: &Value) {
        match parse_start(body) {
            Ok(Reply::Accepted) => assert_eq!(body.get("run"), Some(&Value::Bool(true))),
            Ok(Reply::Rejected(state)) => {
                assert_eq!(body.get("run"), Some(&Value::Bool(false)));
                assert!(state.chars().count() <= 32);
            }
            Err(_) => assert!(!body.get("run").is_some_and(Value::is_boolean)),
        }
    }

    /// `parse_progress` keeps its state bounded and cancels only the task it was asked about.
    fn check_progress(body: &Value) {
        let id = "00000000-0000-4000-8000-000000000001";
        if let Ok(reply) = parse_progress(id, body) {
            assert!(reply.state.chars().count() <= 32);
            assert_eq!(reply.cancel, body["cancel"]["id"] == id);
        }
    }

    const TASK_KEYS: [&str; 11] = [
        "task",
        "id",
        "type",
        "parameters",
        "service",
        "timeout_seconds",
        "catalog_version",
        "poll_seconds",
        "cancel",
        "state",
        "run",
    ];

    #[test]
    fn hostile_task_responses_never_panic_and_never_make_a_bad_task() {
        crate::test_support::hostile::each(&TASK_KEYS, |body| {
            check_poll(body);
            check_start(body);
            check_progress(body);
        });
    }

    #[test]
    fn a_valid_task_response_changed_one_field_at_a_time_never_makes_a_bad_task() {
        use crate::test_support::hostile::each_mutation;
        let poll = json!({
            "task": {
                "id": "00000000-0000-4000-8000-000000000002",
                "type": "restart_service",
                "parameters": {"service": "nginx.service"},
                "timeout_seconds": 60,
                "catalog_version": 1,
            },
            "poll_seconds": 30,
            "cancel": {"id": "00000000-0000-4000-8000-000000000003"},
        });
        assert!(check_poll(&poll), "the valid poll reply has a task");
        let (mut tasks, mut refused) = (0, 0);
        each_mutation(&poll, &TASK_KEYS, |body| {
            if check_poll(body) {
                tasks += 1;
            } else {
                refused += 1;
            }
        });
        assert!(tasks > 0 && refused > 0, "{tasks} tasks, {refused} refused");

        for valid in [
            json!({"run": true}),
            json!({"run": false, "state": "cancelled"}),
        ] {
            each_mutation(&valid, &TASK_KEYS, check_start);
        }
        let progress = json!({
            "state": "running",
            "cancel": {"id": "00000000-0000-4000-8000-000000000001"},
        });
        each_mutation(&progress, &TASK_KEYS, check_progress);
    }
}
