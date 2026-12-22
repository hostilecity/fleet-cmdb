//! Ubuntu Pro (UB-AGENT-EVIDENCE, ADR 0036 Amendment 1): `pro.attached`, `pro.services` and
//! `pro.contract_expires`, from the Pro client's public status file and nothing else.
//!
//! The client writes [`STATUS`] for anybody to read (mode 0644); stock Ubuntu 26.04 has it before anyone
//! runs `pro` (UB-SPIKE). Its `private/` directory, which holds the machine token, is never opened: the
//! readers do not ask, and [`super::host::is_secret_path`] refuses it, also through a symlink.
//!
//! The file also carries the account, the contract and a machine id. [`Status`] names the three fields
//! wanted, so the rest is dropped by the parser, and no reason quotes the file.
//!
//! - `pro.services`: the names of the enabled services; empty while detached.
//! - `pro.contract_expires`: the day the contract ends (UTC), or `not_present` when the file gives none.

use std::collections::HashMap;
use std::io;

use serde::Deserialize;
use serde_json::json;
use time::{Date, Month, PrimitiveDateTime, Time, UtcOffset};

use super::manifest::FactType;
use super::{Ctx, Outcome, io_reason};

pub const STATUS: &str = "/var/lib/ubuntu-advantage/status.json";
/// The client's program: without it, no status file means that there is no Pro.
const CLIENT: &str = "/usr/bin/pro";
/// The detached file is 4 KiB.
const MAX_BYTES: u64 = 1024 * 1024;
pub const NOT_PRESENT: &str = "not_present";

pub const KEYS: &[(&str, FactType)] = &[
    ("pro.attached", FactType::Boolean),
    ("pro.services", FactType::StringList),
    ("pro.contract_expires", FactType::String),
];

/// The only fields read; serde drops every other one.
#[derive(Deserialize)]
struct Status {
    attached: bool,
    #[serde(default)]
    expires: Option<serde_json::Value>,
    services: Option<Vec<Service>>,
}

#[derive(Deserialize)]
struct Service {
    name: String,
    /// Absent while detached.
    status: Option<String>,
}

pub fn read(ctx: &Ctx) -> HashMap<&'static str, Outcome> {
    let [attached, services, expires] = match ctx.read(STATUS, MAX_BYTES) {
        Ok(bytes) => parse(&bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => absent(ctx),
        Err(e) => all_unreadable(&io_reason(STATUS, &e)),
    };
    HashMap::from([
        ("pro.attached", attached),
        ("pro.services", services),
        ("pro.contract_expires", expires),
    ])
}

fn all_unreadable(reason: &str) -> [Outcome; 3] {
    std::array::from_fn(|_| Outcome::Unreadable(reason.to_owned()))
}

/// No status file: not attached where the client is not installed, not known where it is.
fn absent(ctx: &Ctx) -> [Outcome; 3] {
    match ctx.stat(CLIENT) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => [
            Outcome::Ok(json!(false)),
            Outcome::Ok(json!([])),
            Outcome::Ok(json!(NOT_PRESENT)),
        ],
        Err(e) => all_unreadable(&io_reason(CLIENT, &e)),
        Ok(_) => all_unreadable(&format!(
            "the Pro client is installed, but {STATUS} does not exist"
        )),
    }
}

fn parse(bytes: &[u8]) -> [Outcome; 3] {
    // serde's message can quote a value of the file, so it is not repeated.
    let Ok(status) = serde_json::from_slice::<Status>(bytes) else {
        return all_unreadable("the Pro client's status file could not be parsed");
    };
    let services = if status.attached {
        enabled(status.services)
    } else {
        Outcome::Ok(json!([]))
    };
    [
        Outcome::Ok(json!(status.attached)),
        services,
        expires(status.expires.as_ref()),
    ]
}

fn enabled(services: Option<Vec<Service>>) -> Outcome {
    let Some(services) = services else {
        return Outcome::Unreadable("the Pro client's status file lists no services".into());
    };
    let mut names = Vec::new();
    for service in services {
        match service.status.as_deref() {
            Some("enabled") if valid_name(&service.name) => names.push(service.name),
            Some("enabled") => {
                return Outcome::Unreadable(
                    "the Pro client's status file has a service name this agent does not accept"
                        .into(),
                );
            }
            Some(_) => {}
            None => {
                return Outcome::Unreadable(
                    "the Pro client's status file does not say which services are enabled".into(),
                );
            }
        }
    }
    names.sort();
    names.dedup();
    Outcome::Ok(json!(names))
}

/// `esm-infra`, `fips-updates`: anything else in the field is not a service name, and is not repeated.
fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn expires(value: Option<&serde_json::Value>) -> Outcome {
    let Some(value) = value else {
        return Outcome::Ok(json!(NOT_PRESENT));
    };
    match value.as_str().and_then(utc_date) {
        Some(date) => Outcome::Ok(json!(format!(
            "{:04}-{:02}-{:02}",
            date.year(),
            u8::from(date.month()),
            date.day()
        ))),
        None => Outcome::Unreadable(
            "the contract's expiry date in the Pro client's status file could not be parsed".into(),
        ),
    }
}

/// The UTC day of `2027-01-31`, `2027-01-31T10:00:00Z` or `2027-01-31T10:00:00.123+02:00`.
fn utc_date(text: &str) -> Option<Date> {
    let part = |range: std::ops::Range<usize>| -> Option<u8> {
        let digits = text.get(range)?;
        digits.bytes().all(|b| b.is_ascii_digit()).then_some(())?;
        digits.parse().ok()
    };
    let is = |at: usize, wanted: &str| wanted.bytes().any(|w| text.as_bytes().get(at) == Some(&w));
    let year = i32::from(part(0..2)?) * 100 + i32::from(part(2..4)?);
    let month = Month::try_from(part(5..7)?).ok()?;
    let date = Date::from_calendar_date(year, month, part(8..10)?).ok()?;
    if !is(4, "-") || !is(7, "-") {
        return None;
    }
    if text.len() == 10 {
        return Some(date);
    }
    if !is(10, "T ") || !is(13, ":") || !is(16, ":") {
        return None;
    }
    let clock = Time::from_hms(part(11..13)?, part(14..16)?, part(17..19)?).ok()?;
    let mut zone = text.get(19..)?;
    if let Some(fraction) = zone.strip_prefix('.') {
        let end = fraction.find(|c: char| !c.is_ascii_digit())?;
        if end == 0 {
            return None;
        }
        zone = &fraction[end..];
    }
    let offset = match zone.as_bytes() {
        b"Z" => UtcOffset::UTC,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2]
            if [h1, h2, m1, m2].iter().all(|b| b.is_ascii_digit()) =>
        {
            let two = |a: &u8, b: &u8| ((a - b'0') * 10 + (b - b'0')) as i8;
            let sign = if *sign == b'-' { -1 } else { 1 };
            UtcOffset::from_hms(sign * two(h1, h2), sign * two(m1, m2), 0).ok()?
        }
        _ => return None,
    };
    let moment = PrimitiveDateTime::new(date, clock).assume_offset(offset);
    Some(moment.checked_to_offset(UtcOffset::UTC)?.date())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_read_as_their_utc_day() {
        let day = |text: &str| utc_date(text).map(|d| (d.year(), u8::from(d.month()), d.day()));
        for (text, date) in [
            ("2027-01-31", (2027, 1, 31)),
            ("2027-01-31T10:00:00Z", (2027, 1, 31)),
            ("2027-01-31T10:00:00+00:00", (2027, 1, 31)),
            ("2027-01-31 23:30:00.123456-02:00", (2027, 2, 1)),
            ("2027-02-01T00:30:00+01:00", (2027, 1, 31)),
            ("9999-12-31T00:00:00+00:00", (9999, 12, 31)),
        ] {
            assert_eq!(day(text), Some(date), "{text}");
        }
        for text in [
            "",
            "n/a",
            "31-01-2027",
            "2027-02-30",
            "2027-01-31T",
            "2027-01-31T10:00:00",
            "2027-01-31T10:00:00.Z",
            "2027-01-31T10:00:00+0100",
            "2027-01-31T25:00:00Z",
            "+127-01-31",
            "2027-01-31é",
            "9999-12-31T23:30:00-01:00",
        ] {
            assert_eq!(day(text), None, "{text}");
        }
    }
}
