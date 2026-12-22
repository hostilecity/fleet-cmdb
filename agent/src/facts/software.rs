//! What else is installed on a Ubuntu host (UB-AGENT-EVIDENCE): `snaps.count`, `livepatch.state` and
//! `kernel.metapackage`.
//!
//! - **Snaps** are counted from the names of the snap files snapd keeps ([`SNAPS`], one `NAME_REVISION.snap`
//!   per revision). snapd's `state.json` holds store credentials and is never opened.
//! - **Livepatch** comes from its client's unit and the kernel's own list of live patches. Its client is not
//!   run: it is a snap, and asks a server. `applied` when a live patch is in effect in the running kernel,
//!   `enabled` when the client runs, `disabled` when it is installed and does not, otherwise `absent`.
//! - **Kernel metapackages** are the packages of Ubuntu's `linux-meta` sources that pull in a kernel, from
//!   the dpkg listing: `linux-generic`, `linux-generic-hwe-26.04`. `linux-image-<flavour>` is named only
//!   where the `linux-<flavour>` it belongs to is not installed. Headers and tools bring no kernel.

use std::collections::{BTreeSet, HashMap};
use std::io;

use serde_json::json;

use super::manifest::FactType;
use super::systemd;
use super::{Ctx, Outcome, io_reason};
use crate::packages::Package;

const SNAPS: &str = "/var/lib/snapd/snaps";
const MAX_SNAP_FILES: usize = 10_000;
const LIVEPATCH_UNIT: &str = "snap.canonical-livepatch.canonical-livepatchd.service";
const KERNEL_PATCHES: &str = "/sys/kernel/livepatch";
const MAX_PATCHES: usize = 256;

pub const SNAP_KEYS: &[(&str, FactType)] = &[("snaps.count", FactType::Integer)];
pub const LIVEPATCH_KEYS: &[(&str, FactType)] = &[("livepatch.state", FactType::String)];
pub const KERNEL_KEYS: &[(&str, FactType)] = &[("kernel.metapackage", FactType::StringList)];

pub fn read_snaps(ctx: &Ctx) -> HashMap<&'static str, Outcome> {
    let outcome = match ctx.list(SNAPS, MAX_SNAP_FILES) {
        Ok(files) => {
            let names: BTreeSet<&str> = files
                .iter()
                .filter_map(|f| f.strip_suffix(".snap")?.rsplit_once('_'))
                .map(|(name, _revision)| name)
                .collect();
            Outcome::Ok(json!(names.len()))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Outcome::Ok(json!(0)),
        Err(e) => Outcome::Unreadable(io_reason(SNAPS, &e)),
    };
    HashMap::from([("snaps.count", outcome)])
}

pub fn read_livepatch(ctx: &Ctx) -> HashMap<&'static str, Outcome> {
    let outcome = match livepatch(ctx) {
        Ok(state) => Outcome::Ok(json!(state)),
        Err(reason) => Outcome::Unreadable(reason),
    };
    HashMap::from([("livepatch.state", outcome)])
}

fn livepatch(ctx: &Ctx) -> Result<&'static str, String> {
    if patch_in_effect(ctx)? {
        return Ok("applied");
    }
    let units = systemd::show(ctx, &[LIVEPATCH_UNIT])?;
    Ok(match units.first().and_then(Option::as_ref) {
        None => "absent",
        Some(unit) if matches!(unit.active.as_str(), "inactive" | "failed") => "disabled",
        Some(_) => "enabled",
    })
}

/// Whether the kernel lists a live patch that is switched on.
fn patch_in_effect(ctx: &Ctx) -> Result<bool, String> {
    let patches = match ctx.list(KERNEL_PATCHES, MAX_PATCHES) {
        Ok(patches) => patches,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io_reason(KERNEL_PATCHES, &e)),
    };
    for patch in patches {
        let path = format!("{KERNEL_PATCHES}/{patch}/enabled");
        // A sysfs file says it is 4 KiB long whatever it holds.
        let enabled = ctx.read(&path, 4096).map_err(|e| io_reason(&path, &e))?;
        if enabled.trim_ascii() != b"0" {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn read_kernel(ctx: &Ctx) -> HashMap<&'static str, Outcome> {
    let outcome = match ctx.packages() {
        Ok(packages) => Outcome::Ok(json!(metapackages(packages))),
        Err(reason) => Outcome::Unreadable(reason.clone()),
    };
    HashMap::from([("kernel.metapackage", outcome)])
}

pub fn metapackages(packages: &[Package]) -> Vec<&str> {
    let flavours: BTreeSet<&str> = packages
        .iter()
        .filter(|p| {
            p.source
                .as_deref()
                .is_some_and(|s| s == "linux-meta" || s.starts_with("linux-meta-"))
        })
        .filter_map(|p| p.name.strip_prefix("linux-"))
        .filter(|rest| {
            // linux-image-extra-*, linux-modules-*, linux-source: parts of a kernel, or no kernel at all.
            ![
                "headers-",
                "tools-",
                "cloud-tools-",
                "modules-",
                "image-extra-",
                "source",
                "lib-",
                "doc",
                "crashdump",
            ]
            .iter()
            .any(|part| rest.starts_with(part))
        })
        .collect();
    packages
        .iter()
        .filter_map(|p| {
            let rest = p.name.strip_prefix("linux-")?;
            let twin = rest.strip_prefix("image-");
            (flavours.contains(rest) && !twin.is_some_and(|t| flavours.contains(t)))
                .then_some(p.name.as_str())
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}
