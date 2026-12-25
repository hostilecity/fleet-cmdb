//! Whether the C library was replaced since the VM started (#487). The programs running then go on with the old one
//! until they are restarted, which for all of them means a reboot. (Init may have moved on: outside a chroot `libc6`'s
//! script has systemd run itself again. In the task's unit it does not.)
//!
//! The packages do not say so reliably. Ubuntu's `libc6` writes `/run/reboot-required`, but not when `ischroot` says that
//! it runs in a chroot, which it says in every unit with a mount namespace of its own, the update task's among them.
//! Debian's `libc6` never writes it. So the agent looks itself: it records which file the library is when it first runs
//! after a boot, and compares. dpkg always unpacks a new file, whoever runs it: the task, unattended-upgrades or a shell.
//!
//! The boot id ends it: after a reboot the file there is then is recorded anew. No clock is compared, so a VM that was
//! suspended, or whose clock was set, changes nothing.
//!
//! # Before the agent first ran in this boot (#502)
//!
//! The first look also asks whether the library was replaced earlier in this boot. The file the agent last saw in an
//! earlier boot was there before this one, whatever the clocks say. For another file only its change time can tell, and
//! that is a clock's word, so it counts only when everything in [`Times`] agrees: a false notice is as bad as a missed
//! one. When something does not, nothing is said, as before #502. Not seen are then a replacement in the first
//! [`MARGIN`] after the boot, and one on a VM whose clock was set since it started.
//!
//! What the times cannot show: a library replaced in an earlier boot while the clock was ahead, with no
//! agent to see it, on a kernel installed before that, when the clock was right again before this boot. It looks like one of
//! this boot once the time it was stamped with has passed.
//!
//! A damaged record leaves the question open for the rest of the boot unless the times answer it with yes, and every
//! look says so; it cannot say which boot it was from, so one damaged by a crash leaves the whole next boot open.

use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// The record in the state directory: the boot, and the library as it was then.
pub const RECORD_NAME: &str = "libc-at-boot.json";
const MAX_RECORD_BYTES: u64 = 4096;

/// The error while a damaged record leaves the question open.
const DAMAGED: &str = "libc-at-boot.json was damaged, so a libc6 upgrade earlier in this boot may have been missed; a reboot clears this";

/// The package that owns the library on Debian and Ubuntu.
pub const PACKAGE: &str = "libc6";
/// The library every dynamically linked program loads. The fleet is x86_64 only (DEC-01).
const LIBRARY: &str = "usr/lib/x86_64-linux-gnu/libc.so.6";
const BOOT_ID: &str = "proc/sys/kernel/random/boot_id";
/// dpkg's list of the package's files, which it writes anew at every unpack.
const FILE_LIST: &str = "var/lib/dpkg/info/libc6:amd64.list";
const KERNEL_RELEASE: &str = "proc/sys/kernel/osrelease";
const STAT: &str = "proc/stat";
/// Enough for the interrupt counts of a large host, which come before the boot time.
const MAX_STAT_BYTES: u64 = 1024 * 1024;

/// How far the clock may have moved in this boot, in seconds, and how long after the boot a change has to be to count.
const MARGIN: i64 = 60;

/// One file: an unpacked package's is another inode, and a rebuilt library has another time and size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Identity {
    device: u64,
    inode: u64,
    size: u64,
    modified: i64,
    modified_nanos: i64,
}

impl Identity {
    /// Whether this is the same file in another boot, where the disk may have another device number.
    fn same_file(&self, other: &Self) -> bool {
        let device = self.device;
        *self
            == Self {
                device,
                ..other.clone()
            }
    }
}

/// When things happened, in seconds of the wall clock.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Times {
    now: i64,
    /// When this boot began, by the clock as it is now: setting the clock moves it. Time suspended is counted.
    boot: i64,
    /// When `/run` was made, early in this boot, by the clock as it was then.
    run_made: i64,
    /// The library's change time, which no program can choose.
    library: i64,
    /// When dpkg last unpacked the package. A copied or restored system, or a changed mode, leaves it as it was.
    unpacked: i64,
    /// The change time of the running kernel's image. It was there before the boot, so a later time shows a clock that
    /// was wrong then: an image built with a clock ahead, since images get their kernel after their C library.
    kernel: i64,
    /// When the agent last wrote its record in an earlier boot, if it did.
    record: Option<i64>,
}

impl Times {
    /// `None` when one of them cannot be read.
    fn read(root: &Path, library: &std::fs::Metadata, record: Option<&Path>) -> Option<Self> {
        let changed = |path: &Path| Some(std::fs::metadata(path).ok()?.ctime());
        let stat = read_small(&root.join(STAT), MAX_STAT_BYTES)?;
        let release = read_small(&root.join(KERNEL_RELEASE), 256)?;
        Some(Self {
            now: seconds(SystemTime::now())?,
            boot: stat
                .lines()
                .find_map(|line| line.strip_prefix("btime "))?
                .trim()
                .parse()
                .ok()?,
            run_made: crate::collect::created(&root.join("run")).ok()?,
            library: library.ctime(),
            unpacked: std::fs::metadata(root.join(FILE_LIST)).ok()?.mtime(),
            kernel: changed(&root.join(format!("boot/vmlinuz-{}", release.trim())))?,
            record: match record {
                Some(path) => Some(changed(path)?),
                None => None,
            },
        })
    }

    /// Whether they show, without contradiction, that the library was unpacked in this boot.
    fn in_this_boot(&self) -> bool {
        let clock_was_not_set = (self.run_made - self.boot).abs() <= MARGIN;
        let before = |time: i64| time < self.boot;
        let since = |time: i64| time > self.boot + MARGIN && time <= self.now;
        clock_was_not_set
            && before(self.kernel)
            && self.record.is_none_or(before)
            && since(self.library)
            && since(self.unpacked)
    }
}

fn seconds(time: SystemTime) -> Option<i64> {
    i64::try_from(time.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()
}

fn read_small(path: &Path, max_bytes: u64) -> Option<String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(max_bytes)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    boot_id: String,
    library: Identity,
    /// The record before this one was damaged, so the library may have been replaced before this one was made.
    #[serde(default)]
    earlier_unknown: bool,
    /// Whether the times said that the library was replaced in this boot before this record. `None` in a record of an
    /// agent that did not ask (0.2.0): the next look does.
    #[serde(default)]
    earlier: Option<bool>,
    /// The library as last seen, when that is another than `library`.
    #[serde(default)]
    latest: Option<Identity>,
}

impl Record {
    /// The answer in the record's own boot; `since` is whether the library was replaced after it was made.
    fn answer(&self, since: bool) -> Result<bool, String> {
        match since || self.earlier == Some(true) {
            true => Ok(true),
            false if self.earlier_unknown => Err(DAMAGED.to_owned()),
            false => Ok(false),
        }
    }

    fn last_seen(&self) -> &Identity {
        self.latest.as_ref().unwrap_or(&self.library)
    }
}

/// What the state directory holds.
enum Kept {
    Nothing,
    Damaged(String),
    Record(Record),
}

/// Watches this host's C library.
#[derive(Debug, Clone)]
pub struct LibcWatch {
    root: PathBuf,
    state_dir: PathBuf,
}

impl LibcWatch {
    pub fn new(state_dir: &Path) -> Self {
        Self::at_root(Path::new("/"), state_dir)
    }

    /// Reads the library and the boot id under `root` (tests).
    pub fn at_root(root: &Path, state_dir: &Path) -> Self {
        Self {
            root: root.to_owned(),
            state_dir: state_dir.to_owned(),
        }
    }

    /// Whether the library was replaced in this boot: it is another file than when the agent first ran in it, or its
    /// times say so of the time before; records it when this is that first run. An error when that is not known:
    /// something cannot be read or written, or the record was damaged in this boot and nothing shows a replacement.
    /// A host without the library (no glibc) has nothing to say.
    pub fn replaced(&self) -> Result<bool, String> {
        self.replaced_by(|library, record| Times::read(&self.root, library, record))
    }

    /// As [`Self::replaced`], with what reads the times: given the library, and the record when it is of an earlier boot.
    fn replaced_by(
        &self,
        times: impl Fn(&std::fs::Metadata, Option<&Path>) -> Option<Times>,
    ) -> Result<bool, String> {
        let path = self.root.join(LIBRARY);
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(format!("/{LIBRARY}: {e}")),
        };
        let library = Identity {
            device: meta.dev(),
            inode: meta.ino(),
            size: meta.size(),
            modified: meta.mtime(),
            modified_nanos: meta.mtime_nsec(),
        };
        let boot_id = std::fs::read(self.root.join(BOOT_ID))
            .map_err(|e| e.to_string())
            .and_then(|bytes| crate::collect::parse_boot_id(&bytes))
            .map_err(|e| format!("/{BOOT_ID}: {e}"))?;
        let in_this_boot =
            |record: Option<&Path>| times(&meta, record).is_some_and(|times| times.in_this_boot());
        let mut record = Record {
            boot_id,
            library,
            earlier_unknown: false,
            earlier: None,
            latest: None,
        };
        match self.kept() {
            Kept::Record(kept) if kept.boot_id == record.boot_id => {
                let replaced = kept.library != record.library;
                if kept.earlier.is_some() && *kept.last_seen() == record.library {
                    return kept.answer(replaced);
                }
                record = Record {
                    latest: replaced.then_some(record.library),
                    // Another file than the recorded one has its answer already.
                    earlier: kept
                        .earlier
                        .or_else(|| Some(!replaced && in_this_boot(None))),
                    ..kept
                };
                let answer = record.answer(replaced);
                return match self.write(&record) {
                    // Only for a later look or boot: this one has its answer.
                    Err(error) if answer == Ok(true) => {
                        tracing::warn!(%error, "cannot record the C library");
                        answer
                    }
                    Err(error) => Err(error),
                    Ok(()) => answer,
                };
            }
            Kept::Record(kept) => {
                record.earlier = Some(
                    !kept.last_seen().same_file(&record.library)
                        && in_this_boot(Some(&self.state_dir.join(RECORD_NAME))),
                );
            }
            Kept::Nothing => record.earlier = Some(in_this_boot(None)),
            Kept::Damaged(error) => {
                tracing::warn!(record = RECORD_NAME, %error, "the record of the C library this boot started with is damaged; starting again from the one there is");
                record.earlier_unknown = true;
                record.earlier = Some(in_this_boot(None));
            }
        }
        self.write(&record)?;
        record.answer(false)
    }

    fn write(&self, record: &Record) -> Result<(), String> {
        let bytes = serde_json::to_vec(record).map_err(|e| e.to_string())?;
        crate::state::write_record(&self.state_dir, RECORD_NAME, &bytes).map_err(|e| {
            format!(
                "{RECORD_NAME}: {}",
                crate::state::describe_write_error(&self.state_dir, &e)
            )
        })
    }

    fn kept(&self) -> Kept {
        match crate::state::read_record(&self.state_dir, RECORD_NAME, MAX_RECORD_BYTES) {
            Ok(None) => Kept::Nothing,
            Ok(Some(bytes)) => match serde_json::from_slice(&bytes) {
                Ok(record) => Kept::Record(record),
                Err(error) => Kept::Damaged(error.to_string()),
            },
            Err(error) => Kept::Damaged(error.to_string()),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    pub const BOOT_1: &str = "11111111-1111-4111-8111-111111111111";
    pub const BOOT_2: &str = "22222222-2222-4222-8222-222222222222";

    /// A root with a library and a boot id, for this module's tests and the collector's.
    pub struct Host(TempDir);

    impl Host {
        pub fn new() -> Self {
            let host = Self(TempDir::new());
            for dir in [LIBRARY, BOOT_ID] {
                fs::create_dir_all(host.root().join(dir).parent().unwrap()).unwrap();
            }
            fs::create_dir(host.state()).unwrap();
            fs::write(host.root().join(LIBRARY), "2.43-1").unwrap();
            host.boot(BOOT_1);
            host
        }

        pub fn root(&self) -> &Path {
            self.0.root()
        }

        pub fn state(&self) -> PathBuf {
            self.0.path("state")
        }

        pub fn boot(&self, id: &str) {
            fs::write(self.root().join(BOOT_ID), format!("{id}\n")).unwrap();
        }

        /// As dpkg unpacks: a new file beside the old one, then renamed over it. The old one is kept open, as running
        /// programs keep it, so its inode is not used again.
        pub fn upgrade(&self, contents: &str) -> fs::File {
            let path = self.root().join(LIBRARY);
            let old = fs::File::open(&path).unwrap();
            let new = path.with_extension("dpkg-new");
            fs::write(&new, contents).unwrap();
            fs::rename(&new, &path).unwrap();
            old
        }

        pub fn watch(&self) -> LibcWatch {
            LibcWatch::at_root(self.root(), &self.state())
        }
    }

    #[test]
    fn a_library_unpacked_since_the_boot_is_replaced_until_the_next_one() {
        let host = Host::new();
        assert_eq!(host.watch().replaced(), Ok(false));
        assert_eq!(host.watch().replaced(), Ok(false));
        let _old = host.upgrade("2.43-2");
        // Also after the agent restarted (a new watch), and after another upgrade.
        assert_eq!(host.watch().replaced(), Ok(true));
        let _older = host.upgrade("2.43-3");
        assert_eq!(host.watch().replaced(), Ok(true));
        host.boot(BOOT_2);
        assert_eq!(host.watch().replaced(), Ok(false));
        assert_eq!(host.watch().replaced(), Ok(false));
    }

    #[test]
    fn the_same_version_unpacked_again_is_another_file() {
        let host = Host::new();
        assert_eq!(host.watch().replaced(), Ok(false));
        // As dpkg leaves it: the package's own time and size, so only the inode differs.
        let path = host.root().join(LIBRARY);
        let was = fs::metadata(&path).unwrap();
        let _old = host.upgrade("2.43-1");
        let file = fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(was.modified().unwrap()).unwrap();
        let now = fs::metadata(&path).unwrap();
        assert_eq!(
            (now.size(), now.mtime(), now.mtime_nsec()),
            (was.size(), was.mtime(), was.mtime_nsec())
        );
        assert_ne!(now.ino(), was.ino());
        assert_eq!(host.watch().replaced(), Ok(true));
    }

    #[test]
    fn a_host_without_the_library_says_nothing_and_records_nothing() {
        let host = Host::new();
        fs::remove_file(host.root().join(LIBRARY)).unwrap();
        assert_eq!(host.watch().replaced(), Ok(false));
        assert!(!host.state().join(RECORD_NAME).exists());
    }

    #[test]
    fn a_damaged_record_leaves_it_open_until_a_replacement_or_a_reboot() {
        let host = Host::new();
        assert_eq!(host.watch().replaced(), Ok(false));
        let _old = host.upgrade("2.43-2");
        assert_eq!(host.watch().replaced(), Ok(true));
        fs::write(host.state().join(RECORD_NAME), "{").unwrap();
        // Never back to "no": also not at the second look, whose record is whole.
        assert_eq!(host.watch().replaced(), Err(DAMAGED.to_owned()));
        assert_eq!(host.watch().replaced(), Err(DAMAGED.to_owned()));
        let _older = host.upgrade("2.43-3");
        assert_eq!(host.watch().replaced(), Ok(true));
        host.boot(BOOT_2);
        assert_eq!(host.watch().replaced(), Ok(false));
    }

    #[test]
    fn a_record_without_the_later_field_is_read() {
        let host = Host::new();
        assert_eq!(host.watch().replaced(), Ok(false));
        let path = host.state().join(RECORD_NAME);
        let record = fs::read_to_string(&path).unwrap();
        let older = record.replace(",\"earlier_unknown\":false", "");
        assert_ne!(older, record);
        fs::write(&path, older).unwrap();
        assert_eq!(host.watch().replaced(), Ok(false));
    }

    #[test]
    fn what_cannot_be_read_or_written_is_an_error() {
        let host = Host::new();
        assert_eq!(host.watch().replaced(), Ok(false));

        // A record that is not a file: neither read nor replaced.
        fs::remove_file(host.state().join(RECORD_NAME)).unwrap();
        fs::create_dir(host.state().join(RECORD_NAME)).unwrap();
        assert!(
            host.watch()
                .replaced()
                .unwrap_err()
                .starts_with(RECORD_NAME)
        );
        fs::write(host.root().join(BOOT_ID), "not a boot id").unwrap();
        assert!(
            host.watch()
                .replaced()
                .unwrap_err()
                .starts_with("/proc/sys/kernel/random/boot_id: ")
        );
    }

    /// A boot at 10,000 whose clock was not set, and a library unpacked 100 s into it.
    const UPGRADED: Times = Times {
        now: 10_200,
        boot: 10_000,
        run_made: 10_005,
        library: 10_100,
        unpacked: 10_101,
        kernel: 5_000,
        record: None,
    };

    #[test]
    fn the_times_count_only_when_all_of_them_agree() {
        assert!(UPGRADED.in_this_boot());
        type Change = fn(&mut Times);
        let agree: [(&str, Change); 5] = [
            ("the agent ran in an earlier boot", |t| {
                t.record = Some(9_999)
            }),
            ("the agent looks at once", |t| t.now = 10_101),
            ("the agent looks much later", |t| t.now = 9_000_000),
            ("the clock was corrected a little", |t| t.run_made = 9_940),
            ("a slow start", |t| t.run_made = 10_060),
        ];
        for (why, change) in agree {
            let mut times = UPGRADED;
            change(&mut times);
            assert!(times.in_this_boot(), "{why}");
        }
        let disagree: [(&str, Change); 13] = [
            ("not upgraded", |t| (t.library, t.unpacked) = (4_000, 4_000)),
            (
                "upgraded just before a reboot, by a clock a little ahead",
                |t| (t.library, t.unpacked) = (10_060, 10_060),
            ),
            ("the clock was set forward since the start", |t| {
                t.run_made = 9_939
            }),
            ("the clock was set back since the start", |t| {
                t.run_made = 10_061
            }),
            // A VM restored with its memory, or paused by its host: its clock is set forward afterwards.
            ("restored with an old clock", |t| t.run_made = -80_000),
            ("a library newer than now", |t| t.now = 10_099),
            ("a package list newer than now", |t| t.now = 10_100),
            // An image built with a clock ahead, or started with one behind: its kernel is as new.
            ("an image newer than its first boot", |t| t.kernel = 10_110),
            ("a kernel as old as the boot", |t| t.kernel = 10_000),
            ("the agent's own record is newer than the boot", |t| {
                t.record = Some(10_050)
            }),
            // Copied, restored from a backup, or given another mode: the package was not unpacked.
            ("only the file changed", |t| t.unpacked = 4_000),
            ("only the package list changed", |t| t.library = 4_000),
            ("unpacked in the first minute", |t| t.unpacked = 10_060),
        ];
        for (why, change) in disagree {
            let mut times = UPGRADED;
            change(&mut times);
            assert!(!times.in_this_boot(), "{why}");
        }
    }

    #[test]
    fn an_upgrade_before_the_first_look_is_replaced_until_the_next_boot() {
        let host = Host::new();
        let upgraded = |_: &fs::Metadata, _: Option<&Path>| Some(UPGRADED);
        let never = |_: &fs::Metadata, _: Option<&Path>| -> Option<Times> {
            panic!("the times were read again")
        };
        assert_eq!(host.watch().replaced_by(upgraded), Ok(true));
        // The answer is kept: the clock may be set later.
        assert_eq!(host.watch().replaced_by(never), Ok(true));
        let _old = host.upgrade("2.43-2");
        assert_eq!(host.watch().replaced_by(never), Ok(true));
        // The next boot starts with the file last seen in this one, so its times are not asked.
        host.boot(BOOT_2);
        assert_eq!(host.watch().replaced_by(never), Ok(false));
        assert_eq!(host.watch().replaced_by(never), Ok(false));
        // Upgraded with no agent there to see it: the times say in which boot.
        let _older = host.upgrade("2.43-3");
        let earlier = Times {
            library: 9_000,
            unpacked: 9_001,
            ..UPGRADED
        };
        for (times, replaced) in [
            (Some(UPGRADED), true),
            (Some(earlier), false),
            (None, false),
        ] {
            fs::remove_file(host.state().join(RECORD_NAME)).unwrap();
            let read = |_: &fs::Metadata, _: Option<&Path>| times.clone();
            assert_eq!(host.watch().replaced_by(read), Ok(replaced));
            assert_eq!(host.watch().replaced_by(never), Ok(replaced));
        }
    }

    #[test]
    fn the_file_last_seen_in_an_earlier_boot_is_known_by_itself() {
        let host = Host::new();
        assert_eq!(host.watch().replaced(), Ok(false));
        let _old = host.upgrade("2.43-2");
        assert_eq!(host.watch().replaced(), Ok(true));
        // The disk has another number in the next boot.
        let path = host.state().join(RECORD_NAME);
        let mut record: Record = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        record.library.device += 1;
        record.latest.as_mut().unwrap().device += 1;
        fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
        host.boot(BOOT_2);
        let ahead = |_: &fs::Metadata, _: Option<&Path>| Some(UPGRADED);
        assert_eq!(host.watch().replaced_by(ahead), Ok(false));
        // Another file is not, and the record's own time is asked for only in another boot than its own.
        let _older = host.upgrade("2.43-3");
        host.boot(BOOT_1);
        let asked = |_: &fs::Metadata, record: Option<&Path>| {
            assert_eq!(record, Some(path.as_path()));
            Some(UPGRADED)
        };
        assert_eq!(host.watch().replaced_by(asked), Ok(true));
    }

    #[test]
    fn a_record_of_an_agent_that_did_not_ask_is_completed_once() {
        let host = Host::new();
        let path = host.state().join(RECORD_NAME);
        let as_of_0_2_0 = || {
            let _ = fs::remove_file(&path);
            assert_eq!(host.watch().replaced_by(|_, _| None), Ok(false));
            let mut record: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            for field in ["earlier", "latest"] {
                record.as_object_mut().unwrap().remove(field).unwrap();
            }
            fs::write(&path, record.to_string()).unwrap();
        };
        let upgraded = |_: &fs::Metadata, record: Option<&Path>| {
            assert_eq!(record, None);
            Some(UPGRADED)
        };
        for (times, replaced) in [(Some(UPGRADED), true), (None, false)] {
            as_of_0_2_0();
            assert_eq!(host.watch().replaced_by(|_, _| times.clone()), Ok(replaced));
            assert_eq!(
                host.watch().replaced_by(|_, _| Some(UPGRADED)),
                Ok(replaced)
            );
        }
        as_of_0_2_0();
        assert_eq!(host.watch().replaced_by(upgraded), Ok(true));
        // One that has seen a replacement needs no times.
        as_of_0_2_0();
        let _old = host.upgrade("2.43-2");
        assert_eq!(host.watch().replaced_by(|_, _| panic!()), Ok(true));
        assert_eq!(host.watch().replaced_by(|_, _| panic!()), Ok(true));
    }

    #[test]
    fn the_times_can_settle_a_damaged_record_only_with_yes() {
        let host = Host::new();
        let damage = || fs::write(host.state().join(RECORD_NAME), "{").unwrap();
        damage();
        assert_eq!(host.watch().replaced_by(|_, _| Some(UPGRADED)), Ok(true));
        assert_eq!(host.watch().replaced_by(|_, _| panic!()), Ok(true));
        damage();
        let before = Times {
            library: 9_000,
            ..UPGRADED
        };
        assert_eq!(
            host.watch().replaced_by(|_, _| Some(before.clone())),
            Err(DAMAGED.to_owned())
        );
    }

    #[test]
    fn a_replacement_is_said_even_when_it_cannot_be_recorded() {
        let host = Host::new();
        assert_eq!(host.watch().replaced(), Ok(false));
        let _old = host.upgrade("2.43-2");
        // Modes do not stop root; CI runs the tests as another user.
        if crate::owner::effective_uid() == 0 {
            return;
        }
        let mode = |mode| {
            fs::set_permissions(host.state(), fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o500);
        assert_eq!(host.watch().replaced(), Ok(true));
        host.boot(BOOT_2);
        assert!(host.watch().replaced().is_err());
        mode(0o700);
    }

    #[test]
    fn the_times_are_read_from_the_host() {
        let host = Host::new();
        let library = fs::metadata(host.root().join(LIBRARY)).unwrap();
        let read = |record: Option<&Path>| Times::read(host.root(), &library, record);
        let files = [
            (
                STAT,
                "cpu  1 2 3\nintr 5 0 1\nbtime 1700000000\nprocesses 7\n",
            ),
            (KERNEL_RELEASE, "7.0.0-48-generic\n"),
            ("boot/vmlinuz-7.0.0-48-generic", "kernel"),
            (FILE_LIST, "/.\n"),
        ];
        fs::create_dir(host.root().join("run")).unwrap();
        for (name, contents) in files {
            assert_eq!(read(None), None, "without {name}");
            let path = host.root().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }
        // The times a program can choose, so that each is seen to be the one meant.
        let set = |name: &str, time: u64| {
            let file = fs::File::open(host.root().join(name)).unwrap();
            file.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(time))
                .unwrap();
        };
        set(FILE_LIST, 1_700_000_100);
        for name in ["run", "boot/vmlinuz-7.0.0-48-generic", LIBRARY] {
            set(name, 5);
        }
        let record = host.root().join("record");
        assert_eq!(read(Some(&record)), None, "without the record");
        fs::write(&record, "").unwrap();
        set("record", 5);

        let start = library.ctime();
        let library = fs::metadata(host.root().join(LIBRARY)).unwrap();
        let times = Times::read(host.root(), &library, Some(&record)).unwrap();
        assert_eq!((times.boot, times.unpacked), (1_700_000_000, 1_700_000_100));
        let made_now = start..=start + 60;
        for time in [times.now, times.run_made, times.library, times.kernel] {
            assert!(made_now.contains(&time), "{times:?}");
        }
        assert!(made_now.contains(&times.record.unwrap()));
        assert_eq!(read(None).unwrap().record, None);

        for (name, contents) in [
            (STAT, "cpu  1 2 3\n"),
            (STAT, "btime soon\n"),
            (KERNEL_RELEASE, "\n"),
            (KERNEL_RELEASE, "7.0.0-49-generic\n"),
        ] {
            let path = host.root().join(name);
            let was = fs::read(&path).unwrap();
            fs::write(&path, contents).unwrap();
            assert_eq!(read(None), None, "{contents:?}");
            fs::write(&path, was).unwrap();
        }
        assert!(read(None).is_some());
    }
}
