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
//! suspended, or whose clock was set, changes nothing. What happened in this boot before the agent first ran is not known,
//! and not reported as known. A damaged record leaves that open for the rest of the boot, and every look says so;
//! it cannot say which boot it was from, so one damaged by a crash leaves the whole next boot open.

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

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

/// One file: an unpacked package's is another inode, and a rebuilt library has another time and size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Identity {
    device: u64,
    inode: u64,
    size: u64,
    modified: i64,
    modified_nanos: i64,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    boot_id: String,
    library: Identity,
    /// The record before this one was damaged, so the library may have been replaced before this one was made.
    #[serde(default)]
    earlier_unknown: bool,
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

    /// Whether the library is another file than when the agent first ran in this boot; records it when this is that
    /// first run. An error when that is not known: something cannot be read or written, or the record was damaged in this
    /// boot and the library has not been replaced since. A host without the library (no glibc) has nothing to say.
    pub fn replaced(&self) -> Result<bool, String> {
        let path = self.root.join(LIBRARY);
        let library = match std::fs::metadata(&path) {
            Ok(meta) => Identity {
                device: meta.dev(),
                inode: meta.ino(),
                size: meta.size(),
                modified: meta.mtime(),
                modified_nanos: meta.mtime_nsec(),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(format!("/{LIBRARY}: {e}")),
        };
        let boot_id = std::fs::read(self.root.join(BOOT_ID))
            .map_err(|e| e.to_string())
            .and_then(|bytes| crate::collect::parse_boot_id(&bytes))
            .map_err(|e| format!("/{BOOT_ID}: {e}"))?;
        let earlier_unknown = match self.kept() {
            Kept::Record(record) if record.boot_id == boot_id => {
                return match record.library != library {
                    true => Ok(true),
                    false if record.earlier_unknown => Err(DAMAGED.to_owned()),
                    false => Ok(false),
                };
            }
            Kept::Record(_) | Kept::Nothing => false,
            Kept::Damaged(error) => {
                tracing::warn!(record = RECORD_NAME, %error, "the record of the C library this boot started with is damaged; starting again from the one there is");
                true
            }
        };
        let record = Record {
            boot_id,
            library,
            earlier_unknown,
        };
        let bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
        crate::state::write_record(&self.state_dir, RECORD_NAME, &bytes).map_err(|e| {
            format!(
                "{RECORD_NAME}: {}",
                crate::state::describe_write_error(&self.state_dir, &e)
            )
        })?;
        if earlier_unknown {
            return Err(DAMAGED.to_owned());
        }
        Ok(false)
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
}
