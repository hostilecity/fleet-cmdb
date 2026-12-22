//! Filesystem helpers shared by the collectors, the state directory, and (P1-AGENT-INSTALL) the
//! installer: one implementation of each durability- or safety-critical step, so they cannot drift
//! apart (review of #68).
//!
//! - [`read_regular`]: read a regular file of bounded size, never waiting on a FIFO or device.
//! - [`filter_lines`]: the wanted lines of a large one, without holding the rest.
//! - [`write_atomic`]: replace a file so a crash leaves the old contents or the new, never a mix.
//! - [`Lock`]: an exclusive `flock` that a killed process never leaves held, and that a dropped lock
//!   never leaves held through a child another thread forked (#242).

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// Marks temporary files, so a later run can remove any left by an interrupted one
/// ([`remove_stale_temps`]).
pub const TEMP_MARKER: &str = ".fleet-agent-tmp-";

/// Whether [`read_regular`] follows a symlink at the final path component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Symlinks {
    /// Follow it (system files such as `/etc/os-release` are symlinks on Debian).
    Follow,
    /// Refuse it (the agent's own files, where a symlink can only be planted).
    Refuse,
}

/// Reads the regular file at `path`, of at most `max_bytes`.
///
/// Anything but a regular file is refused before it is read. The open itself never waits:
/// `O_NONBLOCK` stops a FIFO with no writer from blocking, and `O_NOCTTY` stops a terminal device from
/// becoming the controlling terminal of the agent, which runs as root.
pub fn read_regular(path: &Path, max_bytes: u64, symlinks: Symlinks) -> io::Result<Vec<u8>> {
    let mut flags = libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    if symlinks == Symlinks::Refuse {
        flags |= libc::O_NOFOLLOW;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(io::Error::other(format!("larger than {max_bytes} bytes")));
    }
    Ok(bytes)
}

/// The longest line [`filter_lines`] looks at; a longer one is skipped.
pub const MAX_LINE: usize = 64 * 1024;

/// The lines of a regular file that `keep` accepts (given without the newline, returned with it), read as a
/// stream so that only those are held. A file over `max_bytes` is an error, not a part of it. Opened without
/// blocking, like [`read_regular`].
pub fn filter_lines(path: &Path, max_bytes: u64, keep: fn(&[u8]) -> bool) -> io::Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    filter_lines_of(&mut file, max_bytes, keep)
}

/// [`filter_lines`] of any reader.
pub fn filter_lines_of(
    source: &mut dyn Read,
    max_bytes: u64,
    keep: fn(&[u8]) -> bool,
) -> io::Result<Vec<u8>> {
    let mut reader = BufReader::with_capacity(64 * 1024, source.take(max_bytes + 1));
    let mut kept = Vec::new();
    let mut line = Vec::new();
    let mut too_long = false;
    let mut read = 0u64;
    loop {
        let chunk = reader.fill_buf()?;
        let end = chunk.is_empty();
        let newline = chunk.iter().position(|b| *b == b'\n');
        let taken = newline.map_or(chunk.len(), |at| at + 1);
        let text = &chunk[..newline.unwrap_or(chunk.len())];
        too_long = too_long || line.len() + text.len() > MAX_LINE;
        if !too_long {
            line.extend_from_slice(text);
        }
        reader.consume(taken);
        read += taken as u64;
        if read > max_bytes {
            return Err(io::Error::other(format!("larger than {max_bytes} bytes")));
        }
        if newline.is_some() || (end && !line.is_empty()) {
            if !too_long && keep(&line) {
                kept.extend_from_slice(&line);
                kept.push(b'\n');
            }
            line.clear();
            too_long = false;
        }
        if end {
            return Ok(kept);
        }
    }
}

/// At most the first `bytes` bytes of a regular file, however long it is, opened without blocking and
/// without following a symlink at the last component.
pub fn read_prefix(path: &Path, bytes: usize) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut out = Vec::with_capacity(bytes);
    file.take(bytes as u64).read_to_end(&mut out)?;
    Ok(out)
}

/// A temporary name next to `path`, unique within this process and across processes.
pub(crate) fn temp_path(path: &Path) -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(format!(
        ".{name}{TEMP_MARKER}{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ))
}

/// Flushes a directory entry change (a rename or unlink) to disk.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Writes `contents` to `path` atomically with exactly `mode`.
///
/// The data goes to a new temporary file in the same directory, created with `O_EXCL | O_NOFOLLOW` and
/// `mode`, and set to exactly `mode` on the open handle before anything is written (the umask can only
/// remove bits, never add them, so the file is never more open than `mode`). It is flushed, renamed over
/// `path`, and the directory is flushed. A reader sees the old file or the new one, never part of one,
/// and a failure removes the temporary file. Renaming over a symlink replaces the link, not its target.
pub fn write_atomic(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    write_atomic_from(path, &mut &contents[..], mode)
}

/// As [`write_atomic`], copying from `source`.
pub fn write_atomic_from(path: &Path, source: &mut dyn Read, mode: u32) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("/"));
    let temp = temp_path(path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temp)?;
    let result = (|| {
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        io::copy(source, &mut file)?;
        file.flush()?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        sync_dir(dir)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Points the symlink `link` at `target`, replacing an existing symlink atomically (a new link is made
/// under a temporary name and renamed over the old one). Refuses to replace anything but a symlink.
pub fn replace_symlink(link: &Path, target: &Path) -> io::Result<()> {
    match fs::symlink_metadata(link) {
        Ok(m) if !m.file_type().is_symlink() => {
            return Err(io::Error::other(format!(
                "{} exists and is not a symlink",
                link.display()
            )));
        }
        _ => {}
    }
    let temp = temp_path(link);
    std::os::unix::fs::symlink(target, &temp)?;
    let result =
        fs::rename(&temp, link).and_then(|()| sync_dir(link.parent().unwrap_or(Path::new("/"))));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Removes temporary files left in `dir` by an interrupted run (names containing [`TEMP_MARKER`] and
/// starting with `.{prefix}`). Returns how many were removed. A missing directory is not an error.
pub fn remove_stale_temps(dir: &Path, prefix: &str) -> io::Result<usize> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let start = format!(".{prefix}");
    let mut removed = 0;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(&start) && name.contains(TEMP_MARKER) && !entry.file_type()?.is_dir() {
            fs::remove_file(entry.path())?;
            removed += 1;
        }
    }
    if removed > 0 {
        sync_dir(dir)?;
    }
    Ok(removed)
}

/// An exclusive, non-blocking `flock` (std's [`File::try_lock`]), released when dropped or when the
/// process dies, so a killed or rebooted holder never leaves it held.
///
/// **Dropping unlocks first, then closes** (#242). A `flock` belongs to the open file description,
/// not the descriptor, and the kernel releases it only when the last descriptor of that description
/// closes. A child that another thread forks keeps a copy of every descriptor until it execs
/// (`O_CLOEXEC` takes effect only at exec), so closing alone would leave the lock held for that
/// moment, and this process would find its own released lock "held by another process" if it took
/// it again at once. `LOCK_UN` releases the lock on the description itself, so a copy in a forked
/// child holds nothing. Another process's lock is its own description and is never touched: a real
/// second process is still refused.
#[derive(Debug)]
pub struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // An unlock can only fail on a descriptor that is not open, which this one always is; the
        // close that follows releases it in any case once no forked child holds a copy.
        let _ = self.0.unlock();
    }
}

impl Lock {
    /// Locks the directory `dir` (never through a symlink), so two installers cannot run at once.
    /// `Ok(None)` when another process holds the lock.
    pub fn dir(dir: &Path) -> io::Result<Option<Self>> {
        Self::acquire(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(dir)?,
        )
    }

    /// Locks the file at `path`, created with mode 0600 if missing (never through a symlink).
    /// `Ok(None)` when another process holds the lock.
    pub fn file(path: &Path) -> io::Result<Option<Self>> {
        Self::acquire(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)?,
        )
    }

    fn acquire(file: File) -> io::Result<Option<Self>> {
        match file.try_lock() {
            Ok(()) => Ok(Some(Self(file))),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(e)) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::processes::{Forked, Hold, Holder};
    use crate::test_support::{TempDir, mode, names};

    #[test]
    fn a_second_lock_is_refused_until_the_first_is_released() {
        let tmp = TempDir::new();
        let file = tmp.path("update.lock");
        for lock in [
            &(|| Lock::dir(tmp.root())) as &dyn Fn() -> io::Result<Option<Lock>>,
            &|| Lock::file(&file),
        ] {
            let first = lock().unwrap();
            assert!(first.is_some());
            assert!(lock().unwrap().is_none());
            drop(first);
            assert!(lock().unwrap().is_some());
        }
    }

    #[test]
    fn a_dropped_lock_is_free_at_once_while_a_forked_child_holds_a_copy_of_it() {
        // #242: a program another thread starts holds every descriptor between fork and exec. The
        // child here stays in that moment for the whole test, so without the unlock on drop the
        // second lock is refused every time, not now and then.
        let tmp = TempDir::new();
        let file = tmp.path("task-ledger.lock");
        for lock in [
            &(|| Lock::dir(tmp.root())) as &dyn Fn() -> io::Result<Option<Lock>>,
            &|| Lock::file(&file),
        ] {
            let first = lock().unwrap().unwrap();
            let child = Forked::idle();
            drop(first);
            let again = lock().unwrap();
            assert!(
                again.is_some(),
                "the forked child's copy kept the lock held"
            );
            // The lock taken again still refuses a second taker while the child lives.
            assert!(lock().unwrap().is_none());
            drop(child);
        }
    }

    #[test]
    fn a_lock_another_process_holds_is_refused_until_that_process_lets_go() {
        let tmp = TempDir::new();
        let file = tmp.path("task-ledger.lock");
        let other = Holder::start(Hold::Lock, &file).expect("the other process took the lock");
        assert_ne!(other.id(), std::process::id());
        assert!(Lock::file(&file).unwrap().is_none());
        // Dropping a lock of ours on another description does not release the other process's.
        let child = Forked::idle();
        assert!(Lock::file(&file).unwrap().is_none());
        drop(child);
        drop(other);
        assert!(Lock::file(&file).unwrap().is_some());
        // And the other way round: while this process holds it, the other process is refused.
        let ours = Lock::file(&file).unwrap().unwrap();
        assert!(Holder::start(Hold::Lock, &file).is_none());
        drop(ours);
    }

    #[test]
    fn write_atomic_sets_the_exact_mode_and_leaves_no_temporary_file() {
        let tmp = TempDir::new();
        let path = tmp.path("f");
        write_atomic(&path, b"one", 0o600).unwrap();
        assert_eq!(mode(&path), 0o600);
        // Replacing a more open file gives the requested mode, not the old one.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        write_atomic(&path, b"two", 0o600).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(names(tmp.root()), ["f"]);
    }

    #[test]
    fn write_atomic_replaces_a_symlink_without_writing_through_it() {
        let tmp = TempDir::new();
        let target = tmp.write("target", "untouched");
        let link = tmp.path("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        write_atomic(&link, b"new", 0o600).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
        assert!(
            !fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&link).unwrap(), b"new");
    }

    #[test]
    fn a_failed_write_leaves_the_old_file_and_no_temporary_file() {
        let tmp = TempDir::new();
        let path = tmp.write("f", "old");
        let mut failing = io::repeat(b'x').take(10).chain(FailingReader);
        assert!(write_atomic_from(&path, &mut failing, 0o600).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "old");
        assert_eq!(names(tmp.root()), ["f"]);
    }

    #[test]
    fn a_failed_rename_leaves_what_was_there_and_no_temporary_file() {
        // The destination is a directory, so the rename fails after the data was written and synced.
        let tmp = TempDir::new();
        let path = tmp.path("config.toml");
        fs::create_dir(&path).unwrap();
        assert!(write_atomic(&path, b"secret", 0o600).is_err());
        assert!(path.is_dir());
        assert_eq!(names(tmp.root()), ["config.toml"]);
        // Other modes are exact too (the installer writes executables).
        write_atomic(&tmp.path("tool"), b"#!", 0o755).unwrap();
        assert_eq!(mode(&tmp.path("tool")), 0o755);
    }

    struct FailingReader;
    impl Read for FailingReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }
    }

    #[test]
    fn stale_temporary_files_are_removed_and_nothing_else() {
        let tmp = TempDir::new();
        let dir = tmp.root();
        fs::write(dir.join(format!(".r.json{TEMP_MARKER}1-0")), "stale").unwrap();
        let target = tmp.write("target", "untouched");
        std::os::unix::fs::symlink(&target, dir.join(format!(".r.json{TEMP_MARKER}2-0"))).unwrap();
        fs::write(dir.join("r.json"), "keep").unwrap();
        fs::write(dir.join(format!(".other{TEMP_MARKER}1-0")), "other prefix").unwrap();
        assert_eq!(remove_stale_temps(dir, "r.json").unwrap(), 2);
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
        assert_eq!(
            names(dir),
            [
                format!(".other{TEMP_MARKER}1-0"),
                "r.json".into(),
                "target".into()
            ]
        );
        assert_eq!(
            remove_stale_temps(&dir.join("missing"), "r.json").unwrap(),
            0
        );
    }

    #[test]
    fn read_regular_follows_or_refuses_symlinks_as_asked() {
        let tmp = TempDir::new();
        let target = tmp.write("target", "data");
        let link = tmp.path("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(read_regular(&link, 64, Symlinks::Follow).unwrap(), b"data");
        assert!(read_regular(&link, 64, Symlinks::Refuse).is_err());
        assert_eq!(
            read_regular(&target, 64, Symlinks::Refuse).unwrap(),
            b"data"
        );
    }

    #[test]
    fn read_regular_refuses_directories_devices_and_oversized_files() {
        let tmp = TempDir::new();
        let error = read_regular(tmp.root(), 64, Symlinks::Follow).unwrap_err();
        assert_eq!(error.to_string(), "not a regular file");
        let error = read_regular(Path::new("/dev/zero"), 64, Symlinks::Follow).unwrap_err();
        assert_eq!(error.to_string(), "not a regular file");
        let big = tmp.write("big", &"x".repeat(65));
        let error = read_regular(&big, 64, Symlinks::Follow).unwrap_err();
        assert_eq!(error.to_string(), "larger than 64 bytes");
        assert_eq!(read_regular(&big, 65, Symlinks::Follow).unwrap().len(), 65);
    }
}
