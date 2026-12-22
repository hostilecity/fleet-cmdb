//! `needrestart.mode` (UB-AGENT-EVIDENCE): the mode needrestart really runs in after an apt upgrade, in the
//! order of ADR 0036 section 8, which UB-SPIKE measured on 26.04:
//!
//! 1. the explicit `$nrconf{restart}` of [`MAIN`], then of `conf.d/*.conf` by name, the last one set
//!    winning. It is [`MAIN`] itself that reads `conf.d`, so without its lines the drop-ins do not count;
//! 2. otherwise `ubuntu_auto` when the apt hook passes `-m u`;
//! 3. otherwise needrestart's own default, `i`;
//! 4. `absent` when needrestart is not installed.
//!
//! The files are Perl. Only a plain `$nrconf{restart} = 'l';` on a line of its own, not indented, is
//! understood; any other mention of the setting makes the fact unreadable, never a guess.

use std::collections::HashMap;
use std::io;

use serde_json::json;

use super::manifest::FactType;
use super::{Ctx, Outcome, io_reason};

const PROGRAM: &str = "/usr/sbin/needrestart";
const MAIN: &str = "/etc/needrestart/needrestart.conf";
const DROP_INS: &str = "/etc/needrestart/conf.d";
const HOOK: &str = "/etc/apt/apt.conf.d/99needrestart";
const MAX_BYTES: u64 = 1024 * 1024;
const MAX_DROP_INS: usize = 256;

pub const KEYS: &[(&str, FactType)] = &[("needrestart.mode", FactType::String)];

pub fn read(ctx: &Ctx) -> HashMap<&'static str, Outcome> {
    let outcome = match mode(ctx) {
        Ok(mode) => Outcome::Ok(json!(mode)),
        Err(reason) => Outcome::Unreadable(reason),
    };
    HashMap::from([("needrestart.mode", outcome)])
}

fn mode(ctx: &Ctx) -> Result<&'static str, String> {
    match ctx.stat(PROGRAM) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok("absent"),
        Err(e) => return Err(io_reason(PROGRAM, &e)),
    }
    let mut explicit = None;
    if let Some(main) = text(ctx, MAIN)? {
        explicit = setting(&main).map_err(|line| unclear(MAIN, line))?;
        if code_lines(&main).any(|(_, line)| line.contains(DROP_INS)) {
            for name in drop_ins(ctx)? {
                let path = format!("{DROP_INS}/{name}");
                if let Some(text) = text(ctx, &path)? {
                    explicit = setting(&text)
                        .map_err(|line| unclear(&path, line))?
                        .or(explicit);
                }
            }
        }
    }
    if let Some(mode) = explicit {
        return Ok(mode);
    }
    match text(ctx, HOOK)?.as_deref().map(hook_mode) {
        None | Some(Hook::NoMode) => Ok("i"),
        Some(Hook::Ubuntu) => Ok("ubuntu_auto"),
        Some(Hook::Other) => Err(format!(
            "{HOOK} runs needrestart in a mode this agent does not know"
        )),
    }
}

fn unclear(path: &str, line: usize) -> String {
    format!("{path} line {line} uses the restart mode in a way this agent cannot read")
}

/// A file's text, `None` when it does not exist.
fn text(ctx: &Ctx, path: &str) -> Result<Option<String>, String> {
    match ctx.read(path, MAX_BYTES) {
        Ok(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| format!("{path} is not UTF-8")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_reason(path, &e)),
    }
}

/// What Perl's `sort <conf.d/*.conf>` gives: by byte value, without dot files.
fn drop_ins(ctx: &Ctx) -> Result<Vec<String>, String> {
    match ctx.list(DROP_INS, MAX_DROP_INS) {
        Ok(mut names) => {
            names.retain(|n| n.ends_with(".conf") && !n.starts_with('.'));
            names.sort();
            // Perl reads it, and this agent cannot open it by a name it does not know.
            if names.iter().any(|n| n.contains('\u{fffd}')) {
                return Err(format!("a file name in {DROP_INS} is not UTF-8"));
            }
            Ok(names)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(io_reason(DROP_INS, &e)),
    }
}

/// The lines that are not comments, numbered from 1.
fn code_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line))
        .filter(|(_, line)| !line.trim_start().starts_with('#'))
}

/// The mode a file sets, or the number of a line that touches it in a way that is not understood.
fn setting(text: &str) -> Result<Option<&'static str>, usize> {
    let mut mode = None;
    for (number, line) in code_lines(text) {
        if touches_restart(line) {
            mode = Some(assignment(line).ok_or(number)?);
        }
    }
    Ok(mode)
}

/// Whether the line names `$nrconf{restart}`, or the settings as a whole (`%nrconf = (...)`), or a key that
/// is not a plain word. `$nrconf{restart_d}` and the other settings do not.
fn touches_restart(line: &str) -> bool {
    line.match_indices("nrconf").any(|(at, word)| {
        let key = line[at + word.len()..]
            .trim_start()
            .strip_prefix('{')
            .and_then(|rest| rest.split_once('}'))
            .map(|(key, _)| key.trim().trim_matches(['\'', '"']));
        match key {
            Some(key) if line[..at].ends_with('$') => {
                key == "restart"
                    || key.is_empty()
                    || !key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            }
            _ => true,
        }
    })
}

/// `$nrconf{restart} = 'l';`, with an optional comment after it.
fn assignment(line: &str) -> Option<&'static str> {
    let rest = line.strip_prefix("$nrconf{")?;
    let (key, rest) = rest.split_once('}')?;
    if !matches!(key.trim(), "restart" | "'restart'" | "\"restart\"") {
        return None;
    }
    let (value, after) = rest.trim_start().strip_prefix('=')?.split_once(';')?;
    let after = after.trim();
    if !(after.is_empty() || after.starts_with('#')) {
        return None;
    }
    match value.trim() {
        "'a'" | "\"a\"" => Some("a"),
        "'i'" | "\"i\"" => Some("i"),
        "'l'" | "\"l\"" => Some("l"),
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Hook {
    /// The hook is not there, or gives no mode.
    NoMode,
    /// `-m u`, Ubuntu's own mode.
    Ubuntu,
    Other,
}

fn hook_mode(text: &str) -> Hook {
    let mut found = Hook::NoMode;
    for (_, line) in code_lines(text).filter(|(_, l)| !l.trim_start().starts_with("//")) {
        // The line tests that the program exists before it runs it, so the arguments follow the last mention.
        let Some((_, arguments)) = line.rsplit_once("apt-pinvoke") else {
            continue;
        };
        let mut words = arguments.split([' ', '\t', '"', ';', '|', '&']);
        while let Some(word) = words.next() {
            let mode = match word.strip_prefix("-m") {
                Some("") => words.next().unwrap_or(""),
                Some(mode) => mode,
                None => continue,
            };
            found = if mode == "u" {
                Hook::Ubuntu
            } else {
                Hook::Other
            };
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_assignment_is_read_and_the_last_one_wins() {
        for (text, mode) in [
            ("$nrconf{restart} = 'l';", Some("l")),
            ("$nrconf{'restart'}=\"a\"; # why", Some("a")),
            (
                "$nrconf{restart} = 'a';\n$nrconf{restart} = 'i';\n",
                Some("i"),
            ),
            (
                "#$nrconf{restart} = 'a';\n  # $nrconf{restart} = 'l';\n",
                None,
            ),
            (
                "$nrconf{restart_d} = '/etc/x';\n$nrconf{'nagios-status'}->{sessions} = 0;",
                None,
            ),
            ("", None),
        ] {
            assert_eq!(setting(text), Ok(mode), "{text}");
        }
    }

    #[test]
    fn anything_else_about_the_setting_is_not_guessed() {
        for line in [
            "$nrconf{restart} = 'u';",
            "$nrconf{restart} = $mode;",
            "  $nrconf{restart} = 'l';",
            "if (-e '/x') { $nrconf{restart} = 'a'; }",
            "$nrconf{restart} = 'l' if $x;",
            "$nrconf{restart} = 'l'; $nrconf{restart} = 'a';",
            "$nrconf{restart} =",
            "$nrconf{$key} = 'a';",
            "%nrconf = (restart => 'a');",
            "delete @nrconf{qw(restart)};",
        ] {
            assert_eq!(setting(&format!("\n{line}\n")), Err(2), "{line}");
        }
    }

    #[test]
    fn the_hooks_mode() {
        let hook = |arguments: &str| {
            hook_mode(&format!(
                "DPkg::Post-Invoke {{\"test -x /usr/lib/needrestart/apt-pinvoke && /usr/lib/needrestart/apt-pinvoke{arguments} || true\"; }};"
            ))
        };
        assert_eq!(hook(" -m u"), Hook::Ubuntu);
        assert_eq!(hook(" -mu"), Hook::Ubuntu);
        assert_eq!(hook(""), Hook::NoMode);
        assert_eq!(hook(" -m a"), Hook::Other);
        assert_eq!(
            hook_mode("// apt-pinvoke -m u\n# apt-pinvoke -m u\n"),
            Hook::NoMode
        );
    }
}
