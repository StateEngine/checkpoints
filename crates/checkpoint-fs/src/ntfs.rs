//! What NTFS (and Win32 on top of it) will and will not do with a name.
//!
//! Pure functions, no I/O, the same on every OS so the planner can judge a
//! checkpoint captured on Linux before a Windows restore touches anything
//! (docs/HAZARDS.md W5, W8, W23):
//!
//! - [`fold_for_ntfs`]: the key two names must NOT share if they are to be
//!   written as two files. NTFS compares names through its `$UpCase` table,
//!   one UTF-16 code unit at a time, with no context. Rust's
//!   `str::to_lowercase` is not that function: it applies the word-final
//!   sigma rule (`ΑΣ` lowercases to `ας`, but `ασ` stays `ασ`, while NTFS
//!   pairs `Σ` with `σ` everywhere), so a manifest holding both spellings
//!   passed the old check and wrote one file over the other.
//! - [`unwritable_reason`]: why a single path component cannot be created on
//!   NTFS through Win32, or `None`.
//! - [`protected_metadata_name_any_case`], [`prefix_contains_any_case`] and
//!   [`may_be_short_name`]: the restore boundaries (`.git`, the store, the
//!   floors) as NTFS resolves a name, in any case and through an 8.3 alias.
//!
//! Direction of error. A fold that pairs names NTFS keeps apart refuses a
//! restore that would have worked (the person is told which two names and
//! what to do). A fold that fails to pair names NTFS joins silently destroys
//! one of them. So the fold is deliberately the coarsest reasonable one:
//! per code point, lowercase(uppercase(c)) using only SIMPLE (one-to-one)
//! mappings, which pairs everything NTFS pairs and, for a few code points
//! (the Kelvin sign, dotless i, supplementary-plane letters), more.

/// One code point's simple uppercase mapping: the mapping when it is a single
/// code point, else the character itself (`ß` has only the full mapping `SS`,
/// which is not a simple one, so it stays `ß`).
fn simple_upper(c: char) -> char {
    let mut it = c.to_uppercase();
    match (it.next(), it.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

/// One code point's simple lowercase mapping, as [`simple_upper`]. This is
/// `char::to_lowercase`, which carries no context (the final-sigma rule exists
/// only in `str::to_lowercase`); `İ` has only a full mapping (`i` + a
/// combining dot) and stays `İ`.
fn simple_lower(c: char) -> char {
    let mut it = c.to_lowercase();
    match (it.next(), it.next()) {
        (Some(l), None) => l,
        _ => c,
    }
}

/// The comparison key for case-insensitive NTFS names. Two path components
/// that NTFS treats as one name have the same key; see the module comment for
/// the direction in which this errs.
pub fn fold_for_ntfs(name: &str) -> String {
    name.chars()
        .map(|c| simple_lower(simple_upper(c)))
        .collect()
}

/// Win32 refuses a component longer than 255 UTF-16 code units.
const MAX_COMPONENT_UTF16: usize = 255;

/// Device names Win32 resolves to a device whatever directory they are in and
/// whatever extension follows (`aux.txt` is the AUX device).
const DEVICE_BASES: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];

/// Why NTFS (through Win32) cannot create this ONE path component, or `None`
/// when it can. Never consulted on Linux captures: Linux may hold any of
/// these names; this is for judging a restore whose destination is Windows.
pub fn unwritable_reason(component: &str) -> Option<&'static str> {
    if component.is_empty() {
        return Some("empty name");
    }
    if component
        .chars()
        .any(|c| matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c < ' ')
    {
        // `:` is also the alternate-data-stream separator (`file:stream`).
        return Some(
            "a character Windows forbids in names (< > : \" / \\ | ? * or a control character)",
        );
    }
    if component.ends_with('.') || component.ends_with(' ') {
        return Some(
            "a name that ends in a dot or a space (Windows strips it, so it names another file)",
        );
    }
    if component.encode_utf16().count() > MAX_COMPONENT_UTF16 {
        return Some("a name longer than 255 characters");
    }
    // Reserved device names, with or without an extension, any case. Win32
    // also ignores spaces between the base and the extension (`con .txt`).
    let base = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ');
    let upper = base.to_ascii_uppercase();
    if DEVICE_BASES.contains(&upper.as_str()) {
        return Some("a reserved device name (Windows opens the device instead of a file)");
    }
    // COM1..COM9 and LPT1..LPT9, and their superscript forms COM¹ COM² COM³.
    for prefix in ["COM", "LPT"] {
        if let Some(rest) = upper.strip_prefix(prefix) {
            let mut chars = rest.chars();
            if let (Some(d), None) = (chars.next(), chars.next()) {
                if matches!(d, '1'..='9' | '\u{00B9}' | '\u{00B2}' | '\u{00B3}') {
                    return Some(
                        "a reserved device name (Windows opens the device instead of a file)",
                    );
                }
            }
        }
    }
    None
}

/// The plain Win32 form of a verbatim path (`\\?\C:\x` is `C:\x`,
/// `\\?\UNC\host\share\x` is `\\host\share\x`), or `None` when `text`
/// is not verbatim or its plain form would name something else.
///
/// Windows `canonicalize` returns verbatim paths; git (and many tools) cannot
/// use them (`Unable to create '\\?\...\index.lock': Invalid argument`).
/// Win32 normalizes a plain path and not a verbatim one, so the plain form
/// is kept verbatim when a component would normalize differently: a `.` or
/// `..`, a name ending in a dot or a space, a reserved device name, a
/// forbidden character. Roots other than a drive or UNC share (`\\?\Volume{..}`,
/// `\\?\GLOBALROOT`) have no plain form.
pub fn plain_from_verbatim(text: &str) -> Option<String> {
    let (plain, rest) = if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        // `\\host\share` at least: a host alone is no plain path to a file.
        let mut parts = rest.split('\\');
        let (Some(host), Some(share)) = (parts.next(), parts.next()) else {
            return None;
        };
        if host.is_empty() || share.is_empty() {
            return None;
        }
        (format!(r"\\{rest}"), rest)
    } else {
        let rest = text.strip_prefix(r"\\?\")?;
        let bytes = rest.as_bytes();
        let drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\';
        if !drive {
            return None;
        }
        (rest.to_string(), &rest[3..])
    };
    let names_the_same = rest
        .split('\\')
        .filter(|c| !c.is_empty())
        .all(|c| c != "." && c != ".." && unwritable_reason(c).is_none());
    names_the_same.then_some(plain)
}

/// `std::fs::canonicalize` in the plain form. On Windows, where it returns
/// a verbatim path, this is its plain equivalent ([`plain_from_verbatim`]),
/// and an `InvalidInput` error when there is none: a caller never holds a
/// verbatim path next to plain ones (`starts_with` and `==` would miss that
/// they name one tree), and never hands git one. Elsewhere it is
/// `std::fs::canonicalize`.
pub fn canonicalize_plain(path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    let real = std::fs::canonicalize(path)?;
    if cfg!(windows) {
        return match real.to_str().and_then(plain_from_verbatim) {
            Some(plain) => Ok(std::path::PathBuf::from(plain)),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "{} has no plain Windows path (a name ending in a dot or a space, a \
                     device name, or a root that is not a drive or a share)",
                    real.display()
                ),
            )),
        };
    }
    Ok(real)
}

/// Every component of a `/`-separated manifest path, first offender wins.
pub fn unwritable_path_reason(path: &str) -> Option<&'static str> {
    path.split('/').find_map(unwritable_reason)
}

/// Are `a` and `b` one name under [`fold_for_ntfs`]?
pub fn same_name_any_case(a: &str, b: &str) -> bool {
    a == b || fold_for_ntfs(a) == fold_for_ntfs(b)
}

/// [`checkpoint_format::layout::protected_metadata_name`] under the fold
/// (docs/HAZARDS.md W23). NTFS, and a Linux directory with the casefold
/// attribute, open `.git` for `.GIT`, so a restore that compared the names
/// byte for byte wrote `.GIT/hooks/post-checkout` into the real repository.
/// The restore boundaries use this on every platform: on a case-sensitive
/// tree a `.GIT` directory is left alone by a restore, which loses nothing
/// (capture still saves it, the safe direction for the other side).
pub fn protected_metadata_name_any_case(rel: &str) -> Option<&'static str> {
    use checkpoint_format::layout::{VCS_METADATA_NAMES, WORKSPACE_MARKER};
    if same_name_any_case(rel, WORKSPACE_MARKER) {
        return Some(WORKSPACE_MARKER);
    }
    rel.split('/').find_map(|segment| {
        VCS_METADATA_NAMES
            .iter()
            .copied()
            .find(|name| same_name_any_case(name, segment))
    })
}

/// Does `prefix` (a `/`-separated root-relative boundary such as the store's
/// place in the tree) contain `rel` under the fold? Empty contains
/// everything; otherwise `rel` is the prefix or lies beneath it, compared one
/// component at a time.
pub fn prefix_contains_any_case(prefix: &str, rel: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    let mut rel_parts = rel.split('/');
    prefix.split('/').all(|want| {
        rel_parts
            .next()
            .is_some_and(|got| same_name_any_case(want, got))
    })
}

/// Strip a boundary prefix using the same fold on each normal path component.
/// The returned suffix retains the candidate's spelling.
pub fn strip_boundary_prefix_any_case<'a>(
    prefix: &std::path::Path,
    candidate: &'a std::path::Path,
) -> Option<&'a std::path::Path> {
    use std::path::Component;
    let mut rest = candidate.components();
    for want in prefix.components() {
        let matches = match (want, rest.next()?) {
            (Component::Normal(a), Component::Normal(b)) => {
                same_name_any_case(&a.to_string_lossy(), &b.to_string_lossy())
            }
            (a, b) => a == b,
        };
        if !matches {
            return None;
        }
    }
    Some(rest.as_path())
}

/// Could this ONE component be an 8.3 short name that NTFS resolves to some
/// other, longer name (`GIT~1` for `.git`, `CHECKP~1` for `.checkpoints`)?
/// The Git CVE-2014-9390 / CVE-2019-1353 class (docs/HAZARDS.md W23).
///
/// Which long name a short name stands for is the volume's choice (a counter
/// after the `~`, or a hash of the long name when many share a prefix, as in
/// `AB12CD~1`), so no list of protected names can be checked against it.
/// This is the shape every generated short name has, a deliberate superset:
/// the part before the first dot is at most eight characters and ends in a
/// `~` followed by digits, with something before the `~`. A refused name
/// that was never an alias costs a `take` of the other paths; a missed alias
/// writes inside `.git` or the store.
pub fn may_be_short_name(component: &str) -> bool {
    let base = component.split('.').next().unwrap_or(component);
    if base.chars().count() > 8 {
        return false;
    }
    match base.rsplit_once('~') {
        Some((before, digits)) => {
            !before.is_empty() && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
        }
        None => false,
    }
}

/// Every component of a `/`-separated manifest path through
/// [`may_be_short_name`].
pub fn path_may_hold_short_name(path: &str) -> bool {
    path.split('/').any(may_be_short_name)
}

/// Could this ONE component name another one on a filesystem that may apply
/// Win32 rules: an 8.3 short-name shape, or a trailing dot or space (which
/// Win32 strips, so `.git.` is `.git`; docs/HAZARDS.md W24).
pub fn may_be_alias(component: &str) -> bool {
    may_be_short_name(component) || component.ends_with('.') || component.ends_with(' ')
}

/// Every component of a `/`-separated manifest path through
/// [`may_be_alias`].
pub fn path_may_be_alias(path: &str) -> bool {
    path.split('/').any(may_be_alias)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn same(a: &str, b: &str) {
        assert_eq!(fold_for_ntfs(a), fold_for_ntfs(b), "{a:?} vs {b:?}");
    }

    fn apart(a: &str, b: &str) {
        assert_ne!(fold_for_ntfs(a), fold_for_ntfs(b), "{a:?} vs {b:?}");
    }

    #[test]
    fn a_word_final_sigma_pairs_with_the_other_sigmas_as_ntfs_does() {
        // The PR #3 review's F3: str::to_lowercase maps the final capital
        // sigma to the final small sigma, so the two spellings of one NTFS
        // name did not fold together.
        assert_ne!(
            "ΑΣ".to_lowercase(),
            "ασ".to_lowercase(),
            "premise of the bug"
        );
        same("ΑΣ", "ασ");
        same("ΑΣ", "ας");
        same("ασ", "ας");
        same("ΟΔΥΣΣΕΥΣ", "οδυσσευς");
    }

    #[test]
    fn plain_ascii_and_accented_case_pairs_fold_together() {
        same("README.md", "readme.MD");
        same("Ünïcode", "üNÏCODE");
        same("Дом", "дОМ");
    }

    #[test]
    fn code_points_that_are_not_one_to_one_do_not_fold_by_surprise() {
        // ß has no simple uppercase: it stays itself, and stays apart from ss.
        apart("ß", "ss");
        apart("ß", "SS");
        // İ (U+0130) lowercases to two code points: kept as itself.
        apart("İ", "i");
        same("İ", "İ");
    }

    #[test]
    fn the_coarse_side_pairs_what_ntfs_may_pair() {
        // Kelvin sign and the dotless i uppercase/lowercase into ASCII
        // letters; a refusal of an extra pair is the safe error.
        same("\u{212A}", "k");
        same("ı", "I");
        // The capital sharp s lowercases to ß.
        same("ẞ", "ß");
        // Titlecase digraph, all three forms.
        same("ǅ", "ǆ");
        same("ǅ", "Ǆ");
    }

    #[test]
    fn different_letters_stay_different() {
        apart("a", "b");
        apart("σ", "τ");
        apart("a.txt", "a.tx");
    }

    #[test]
    fn components_windows_cannot_create_are_named() {
        for bad in [
            "pipe|x",
            "q?mark",
            "s*tar",
            "lt<x",
            "gt>x",
            "dq\"x",
            "ctl\u{1}x",
            "tab\tx",
            "a:b",
            "a:b:$DATA",
            "trail.",
            "trail ",
            "aux",
            "AUX.txt",
            "Con",
            "nul.tar.gz",
            "COM1",
            "lpt9.log",
            "COM\u{00B9}",
            "con .txt",
            "CONIN$",
            "conout$.x",
        ] {
            assert!(unwritable_reason(bad).is_some(), "{bad:?} must be refused");
        }
        let long = "x".repeat(256);
        assert!(unwritable_reason(&long).is_some());
    }

    #[test]
    fn components_windows_can_create_are_not_named() {
        for good in [
            "a.txt",
            "README",
            "com10",
            "COMX",
            "console",
            "auxiliary",
            "lpt",
            "x y",
            "naïve",
            "文件",
            ".gitignore",
            ".hidden",
            "a.b.c",
            "~tmp",
            "a'b",
            "a;b",
            "a,b",
            "(x)",
            "#1",
            "name with spaces.txt",
        ] {
            assert_eq!(unwritable_reason(good), None, "{good:?} must be accepted");
        }
        assert_eq!(unwritable_reason(&"x".repeat(255)), None);
    }

    #[test]
    fn protected_names_match_in_any_case() {
        assert_eq!(
            protected_metadata_name_any_case(".GIT/hooks/x"),
            Some(".git")
        );
        assert_eq!(protected_metadata_name_any_case("a/.Jj"), Some(".jj"));
        assert_eq!(protected_metadata_name_any_case("a/.SL/x"), Some(".sl"));
        assert_eq!(
            protected_metadata_name_any_case(".CHECKPOINT-WORKSPACE"),
            Some(".checkpoint-workspace")
        );
        // Only at the root, as the exact check.
        assert_eq!(
            protected_metadata_name_any_case("a/.CHECKPOINT-WORKSPACE"),
            None
        );
        assert_eq!(protected_metadata_name_any_case(".gitignore"), None);
        assert_eq!(protected_metadata_name_any_case("git"), None);
        // Agrees with the exact check wherever that one speaks.
        for rel in [".git", "x/.git/y", ".jj/a", ".checkpoint-workspace"] {
            assert_eq!(
                protected_metadata_name_any_case(rel),
                checkpoint_format::layout::protected_metadata_name(rel)
            );
        }
    }

    #[test]
    fn a_boundary_prefix_contains_its_case_variants_and_nothing_else() {
        assert!(prefix_contains_any_case("", "anything"));
        assert!(prefix_contains_any_case(".checkpoints", ".Checkpoints"));
        assert!(prefix_contains_any_case(
            ".checkpoints",
            ".CHECKPOINTS/heads/x"
        ));
        assert!(prefix_contains_any_case("a/.state", "A/.State/s"));
        assert!(!prefix_contains_any_case(".checkpoints", ".checkpointsx/y"));
        assert!(!prefix_contains_any_case("a/.state", "a"));
        assert!(!prefix_contains_any_case("a/.state", "b/.state/x"));
    }

    #[test]
    fn short_name_shapes_are_named_and_long_names_are_not() {
        for short in [
            "GIT~1",
            "git~1",
            "CHECKP~1",
            "CHECKP~1.JSO",
            "AB12CD~3.TXT",
            "JJ~12",
            "A~123456",
            "PROGRA~1",
        ] {
            assert!(may_be_short_name(short), "{short:?} must be named");
        }
        for long in [
            "~1",
            "GIT~",
            "GIT~x",
            "notes.txt.~1~",
            "backup~",
            "LONGERNAME~1",
            ".git",
            "a~1b",
            "~tmp",
        ] {
            assert!(!may_be_short_name(long), "{long:?} must not be named");
        }
        assert!(path_may_hold_short_name("ok/GIT~1/hooks"));
        assert!(!path_may_hold_short_name("ok/.git/hooks"));
    }

    #[test]
    fn a_path_names_its_first_offending_component() {
        assert!(unwritable_path_reason("ok/dir/bad|name/file").is_some());
        assert_eq!(unwritable_path_reason("ok/dir/file"), None);
    }

    #[test]
    fn a_verbatim_path_has_a_plain_form_only_when_it_names_the_same_file() {
        let plain = |t: &str| plain_from_verbatim(t);
        assert_eq!(plain(r"\\?\E:\temp\proj").as_deref(), Some(r"E:\temp\proj"));
        assert_eq!(plain(r"\\?\C:\").as_deref(), Some(r"C:\"));
        assert_eq!(
            plain(r"\\?\UNC\host\share\dir").as_deref(),
            Some(r"\\host\share\dir")
        );
        // Not verbatim, or a root with no plain form.
        assert_eq!(plain(r"C:\temp"), None);
        assert_eq!(plain(r"\\host\share"), None);
        assert_eq!(plain(r"\\?\Volume{0e1d}\dir"), None);
        assert_eq!(plain(r"\\?\GLOBALROOT\Device\X"), None);
        // Win32 would normalize these to another name.
        for odd in [
            r"\\?\C:\dir.\x",
            r"\\?\C:\dir \x",
            r"\\?\C:\a\..\b",
            r"\\?\C:\a\.\b",
            r"\\?\C:\nul\x",
            r"\\?\C:\x\COM1.txt",
            r"\\?\UNC\host\share\aux",
            r"\\?\UNC\host",
            r"\\?\UNC\host\",
            r"\\?\UNC\\share",
        ] {
            assert_eq!(plain(odd), None, "{odd}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_directory_with_no_plain_path_is_an_error_not_a_verbatim_path() {
        let base = std::env::temp_dir().join(format!("ckpt-ntfs-plain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let base = canonicalize_plain(&base).unwrap();
        assert!(
            !base.to_string_lossy().starts_with(r"\\?\"),
            "{}",
            base.display()
        );
        // Only a verbatim path can make a name ending in a dot.
        let odd = std::path::PathBuf::from(format!(r"\\?\{}\odd.", base.display()));
        std::fs::create_dir(&odd).unwrap();
        let err = canonicalize_plain(&odd).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        std::fs::remove_dir(&odd).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }
}
