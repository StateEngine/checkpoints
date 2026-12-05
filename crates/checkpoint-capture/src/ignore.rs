//! `.ckptignore` — parse + match semantics. This is NOT
//! gitignore and deliberately smaller:
//!
//! - a leading `/` anchors the pattern to the capture root;
//! - a trailing `/` means the thing AND everything beneath it — and because
//!   this is folded into an `(?:/.*)?` tail, `build` and `build/` are the
//!   SAME pattern here;
//! - `*` matches within one segment, `**` matches across segments
//!   (including mid-segment: `a**b` → `a.*b`, which can span `/`);
//! - there is NO negation: a leading `!` is an ordinary literal character.
//!   A pattern like `!.git/config` can therefore only ever match paths that
//!   literally contain a `!…` segment — it cannot pull an ignored path back
//!   into a capture. (Boundary protection does not rely on this; see
//!   [`crate::walk`] for the boundary-before-ignore precedence.)
//!
//! The matcher below implements the equivalent regex construction
//! without pulling in a regex engine: the
//! generated grammar is only literals, `[^/]*`, `.*` and `/`, so a small
//! NFA over parsed tokens is exact and polynomially bounded.

use checkpoint_fs::apfs::ApfsNamePolicy;
use checkpoint_fs::backend::DirHandle;
use checkpoint_fs::{ByteBudget, RootedDir};

use checkpoint_format::CheckpointError;
use std::collections::HashSet;

mod matcher;
#[cfg(test)]
mod oracle;
#[cfg(test)]
mod tests;

use matcher::Compiled;

/// The one ignore file this lane reads. Never gitignore, never a global config.
pub const IGNORE_FILE: &str = ".ckptignore";

/// An ignore set: where it came from and its patterns. `source` is
/// `Some(IGNORE_FILE)` when read from the root and whatever the caller
/// supplied otherwise; `None` + empty patterns is "no ignore file", which is
/// a real absence, never a silent empty set.
///
/// The patterns are compiled once, when the set is built, so the per-entry
/// walk never re-parses them. The fields are private so the compiled form
/// can never drift from the text it was compiled from.
#[derive(Debug, Clone)]
pub struct IgnoreSet {
    source: Option<String>,
    patterns: Vec<String>,
    compiled: Vec<Compiled>,
    apfs: Option<ApfsNamePolicy>,
    required: HashSet<String>,
}

impl PartialEq for IgnoreSet {
    fn eq(&self, other: &Self) -> bool {
        // `compiled` is a pure function of the patterns and name policy.
        self.source == other.source
            && self.patterns == other.patterns
            && self.apfs == other.apfs
            && self.required == other.required
    }
}

impl Eq for IgnoreSet {}

impl IgnoreSet {
    /// The `{source: null, patterns: []}` shape used when the root has
    /// no `.ckptignore`.
    pub fn none() -> Self {
        Self::explicit(None, Vec::new())
    }

    /// A set parsed from a `.ckptignore` body.
    pub fn from_text(text: &str) -> Self {
        Self::explicit(Some(IGNORE_FILE.to_string()), parse_ignore(text))
    }

    /// A caller-supplied set.
    pub fn explicit(source: Option<String>, patterns: Vec<String>) -> Self {
        let compiled = patterns.iter().map(|p| Compiled::new(p)).collect();
        IgnoreSet {
            source,
            patterns,
            compiled,
            apfs: None,
            required: HashSet::new(),
        }
    }

    /// Compare ignore patterns as destination names, leaving the original
    /// pattern text intact for capture and reporting.
    pub fn for_apfs(mut self, policy: ApfsNamePolicy) -> Self {
        self.compiled = self
            .patterns
            .iter()
            .map(|p| Compiled::for_apfs(p, policy))
            .collect();
        self.apfs = Some(policy);
        self
    }

    /// Keep the restore's witnessed paths and their ancestors reachable in
    /// a rescue walk. The original ignore patterns still apply to siblings
    /// and are kept in the capture payload.
    pub fn with_required_paths(mut self, paths: &[&str]) -> Self {
        for path in paths {
            self.required.insert((*path).to_string());
            for (at, _) in path.match_indices('/') {
                self.required.insert(path[..at].to_string());
            }
        }
        self
    }

    /// Where the set came from (`None` when there was no ignore file).
    pub fn source(&self) -> Option<&str> {
        self.source.as_deref()
    }

    /// The patterns, in file order.
    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }
}

/// Parse an ignore-file body into patterns: lines split on `\r?\n`, each trimmed; blank
/// lines and `#` comments dropped. No other magic — in particular `!` has no
/// meaning here.
pub fn parse_ignore(text: &str) -> Vec<String> {
    text.split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Read the ignore file at a rooted authority, or an empty set when absent
/// ENOENT is a real absence
/// ([`IgnoreSet::none`]); every OTHER error propagates typed rather than
/// silently restoring an empty ignore set. The read runs under an explicit
/// 1 MiB budget (`fs/budget-exceeded` on breach); a megabyte of ignore
/// file is pathological. Invalid UTF-8 decodes lossily, with replacement
/// characters.
pub fn read_ignore<D: DirHandle>(root: &RootedDir<D>) -> Result<IgnoreSet, CheckpointError> {
    match read_ignore_bytes(root)? {
        None => Ok(IgnoreSet::none()),
        Some(bytes) => Ok(IgnoreSet::from_text(&String::from_utf8_lossy(&bytes))),
    }
}

/// The raw bytes of the ignore file at a rooted authority (`None` when
/// absent), under the same 1 MiB budget as [`read_ignore`]. For a caller that
/// also needs the file's hash and so must not read it twice.
pub fn read_ignore_bytes<D: DirHandle>(
    root: &RootedDir<D>,
) -> Result<Option<Vec<u8>>, CheckpointError> {
    const IGNORE_BUDGET: ByteBudget = ByteBudget::custom("files-ignore", 1024 * 1024);
    root.read_file_bounded(IGNORE_FILE, IGNORE_BUDGET)
}

/// Does a repo-relative POSIX path match one ignore pattern? See the module docs for
/// the semantics. This compiles the pattern on every call; anything that
/// tests many paths should build an [`IgnoreSet`] and use [`is_ignored`].
pub fn ignore_matches(rel_path: &str, pattern: &str) -> bool {
    Compiled::new(pattern).matches(rel_path)
}

/// A `.ckptignore` line that excludes `rel_path`: the path anchored to the
/// root, for a refusal to quote. Only `*` is special in a pattern, so the
/// line is the path itself, except where a line cannot spell it: a line
/// break inside a name becomes `*`, and a `*` is appended after trailing
/// whitespace that reading the file would trim. Those, and a `*` in the
/// name, can make the line cover a few neighbors too; it always covers
/// `rel_path`.
pub fn exact_ignore_line(rel_path: &str) -> String {
    let mut line = String::with_capacity(rel_path.len() + 2);
    line.push('/');
    line.extend(
        rel_path
            .chars()
            .map(|c| if matches!(c, '\n' | '\r') { '*' } else { c }),
    );
    if line.ends_with(char::is_whitespace) {
        line.push('*');
    }
    line
}

/// Is this path covered by the given ignore set?
pub fn is_ignored(rel_path: &str, ignore: &IgnoreSet) -> bool {
    if ignore.compiled.is_empty() || ignore.required.contains(rel_path) {
        return false;
    }
    let comparison;
    let rel_path = if let Some(policy) = ignore.apfs {
        comparison = rel_path
            .split('/')
            .map(|part| matcher::apfs_text(policy, part))
            .collect::<Vec<_>>()
            .join("/");
        comparison.as_str()
    } else {
        rel_path
    };
    ignore
        .compiled
        .iter()
        .any(|pattern| pattern.matches(rel_path))
}

/// Does a selector name this manifest path? `""` is the whole root; a
/// selector otherwise matches itself or a subtree separated by `/`.
pub fn in_selection(selectors: &[String], rel_path: &str) -> bool {
    in_selection_for(selectors, rel_path, None)
}

/// Restore selection using the held destination's component comparison.
pub fn in_selection_for(
    selectors: &[String],
    rel_path: &str,
    apfs: Option<ApfsNamePolicy>,
) -> bool {
    selectors.iter().any(|selector| {
        if let Some(policy) = apfs {
            return policy.contains(selector, rel_path);
        }
        selector.is_empty()
            || rel_path == selector
            || rel_path
                .strip_prefix(selector.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}
