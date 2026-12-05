//! The bounded recursive walk through the
//! [`checkpoint_fs::RootedDir`] rooted authority, with these rules:
//!
//! - **boundary BEFORE ignore**: a candidate
//!   inside the declared store root ("checkpoint-store"), inside a declared
//!   floor path ("state-lane-floor"), or under any `.git` segment is
//!   excluded from the walk before `.ckptignore` is consulted — a user
//!   negation cannot pull a protected path back in. The other version
//!   control tools' metadata directories (`.jj`, `.sl`) are protected exactly
//!   like `.git`: they are not project data and are never captured.
//! - **ignore BEFORE name checks** (capture walks): a path `.ckptignore`
//!   excludes is skipped before its name is checked for portability, so a
//!   log named with an ISO timestamp (a colon) can be ignored instead of
//!   refusing the save. A name that is not ignored and cannot be recorded
//!   (colon, trailing dot or space, reserved device name, not UTF-8)
//!   refuses `files/unreadable-directory` with code `invalid-name`, naming
//!   the path and the exact `.ckptignore` line (`detail.pattern`) that
//!   leaves it out. A non-UTF-8 name is named, and matched against the
//!   ignore rules, with each invalid byte escaped as `\xNN`. An observing
//!   walk ([`observe_tree`]) still checks names first; see `walk_dir`.
//! - links are recorded AS LINKS (`{path, kind:"link", target}`) and never
//!   followed; directories recurse WITHOUT emitting dir rows;
//!   files carry `{path, kind:"file", size, mode}` where mode is `Some`
//!   only where the platform observes POSIX modes (win32: `None`, the
//!   field omitted); special types are named into `skipped`.
//! - an unreadable directory refuses the WHOLE capture
//!   (`files/unreadable-directory`, detail `{path, code, remedy}` naming
//!   `.ckptignore`, `:184-209`) — nothing is swallowed, no partial
//!   manifest is invented.
//! - a MOUNT POINT is never descended into: a bind mount, another
//!   filesystem or a container volume mounted inside the tree is somebody
//!   else's data that merely appears there, and saving it as project data
//!   would copy a foreign filesystem into the store. The mount points come
//!   from the kernel's mount table (a same-filesystem bind mount has the
//!   parent's `st_dev`, so no device comparison finds it), and every
//!   directory is also opened with the kernel's own refusal to cross a mount
//!   as a backstop for one that appears mid-walk. Each is reported in
//!   [`WalkOutput::mounts`], never silently dropped. A mount table that
//!   cannot be read refuses a capture (`files/mount-table-unreadable`) and is
//!   an unreadable path to an observation.
//! - budgets: explicit depth + total-entry ceilings;
//!   breach refuses `files/walk-budget-exceeded`. Valid small trees are
//!   unaffected.
//!
//! # Cost per file
//!
//! The walk holds the handle of the directory it is standing in and asks the
//! kernel about each entry RELATIVE TO THAT HANDLE (`statx(dirfd, name,
//! AT_SYMLINK_NOFOLLOW)` on Linux): one syscall per file, no per-file path
//! resolution, no file opened. The stat it makes is kept
//! ([`WalkedEntry::stamp`]) for metadata observations and historical cache
//! recording. Capture and content comparison still read every selected file.
//! Statting on a thread pool was measured and does not pay on a warm tree
//! (same CPU, same wall), so files are statted inline, in discovery order.

use checkpoint_format::CheckpointError;
use checkpoint_fs::backend::DirHandle;
use checkpoint_fs::{EntryKind, RootedDir};

use crate::ignore::{IgnoreSet, IGNORE_FILE};
use crate::stat_cache::StatStamp;

mod boundary;
mod traversal;

pub use boundary::{
    is_inside_dir, lexical_resolve, protected_boundary, Boundary, VCS_METADATA_NAMES,
    WORKSPACE_MARKER,
};
use traversal::walk_with;

/// The remedy every walk refusal names: the user's own ignore file.
pub const REMEDY: &str = IGNORE_FILE;

/// Explicit walk ceilings. Defaults: 512 depth = [`checkpoint_fs::MAX_PATH_COMPONENTS`];
/// 4 Mi entries, enough for a million-file monorepo several times over and
/// still a bound against a runaway walk. An entry costs roughly 200 bytes
/// plus its path while the walk holds it, so the ceiling is a few hundred
/// MiB to about a GiB of memory, and the walk additionally refuses past
/// 1 GiB of path text whatever the entry count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkBudgets {
    pub max_depth: usize,
    pub max_entries: u64,
}

impl Default for WalkBudgets {
    fn default() -> Self {
        WalkBudgets {
            max_depth: 512,
            max_entries: 4 * 1024 * 1024,
        }
    }
}

/// One walked non-file-special row: either a link (never followed) or a file
/// with its walk-time facts. No directory rows exist anywhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalkEntryKind {
    Link {
        /// Verbatim readlink data; may point anywhere, including outside
        /// the root — it is data, never a path this authority resolves.
        target: String,
    },
    File {
        size: u64,
        /// Permission bits masked `0o7777`, `None` where unobservable
        /// (win32).
        mode: Option<u32>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkedEntry {
    pub path: String,
    pub kind: WalkEntryKind,
    /// The stat tuple of the walk's own lstat of this file, when the
    /// platform's rooted backend reports one in that same call (Linux). It
    /// can be used as the pre-read metadata observation when recording a
    /// historical cache row. It never proves unchanged content. Always
    /// `None` for links.
    pub stamp: Option<StatStamp>,
}

/// WHAT was skipped, not merely that something was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedRow {
    pub path: String,
    pub kind: String,
}

#[derive(Debug, Clone, Default)]
pub struct WalkOutput {
    pub entries: Vec<WalkedEntry>,
    pub skipped: Vec<SkippedRow>,
    /// Mount points the walk did not enter (relative paths, sorted): data
    /// that lives on another filesystem and is not part of this tree.
    pub mounts: Vec<String>,
    /// Why the mount table could not be read, when a walk that only reads went
    /// on without it. Bind mounts of the same filesystem may then go
    /// undetected on a kernel without `openat2`.
    pub mount_table_unreadable: Option<String>,
}

/// An outermost path the ignore set matched. The walk does not descend into
/// it, so `kind` tells an observer whether there is anything beneath to
/// account for (`Dir`) or the row is the whole story.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrunedRow {
    pub path: String,
    pub kind: EntryKind,
}

/// A path an observing walk could not read, with the code that says why
/// (an errno spelling such as `EACCES`, or `invalid-name`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadableRow {
    pub path: String,
    pub code: String,
}

/// What an observing walk may be told beyond the capture boundary.
#[derive(Debug, Clone, Copy, Default)]
pub struct ObserveOptions<'a> {
    /// Directory or file names (any depth) that other tools own, such as
    /// `.jj` and `.sl`, treated like `.git`: never walked, reported apart.
    pub extra_protected_names: &'a [&'a str],
}

/// The result of [`observe_tree`]: the same entries a capture would take,
/// plus everything a capture leaves out or refuses on, named rather than
/// dropped.
#[derive(Debug, Clone, Default)]
pub struct ObservedWalk {
    pub walk: WalkOutput,
    /// Outermost paths matched by the ignore set, in discovery order.
    pub ignored: Vec<PrunedRow>,
    /// Outermost protected paths (`.git`, the store, floors, extra names).
    pub protected: Vec<String>,
    /// Paths that could not be listed, inspected or named portably. A
    /// capture refuses the whole tree on the first of these; an observation
    /// keeps going so every one is reported.
    pub unreadable: Vec<UnreadableRow>,
}

/// Walk the whole tree rooted at the authority, honoring the ignore set and
/// the boundary, under explicit budgets. Returns entries + skipped, both
/// sorted by UTF-16 code-unit order of their paths.
pub fn walk_tree<D: DirHandle + Sync>(
    root: &RootedDir<D>,
    boundary: &Boundary,
    ignore: &IgnoreSet,
    budgets: WalkBudgets,
) -> Result<WalkOutput, CheckpointError> {
    walk_with(root, boundary, ignore, budgets, None, false, None).map(|observed| observed.walk)
}

/// [`walk_tree`] for a reader that ACTS on what it sees (a restore deletes
/// what the checkpoint does not hold): where the mount table cannot be read
/// the walk refuses (`files/mount-table-unreadable`) instead of carrying on
/// with weaker signals. Saving is not destructive and uses [`walk_tree`],
/// which falls back and says so in [`WalkOutput::mount_table_unreadable`].
pub fn walk_tree_strict<D: DirHandle + Sync>(
    root: &RootedDir<D>,
    boundary: &Boundary,
    ignore: &IgnoreSet,
    budgets: WalkBudgets,
) -> Result<WalkOutput, CheckpointError> {
    walk_tree_strict_for(root, boundary, ignore, budgets, None)
}

/// Strict destination observation using the restore's APFS comparison.
pub fn walk_tree_strict_for<D: DirHandle + Sync>(
    root: &RootedDir<D>,
    boundary: &Boundary,
    ignore: &IgnoreSet,
    budgets: WalkBudgets,
    apfs: Option<checkpoint_fs::apfs::ApfsBoundaryPolicy>,
) -> Result<WalkOutput, CheckpointError> {
    restore_walk(root, boundary, ignore, budgets, true, apfs)
}

pub(crate) fn restore_walk<D: DirHandle + Sync>(
    root: &RootedDir<D>,
    boundary: &Boundary,
    ignore: &IgnoreSet,
    budgets: WalkBudgets,
    strict: bool,
    apfs: Option<checkpoint_fs::apfs::ApfsBoundaryPolicy>,
) -> Result<WalkOutput, CheckpointError> {
    let folded;
    let ignore = if let Some(policy) = apfs {
        folded = ignore.clone().for_apfs(policy.names);
        &folded
    } else {
        ignore
    };
    walk_with(root, boundary, ignore, budgets, None, strict, apfs).map(|observed| observed.walk)
}

/// The same walk, for a reader that only LOOKS (`ws status`, never a
/// capture): every rule of [`walk_tree`] holds (boundary before ignore,
/// links never followed, the same budgets), but a path that cannot be
/// listed, inspected or named portably is recorded in
/// [`ObservedWalk::unreadable`] instead of refusing the whole walk, and the
/// outermost ignored and protected paths are returned so they can be
/// accounted for. Budget breaches still refuse: a walk that stopped early
/// has no honest totals.
pub fn observe_tree<D: DirHandle + Sync>(
    root: &RootedDir<D>,
    boundary: &Boundary,
    ignore: &IgnoreSet,
    budgets: WalkBudgets,
    options: ObserveOptions<'_>,
) -> Result<ObservedWalk, CheckpointError> {
    walk_with(root, boundary, ignore, budgets, Some(options), true, None)
}
