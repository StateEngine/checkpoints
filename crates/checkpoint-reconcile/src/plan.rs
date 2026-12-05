//! The pure reconciliation planner: `plan_reconcile(source, dest, policy)`.
//!
//! This is the decision logic of the
//! "what would change if this manifest were restored onto this tree" question
//! that `files diff` (tree form), `files prove`, and the restore
//! executor all build on. It is deliberately *pure*: no filesystem access, no
//! store access, no policy hidden in globals. The source manifest and the
//! destination observation are both plain data.
//!
//! # Decision law
//!
//! Per manifest entry:
//!
//! - **protected at plan time** (store root, state floor, protected dir name) →
//!   `inert_by_boundary` — the manifest *claims* the path but the plan refuses
//!   to touch it.
//! - **absent on disk** → `create`. A missing parent directory is
//!   *not* a special case; the executor creates parents.
//! - **file on disk, bytes differ** → `update`. Byte-truth only:
//!   the matcher rehashes the destination file and
//!   compares size + sha256; metadata (including mode) can prove CHANGED but
//!   never UNCHANGED. A manifest file entry whose hash is missing or not a
//!   lowercase sha256 hex string can never match and therefore
//!   always plans `update` — the write itself will be refused downstream.
//! - **file on disk, bytes match, mode differs** → `chmod`, using the
//!   four-verdict mode comparison: `no-claim`
//!   (manifest carries no integer mode), `unenforceable` (platform cannot
//!   observe modes), `match`, `differs`. Only `differs` produces a plan row.
//! - **link on disk** → rewritten unconditionally at execute time
//!   the plan could otherwise emit *no* row for an
//!   on-disk link. The plan names the rewrite
//!   (`Effect::RewriteLink`) and carries `prior_target`, closing the data gap
//!   where a retargeted link is invisible to the tree-form diff — see
//!   DESIGN-NOTES.md.
//!
//! Per on-disk destination entry:
//!
//! - **protected** → `protected_by_boundary`. Under a scope the
//!   row is omitted entirely: the scoped restore must not even *name* paths it
//!   was not asked about.
//! - **named in the manifest** → skip; handled above.
//! - **scope active** → `left_alone` when the path is inside the selection,
//!   silent otherwise. A scoped restore never deletes: the
//!   delete class is disarmed structurally, not by policy.
//! - **matches the manifest's captured ignore set** → `protected_by_ignore`
//!   The ignore patterns used are the ones captured *with the
//!   manifest*, never the machine's current ignore configuration
//! - **otherwise** → `delete`.
//!
//! # Deliberate rules (all recorded in DESIGN-NOTES.md)
//!
//! - Manifest paths are C5-validated when the manifest is constructed, so a
//!   manifest that could not have been written by a valid v1 store is refused
//!   up front instead of mid-execute (`restore/write-escape`).
//! - Destination paths that fail C5 validation are named
//!   `Conflict::Unaddressable` and are *never* planned for deletion (a
//!   `delete` row would only fail at execute time).
//! - Duplicate manifest paths are refused at construction instead of a
//!   silent last-write-wins.
//! - All plan lists are sorted by (UTF-16 path order, variant rank) so the
//!   plan is deterministic (readdir order is not contractual).
//! - The plan carries no absolute paths and no store/floor policy paths
//!   (a pinned property).

use checkpoint_format::{error, CheckpointError, ContentHash, JsonObject, JsonValue};

use crate::glob::is_ignored;
use crate::manifest::{ManifestEntry, ObservedEntry, TreeManifest, TreeObservation, MODE_MASK};
use crate::policy::{BoundaryPolicy, ReconcilePolicy};
use crate::text::utf16_cmp;

mod destination;
use checkpoint_capture::in_selection_for;
pub use destination::DestinationMatcher;

/// Kind of an on-disk entry as the plan reports it (`"file"` / `"link"`,
/// ).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedKind {
    File,
    Link,
}

impl ObservedKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Link => "link",
        }
    }
}

/// One planned effect: plan rows (`create`, `update`, `chmod`,
/// `delete`) plus the named link effects. Paths are relative to the
/// planned root, normalized forward-slash form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Write a file that is absent on disk (`create`).
    /// `hash`/`size`/`mode` are the manifest's
    /// claims, carried uninterpreted: a missing or malformed claim is the
    /// writer's problem, not the planner's.
    CreateFile {
        path: String,
        hash: Option<String>,
        size: Option<u64>,
        mode: Option<u32>,
    },
    /// Overwrite an on-disk file or link with manifest bytes (`update`).
    /// `prior` records what is being replaced
    /// (the row does not carry the prior kind — the executor discovers it
    /// via lstat at write time).
    WriteFile {
        path: String,
        hash: Option<String>,
        size: Option<u64>,
        mode: Option<u32>,
        prior: ObservedKind,
    },
    /// Bytes already match; only the mode differs (`chmod`).
    /// The mode is the manifest claim masked with
    /// `MODE_MASK` exactly as the executor applies it
    Chmod { path: String, mode: u32 },
    /// Create a symlink that is absent on disk. The plan separates it from
    /// file writes so the scratch materializer can report it distinctly.
    CreateLink { path: String, target: String },
    /// Rewrite a symlink that exists on disk (the
    /// executor rewrites every manifest link unconditionally); named here so
    /// the plan is a complete description of what the executor would do.
    /// `prior_target` preserves the information a retargeted link carries.
    RewriteLink {
        path: String,
        target: String,
        prior_target: String,
    },
    /// Remove an on-disk entry the manifest does not claim (`delete`).
    /// Never emitted for protected, ignored,
    /// out-of-selection, or unaddressable paths.
    Delete { path: String, kind: ObservedKind },
}

impl Effect {
    /// Path this effect applies to, for sorting and reporting.
    pub fn path(&self) -> &str {
        match self {
            Self::CreateFile { path, .. }
            | Self::WriteFile { path, .. }
            | Self::Chmod { path, .. }
            | Self::CreateLink { path, .. }
            | Self::RewriteLink { path, .. }
            | Self::Delete { path, .. } => path,
        }
    }

    /// Stable variant rank, the tiebreaker after path order.
    fn rank(&self) -> u8 {
        match self {
            Self::CreateFile { .. } => 0,
            Self::WriteFile { .. } => 1,
            Self::Chmod { .. } => 2,
            Self::CreateLink { .. } => 3,
            Self::RewriteLink { .. } => 4,
            Self::Delete { .. } => 5,
        }
    }
}

/// Which boundary a protected path fell inside
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Boundary {
    /// A path segment is a protected directory name (`.git`).
    ProtectedName(String),
    /// Inside the checkpoint store root.
    CheckpointStore,
    /// Inside a state floor (session floor, runtime floor).
    StateFloor,
}

/// A non-effect plan row: something the planner reports in its auxiliary
/// lists (`inert_by_boundary`, `protected_by_boundary`, `protected_by_ignore`,
/// `left_alone`) or a safety row only the Rust planner emits (`NotClaimed`,
/// `Unaddressable`). Conflicts never mutate anything; they explain why a path
/// the caller might ask about is not in `effects`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Conflict {
    /// The manifest claims this path but it is protected at plan time:
    /// planned nothing, left exactly as-is (`inert_by_boundary`).
    InertByBoundary { path: String, boundary: Boundary },
    /// On disk, not in the manifest, protected: kept regardless of scope.
    /// `protected_by_boundary`. Omitted under a
    /// scope, per the rule that a scoped plan does not name paths
    /// outside its selection.
    ProtectedByBoundary { path: String, boundary: Boundary },
    /// On disk, not in the manifest, matched by the manifest's captured
    /// ignore set (`protected_by_ignore`).
    ProtectedByIgnore { path: String, kind: ObservedKind },
    /// Inside the active selection, on disk, not claimed, not ignored: kept
    /// (deletes are disarmed under a scope) (`left_alone`).
    LeftAlone { path: String },
    /// On-disk entry of a kind no v1 manifest can claim (fifo, socket,
    /// device). A plan that dropped these silently would be wrong;
    /// the Rust observation names them so they are never mistaken for
    /// files/links and never planned for deletion.
    NotClaimed {
        path: String,
        kind: crate::manifest::SpecialKind,
    },
    /// On-disk path that fails C5 validation (e.g. contains a colon on
    /// Linux). Unplannable: the planner refuses to delete what it cannot
    /// safely name (a `delete` row would only
    /// fails at execute time.
    Unaddressable { path: String, reason: &'static str },
}

impl Conflict {
    pub fn path(&self) -> &str {
        match self {
            Self::InertByBoundary { path, .. }
            | Self::ProtectedByBoundary { path, .. }
            | Self::ProtectedByIgnore { path, .. }
            | Self::LeftAlone { path }
            | Self::NotClaimed { path, .. }
            | Self::Unaddressable { path, .. } => path,
        }
    }

    fn rank(&self) -> u8 {
        match self {
            Self::InertByBoundary { .. } => 0,
            Self::ProtectedByBoundary { .. } => 1,
            Self::ProtectedByIgnore { .. } => 2,
            Self::LeftAlone { .. } => 3,
            Self::NotClaimed { .. } => 4,
            Self::Unaddressable { .. } => 5,
        }
    }
}

/// Root-override record, the plan's `root_override`
/// .
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootOverride {
    pub expected_root_id: Option<String>,
    pub actual_root_id: Option<String>,
    /// `prove` when the override comes from a proof rehearsal; `null` for an
    /// operator override.
    pub captured_for: Option<String>,
}

/// Plan summary with exactly these field meanings:
/// `protected` counts only
/// `protected_by_ignore` rows — protected-boundary rows are not in the
/// summary and are not counted here.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PlanSummary {
    pub creates: u64,
    pub updates: u64,
    pub chmods: u64,
    pub deletes: u64,
    pub left_alone: u64,
    pub protected: u64,
}

/// The complete reconciliation plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcilePlan {
    /// Root identity the plan was made against (the destination's observed
    /// identity), echoing the plan's `root_id`.
    pub root_id: Option<String>,
    /// Present when the destination root did not match the expected identity
    /// and the policy accepted the override.
    pub root_override: Option<RootOverride>,
    /// Ignore patterns captured with the source manifest (echoed; never the
    /// machine's current configuration).
    pub ignore_patterns: Vec<String>,
    /// Everything the executor would change, sorted by (path, variant rank).
    pub effects: Vec<Effect>,
    /// Everything deliberately not changed, sorted by (path, variant rank).
    pub conflicts: Vec<Conflict>,
    pub summary: PlanSummary,
}

/// The four-verdict mode comparison, ported from `modeVerdict`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModeVerdict {
    /// Manifest carries no integer mode claim.
    NoClaim,
    /// The platform cannot observe (or did not observe) a mode.
    Unenforceable,
    Match,
    Differs,
}

fn mode_verdict(claimed: Option<u32>, observed: Option<u32>, mode_observable: bool) -> ModeVerdict {
    let Some(claimed) = claimed else {
        return ModeVerdict::NoClaim;
    };
    if !mode_observable {
        return ModeVerdict::Unenforceable;
    }
    let Some(observed) = observed else {
        return ModeVerdict::Unenforceable;
    };
    if observed & MODE_MASK == claimed & MODE_MASK {
        ModeVerdict::Match
    } else {
        ModeVerdict::Differs
    }
}

/// Byte-truth file comparison, ported from `fileMatchesManifest`
/// Asymmetric by design: returns
/// true only when the destination file's size AND sha256 match the manifest's
/// claims; any deviation (missing/malformed claim, unreadable file, wrong
/// size, wrong bytes) means "write it".
fn file_matches(
    claimed_hash: Option<&str>,
    claimed_size: Option<u64>,
    observed_size: u64,
    observed_hash: Option<&ContentHash>,
) -> bool {
    let Some(hash) = claimed_hash else {
        return false;
    };
    // ContentHash::new enforces the /^[0-9a-f]{64}$/ shape.
    if ContentHash::new(hash).is_err() {
        return false;
    }
    if Some(observed_size) != claimed_size {
        return false;
    }
    let Some(observed_hash) = observed_hash else {
        return false;
    };
    observed_hash.as_str() == hash
}

fn sort_effects(effects: &mut [Effect]) {
    effects.sort_by(|a, b| utf16_cmp(a.path(), b.path()).then(a.rank().cmp(&b.rank())));
}

fn sort_conflicts(conflicts: &mut [Conflict]) {
    conflicts.sort_by(|a, b| utf16_cmp(a.path(), b.path()).then(a.rank().cmp(&b.rank())));
}

/// One way two manifest paths cannot both exist on a case-insensitive
/// destination, or cannot come back from it as they went in.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Collision {
    kind: CollisionKind,
    /// The folded name the two share.
    folded: String,
    /// Two manifest paths that show it, in a fixed order.
    paths: [String; 2],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CollisionKind {
    /// Two entries with one folded path.
    FileFile,
    /// An entry whose folded path is a folded ANCESTOR directory of another.
    FileDirectory,
    /// One directory spelled two ways: NTFS merges them, so the restored
    /// paths differ from the checkpoint's.
    DirectoryDirectory,
}

impl Collision {
    fn why(&self) -> &'static str {
        match self.kind {
            CollisionKind::FileFile => "the same name on this filesystem",
            CollisionKind::FileDirectory => "one name used as both a file and a directory",
            CollisionKind::DirectoryDirectory => {
                "the same directory spelled two ways, which this filesystem merges"
            }
        }
    }

    fn to_json(&self) -> JsonValue {
        let kind = match self.kind {
            CollisionKind::FileFile => "file-file",
            CollisionKind::FileDirectory => "file-directory",
            CollisionKind::DirectoryDirectory => "directory-directory",
        };
        JsonValue::Object(JsonObject::from([
            ("folded", JsonValue::Str(self.folded.clone())),
            ("kind", JsonValue::Str(kind.to_string())),
            (
                "paths",
                JsonValue::Array(self.paths.iter().cloned().map(JsonValue::Str).collect()),
            ),
        ]))
    }
}

/// Every collision among `paths` once the destination folds case the way NTFS
/// does (`checkpoint_fs::ntfs::fold_for_ntfs`, per code point, so the fold of
/// a path is the fold of its components joined). Pure and independent of the
/// order of `paths`: ties break on the spelling, and a directory is shown by
/// the least entry path below it.
///
/// Three kinds (docs/HAZARDS.md W8): two entries with one folded path; an
/// entry whose folded path is the folded ancestor directory of another entry
/// (`Foo` and `foo/bar`: one name as both a file and a directory); and one
/// directory spelled two ways (`Dir/x` and `dir/y`: NTFS merges the two, so
/// `dir/y` would come back as `Dir/y` and the tree would not round-trip).
/// Directories are implicit in a manifest, so they are read off the entry
/// paths.
fn case_collisions(paths: &[&str]) -> Vec<Collision> {
    use std::collections::BTreeMap;
    let mut out: Vec<Collision> = Vec::new();

    // File and file: the same folded whole path. One row per ADJACENT equal
    // pair in (folded, spelling) order.
    let mut folded: Vec<(String, &str)> = paths
        .iter()
        .map(|p| (checkpoint_fs::ntfs::fold_for_ntfs(p), *p))
        .collect();
    folded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    for pair in folded.windows(2) {
        if pair[0].0 == pair[1].0 {
            out.push(Collision {
                kind: CollisionKind::FileFile,
                folded: pair[0].0.clone(),
                paths: [pair[0].1.to_string(), pair[1].1.to_string()],
            });
        }
    }

    // Every directory the entries imply: folded -> spelling -> least entry
    // path below it.
    let mut dirs: BTreeMap<String, BTreeMap<&str, &str>> = BTreeMap::new();
    for path in paths {
        let mut end = 0;
        while let Some(at) = path[end..].find('/') {
            end += at;
            let spelling = &path[..end];
            let below = dirs
                .entry(checkpoint_fs::ntfs::fold_for_ntfs(spelling))
                .or_default()
                .entry(spelling)
                .or_insert(path);
            if *path < *below {
                *below = path;
            }
            end += 1;
        }
    }
    // Directory and directory: one folded directory, several spellings.
    for (fold, spellings) in &dirs {
        let shown: Vec<&&str> = spellings.values().collect();
        for pair in shown.windows(2) {
            out.push(Collision {
                kind: CollisionKind::DirectoryDirectory,
                folded: fold.clone(),
                paths: [pair[0].to_string(), pair[1].to_string()],
            });
        }
    }
    // File and directory: an entry named like a directory some entry sits in.
    for (fold, path) in &folded {
        if let Some(spellings) = dirs.get(fold) {
            // The least spelling's least entry stands for the directory.
            if let Some(below) = spellings.values().next() {
                out.push(Collision {
                    kind: CollisionKind::FileDirectory,
                    folded: fold.clone(),
                    paths: [path.to_string(), below.to_string()],
                });
            }
        }
    }
    // Each phase above emits in folded order and the phases run in a fixed
    // order, so the rows are already in one order whatever the input order.
    out
}

/// Plan the reconciliation of `source` (a captured tree manifest) onto
/// `dest` (an observed tree) under `policy`.
///
/// Pure: no I/O, deterministic, total over its inputs. Returns a refusal only
/// for plan-level mismatches: root mismatch without
/// an override (`files/root-mismatch`) and case-folded manifest collisions on
/// a case-insensitive destination (`files/case-collision`).
pub fn plan_reconcile(
    source: &TreeManifest,
    dest: &TreeObservation,
    policy: &ReconcilePolicy,
) -> Result<ReconcilePlan, CheckpointError> {
    // --- effective scope: caller policy first, then the scope captured with
    // the manifest.
    let scope: Option<&[String]> = policy.scope.as_deref().or(source.scope());
    let scoped = scope.is_some();

    // --- root identity check.
    let expected_root_id: Option<&str> = policy.expect_root_id.as_deref().or(source.root_id());
    let actual_root_id: Option<&str> = dest.root_id.as_deref();
    let root_matches = match (expected_root_id, actual_root_id) {
        (None, _) => true,
        (Some(expected), Some(actual)) => expected == actual,
        // The ECMAScript comparison `expected !== actual` treats an unobserved
        // destination identity as a mismatch too; so do we.
        (Some(_), None) => false,
    };
    let mut root_override: Option<RootOverride> = None;
    if !root_matches {
        if !policy.accept_different_root {
            return Err(error::refusal(
                "files/root-mismatch",
                "restore target does not match the checkpoint root",
                JsonObject::from([
                    ("expected_root_id", nullable_str(expected_root_id)),
                    ("actual_root_id", nullable_str(actual_root_id)),
                    (
                        "recover",
                        JsonValue::Str(
                            "restore into the original root, or add --accept-different-root to restore into this one (ReconcilePolicy::accept_different_root)"
                                .to_string(),
                        ),
                    ),
                ]),
            ));
        }
        root_override = Some(RootOverride {
            expected_root_id: expected_root_id.map(str::to_string),
            actual_root_id: actual_root_id.map(str::to_string),
            captured_for: policy.root_override_captured_for.clone(),
        });
    }

    // Name admission for a scoped restore checks only the selection. With
    // APFS comparison, all admission checks also exclude protected entries.
    let is_written = |e: &&ManifestEntry| {
        scope.is_none_or(|selectors| in_selection_for(selectors, e.path(), policy.apfs_names))
    };
    let boundary = BoundaryPolicy::new(policy);
    let admitted_paths = || {
        source
            .entries()
            .iter()
            .filter(is_written)
            .map(ManifestEntry::path)
            .filter(|path| policy.apfs_names.is_none() || boundary.check(path).is_none())
    };
    if let Some(apfs) = policy.apfs_names {
        crate::apfs::validate_paths(apfs, admitted_paths())?;
    }

    // --- an NTFS destination cannot hold a name Windows will not create.
    // Judged here, before the first effect: the restore that used to start
    // anyway wrote part of the tree and then stopped on the first such name
    // (`UNKNOWN: rename failed`), leaving an interrupted restore behind
    // (docs/HAZARDS.md W5, W4).
    if policy.ntfs_names {
        let mut unwritable: Vec<(&str, &'static str)> = admitted_paths()
            .filter_map(|path| {
                checkpoint_fs::ntfs::unwritable_path_reason(path).map(|why| (path, why))
            })
            .collect();
        if !unwritable.is_empty() {
            unwritable.sort_by(|a, b| utf16_cmp(a.0, b.0));
            let rows: Vec<JsonValue> = unwritable
                .iter()
                .map(|(path, why)| {
                    JsonValue::Object(JsonObject::from([
                        ("path", JsonValue::Str((*path).to_string())),
                        ("reason", JsonValue::Str((*why).to_string())),
                    ]))
                })
                .collect();
            let shown: Vec<String> = unwritable
                .iter()
                .take(20)
                .map(|(path, why)| format!("  {}  ({why})", path.escape_debug()))
                .collect();
            let more = if unwritable.len() > 20 {
                format!(
                    "\n  ...and {} more (all are in --json)",
                    unwritable.len() - 20
                )
            } else {
                String::new()
            };
            return Err(error::refusal(
                "files/names-unwritable-on-windows",
                format!(
                    "this checkpoint holds {} path(s) Windows cannot create, so nothing was changed:\n{}{}\n\
                     to go on, either copy out only the part Windows can hold with `ckpt take <head> -- <path>...` \
                     (paths that do not include these; load and restore-files restore everything and cannot be used \
                     on this checkpoint), or rename these on the machine that made it, save there, and restore that save",
                    unwritable.len(),
                    shown.join("\n"),
                    more
                ),
                JsonObject::from([("paths", JsonValue::Array(rows))]),
            ));
        }
    }

    // --- an 8.3 short name addresses whatever long name the volume gave it:
    // `GIT~1/hooks/post-checkout` opens `.git/hooks/post-checkout`, past
    // every boundary below, which compares the name as written (the Git
    // CVE-2014-9390 / CVE-2019-1353 class, docs/HAZARDS.md W23). Which long
    // name an alias stands for cannot be known from the manifest, so every
    // short-name-shaped component is refused, before the first effect.
    if policy.refuse_aliases || policy.ntfs_names {
        let mut aliases: Vec<&str> = admitted_paths()
            .filter(|p| checkpoint_fs::ntfs::path_may_be_alias(p))
            .collect();
        if !aliases.is_empty() {
            aliases.sort_by(|a, b| utf16_cmp(a, b));
            let rows: Vec<JsonValue> = aliases
                .iter()
                .map(|path| {
                    JsonValue::Object(JsonObject::from([(
                        "path",
                        JsonValue::Str((*path).to_string()),
                    )]))
                })
                .collect();
            let shown: Vec<String> = aliases
                .iter()
                .take(20)
                .map(|path| format!("  {}", path.escape_debug()))
                .collect();
            let more = if aliases.len() > 20 {
                format!("\n  ...and {} more (all are in --json)", aliases.len() - 20)
            } else {
                String::new()
            };
            return Err(error::refusal(
                "files/short-name-alias",
                format!(
                    "this checkpoint holds {} path(s) shaped like a Windows 8.3 short name (`GIT~1`) or ending in a dot or a space (`.git.`), which this \
                     filesystem may resolve to a different file that already exists (`.git`, the checkpoint store, \
                     anything), so nothing was changed:\n{}{}\n\
                     to go on, either copy out only the other paths with `ckpt take <head> -- <path>...`, or rename \
                     these on the machine that made it, save there, and restore that save",
                    aliases.len(),
                    shown.join("\n"),
                    more
                ),
                JsonObject::from([("paths", JsonValue::Array(rows))]),
            ));
        }
    }

    // --- case-insensitive destinations cannot hold manifest paths that fold
    // to the same name. The fold is NTFS's, per code point (see
    // `checkpoint_fs::ntfs::fold_for_ntfs`): `str::to_lowercase` is not it.
    if policy.apfs_names.is_none() && policy.case_insensitive {
        let paths: Vec<&str> = admitted_paths().collect();
        let collisions = case_collisions(&paths);
        if !collisions.is_empty() {
            let shown: Vec<String> = collisions
                .iter()
                .take(20)
                .map(|c| {
                    format!(
                        "  {}  ({})",
                        c.paths.join("  <->  ").escape_debug(),
                        c.why()
                    )
                })
                .collect();
            let more = if collisions.len() > 20 {
                format!(
                    "
  ...and {} more (all are in --json)",
                    collisions.len() - 20
                )
            } else {
                String::new()
            };
            let rows: Vec<JsonValue> = collisions.iter().map(Collision::to_json).collect();
            return Err(error::refusal(
                "files/case-collision",
                format!(
                    "manifest contains paths that collide on a case-insensitive filesystem, so nothing was changed:
{}{}
                     to go on, copy out only one spelling of each with `ckpt take <head> -- <path>...`, or rename these on the machine that made the checkpoint, save there, and restore that save",
                    shown.join("
"),
                    more
                ),
                JsonObject::from([("collisions", JsonValue::Array(rows))]),
            ));
        }
    }

    let mut effects: Vec<Effect> = Vec::new();
    let mut conflicts: Vec<Conflict> = Vec::new();
    let mut summary = PlanSummary::default();

    // One path index for both passes: per-entry lookups must not scan the
    // whole observation (quadratic on large trees).
    let observed = dest.index();
    let folded = DestinationMatcher::new(policy, source, dest);
    let mut claimed = std::collections::HashSet::new();
    let apfs_ignore = policy.apfs_names.map(|apfs| {
        checkpoint_capture::IgnoreSet::explicit(None, source.ignore_patterns().to_vec())
            .for_apfs(apfs)
    });

    // --- pass 1: every manifest entry, in manifest order
    for entry in source.entries() {
        if policy.apfs_names.is_some() && !is_written(&entry) {
            continue;
        }
        let path = entry.path().to_string();

        // Protected-at-plan-time beats every other classification.
        if let Some(b) = boundary.check(&path) {
            conflicts.push(Conflict::InertByBoundary { path, boundary: b });
            continue;
        }

        let on_disk = if policy.apfs_names.is_some() {
            let matched = folded.counterpart_checked(entry.path())?;
            if let Some(entry) = matched {
                if let Some(boundary) = boundary.check(entry.path()) {
                    conflicts.push(Conflict::InertByBoundary { path, boundary });
                    continue;
                }
                claimed.insert(entry.path());
            }
            matched
        } else {
            observed
                .get(entry.path())
                .copied()
                .or_else(|| folded.counterpart(entry.path()))
        };
        match (entry, on_disk) {
            (
                ManifestEntry::File {
                    hash, size, mode, ..
                },
                None,
            ) => {
                summary.creates += 1;
                effects.push(Effect::CreateFile {
                    path,
                    hash: hash.clone(),
                    size: *size,
                    mode: *mode,
                });
            }
            (ManifestEntry::Link { target, .. }, None) => {
                summary.creates += 1;
                effects.push(Effect::CreateLink {
                    path,
                    target: target.clone(),
                });
            }
            (
                ManifestEntry::File {
                    hash, size, mode, ..
                },
                Some(ObservedEntry::File {
                    size: obs_size,
                    hash: obs_hash,
                    mode: obs_mode,
                    ..
                }),
            ) => {
                if !file_matches(hash.as_deref(), *size, *obs_size, obs_hash.as_ref()) {
                    summary.updates += 1;
                    effects.push(Effect::WriteFile {
                        path,
                        hash: hash.clone(),
                        size: *size,
                        mode: *mode,
                        prior: ObservedKind::File,
                    });
                } else if mode_verdict(*mode, *obs_mode, policy.mode_observable)
                    == ModeVerdict::Differs
                {
                    summary.chmods += 1;
                    // The masked claim is what the executor will apply
                    effects.push(Effect::Chmod {
                        path,
                        mode: mode.expect("Differs implies a claim") & MODE_MASK,
                    });
                }
            }
            (
                ManifestEntry::File {
                    hash, size, mode, ..
                },
                Some(ObservedEntry::Link { .. }),
            ) => {
                // A link sits where the manifest wants a file: the executor
                // removes the link and writes bytes
                // so this is always an update.
                summary.updates += 1;
                effects.push(Effect::WriteFile {
                    path,
                    hash: hash.clone(),
                    size: *size,
                    mode: *mode,
                    prior: ObservedKind::Link,
                });
            }
            (
                ManifestEntry::Link { target, .. },
                Some(ObservedEntry::Link { target: prior, .. }),
            ) => {
                // Nothing is planned here by a naive planner; the executor rewrites the link
                // unconditionally. Named so the
                // plan describes the rewrite (and the retarget) explicitly.
                effects.push(Effect::RewriteLink {
                    path,
                    target: target.clone(),
                    prior_target: prior.clone(),
                });
            }
            (ManifestEntry::Link { target, .. }, Some(ObservedEntry::File { .. })) => {
                // A file sits where the manifest wants a link: the executor
                // unlinks the file and creates the link. Same plan row as the
                // link-on-disk case.
                effects.push(Effect::RewriteLink {
                    path,
                    target: target.clone(),
                    prior_target: String::new(),
                });
            }
        }
    }

    // --- pass 2: every observed destination entry, in sorted order.
    // Readdir order is not contractual; pass 2 runs over a sorted path set
    // so the resulting plan is deterministic.
    let mut dest_paths: Vec<&str> = dest.entries.iter().map(|e| e.path()).collect();
    dest_paths.sort_by(|a, b| utf16_cmp(a, b));

    for rel in dest_paths {
        // Protected check comes FIRST, before manifest membership
        if let Some(b) = boundary.check(rel) {
            if !scoped {
                conflicts.push(Conflict::ProtectedByBoundary {
                    path: rel.to_string(),
                    boundary: b,
                });
            }
            continue;
        }
        if source.contains(rel)
            || claimed.contains(rel)
            || folded.is_counterpart_of_a_manifest_entry(rel)
        {
            continue;
        }
        if let Some(selectors) = scope {
            // Scoped restore: deletes disarmed; in-selection strays are
            // named left_alone, out-of-selection strays are not named at all
            if in_selection_for(selectors, rel, policy.apfs_names) {
                summary.left_alone += 1;
                conflicts.push(Conflict::LeftAlone {
                    path: rel.to_string(),
                });
            }
            continue;
        }
        let kind = match observed.get(rel).copied() {
            Some(ObservedEntry::File { .. }) => ObservedKind::File,
            Some(ObservedEntry::Link { .. }) => ObservedKind::Link,
            None => continue,
        };
        // The ignore set captured WITH THE MANIFEST — never the machine's
        // current configuration.
        if apfs_ignore.as_ref().map_or_else(
            || is_ignored(rel, source.ignore_patterns()),
            |ignore| checkpoint_capture::is_ignored(rel, ignore),
        ) {
            summary.protected += 1;
            conflicts.push(Conflict::ProtectedByIgnore {
                path: rel.to_string(),
                kind,
            });
            continue;
        }
        // Never plan a delete for a path we could not safely address
        // (DESIGN-NOTES.md divergence register).
        if checkpoint_fs::validate_rel_path(rel).is_err() {
            conflicts.push(Conflict::Unaddressable {
                path: rel.to_string(),
                reason: "destination path fails C5 validation",
            });
            continue;
        }
        summary.deletes += 1;
        effects.push(Effect::Delete {
            path: rel.to_string(),
            kind,
        });
    }
    if let Some(apfs) = policy.apfs_names {
        crate::apfs::validate_paths(
            apfs,
            effects.iter().filter_map(|effect| match effect {
                Effect::Delete { path, .. } => Some(path.as_str()),
                _ => None,
            }),
        )?;
    }

    // Specials are named, never planned: no manifest can claim them and no
    // planner may delete what it cannot classify.
    for special in &dest.specials {
        conflicts.push(Conflict::NotClaimed {
            path: special.path.clone(),
            kind: special.kind,
        });
    }

    sort_effects(&mut effects);
    sort_conflicts(&mut conflicts);

    Ok(ReconcilePlan {
        root_id: actual_root_id.map(str::to_string),
        root_override,
        ignore_patterns: source.ignore_patterns().to_vec(),
        effects,
        conflicts,
        summary,
    })
}

fn nullable_str(value: Option<&str>) -> JsonValue {
    match value {
        Some(v) => JsonValue::Str(v.to_string()),
        None => JsonValue::Null,
    }
}
