//! Reconciliation policy: the knobs the caller turns on `plan_reconcile`.
//!
//! Plain data with a `Default`; validated selectors. The policy carries only
//! *relative* boundary prefixes — the caller (who knows the absolute store
//! root and floor paths) converts them to root-relative form before planning,
//! so the plan itself never names an absolute path (a pinned
//! property).

use checkpoint_format::{error, CheckpointError, JsonObject, JsonValue};
use checkpoint_fs::apfs::{ApfsBoundary, ApfsBoundaryPolicy, ApfsNamePolicy};

/// Policy for one `plan_reconcile` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcilePolicy {
    /// APFS component comparison for a macOS destination.
    pub apfs_names: Option<ApfsNamePolicy>,
    /// Caller-supplied scope selectors; takes precedence over the scope
    /// captured with the manifest.
    /// `None` = use the manifest's scope (or the whole root if neither).
    /// Validate with [`validate_selectors`] before planning.
    pub scope: Option<Vec<String>>,
    /// Accept a destination whose root identity does not match the expected
    /// root id. When false, a mismatch refuses
    /// with `files/root-mismatch`.
    pub accept_different_root: bool,
    /// Explicit expected root id; takes precedence over the manifest's
    /// captured `root_id` (`expectRootId ?? payload.root_id`).
    pub expect_root_id: Option<String>,
    /// Echoed into `RootOverride::captured_for` when an override is accepted
    /// (`"prove"` for rehearsals, null for
    /// operator overrides).
    pub root_override_captured_for: Option<String>,
    /// Treat the destination filesystem as case-insensitive: refuse manifests
    /// whose paths collide after case folding.
    /// Defaults to `cfg!(windows)`.
    pub case_insensitive: bool,
    /// The destination is NTFS: refuse, before anything is changed, a
    /// manifest that names a path Windows cannot create (`<>"|?*`, control
    /// characters, a trailing dot or space, a device name, `:`).
    /// Defaults to `cfg!(windows)`; Linux captures may hold such names, so
    /// the check belongs to the destination, never to the capture.
    pub ntfs_names: bool,
    /// Match a destination entry to a manifest entry when their DIRECTORY
    /// parts are the same name under NTFS's case fold and the last component
    /// is spelled exactly alike. On a case-insensitive filesystem a directory
    /// renamed `Sub` to `SUB` after the save is still the directory the
    /// checkpoint means: `Sub/f.txt` is written into it, so the plan must see
    /// `SUB/f.txt` as that file, or the restore deletes and rewrites it on
    /// every run and `diff` shows changes that a restore cannot remove
    /// (docs/HAZARDS.md W17). Only unambiguous pairs match: a key that two
    /// manifest entries or two destination entries share compares exactly.
    /// Defaults to `cfg!(windows)`. Independent of `case_insensitive`, which
    /// REFUSES manifests whose names collide: a read-only comparison folds
    /// without refusing.
    pub fold_destination_dirs: bool,
    /// Compare the restore boundaries (protected names, the store and floor
    /// prefixes) under NTFS's case fold. Needed wherever one name opens
    /// another (`.GIT` opens `.git` on NTFS, FAT, SMB, a casefold directory:
    /// docs/HAZARDS.md W23); WRONG elsewhere, where `.GIT` is project data
    /// that capture saves and every restore must bring back. Defaults to
    /// `cfg!(windows)`; [`Self::for_destination`] sets it from the
    /// destination filesystem.
    pub fold_boundaries: bool,
    /// Refuse, before anything changes, a written path with a component
    /// that may be an alias of another name: an 8.3 short-name shape
    /// (`GIT~1`) or a trailing dot or space (`.git.`). Where Win32 rules apply
    /// or might (`NameSemantics::refuses_aliases`). Defaults to
    /// `cfg!(windows)`.
    pub refuse_aliases: bool,
    /// Root-relative directories that fold names below a root that does not
    /// (a `chattr +F` directory on ext4, f2fs or tmpfs): a path beneath one
    /// is judged by folded boundaries. Filled by the caller for the paths it
    /// matters for ([`boundary_differs_by_case`]).
    pub folding_dirs: Vec<String>,
    /// Whether the destination platform exposes observable modes
    /// (`MODE_OBSERVABLE = !win32`). When false the mode
    /// verdict is always `unenforceable` and no chmod is ever planned.
    pub mode_observable: bool,
    /// Root-relative prefix of the checkpoint store root, if the store lives
    /// inside the planned tree. `Some("")` means the store IS the planned
    /// root (everything is protected). Checked before floors.
    pub store_prefix: Option<String>,
    /// Root-relative prefixes of state floors inside the planned tree.
    pub floor_prefixes: Vec<String>,
}

impl Default for ReconcilePolicy {
    fn default() -> Self {
        Self {
            apfs_names: cfg!(target_os = "macos").then_some(ApfsNamePolicy::CONSERVATIVE),
            scope: None,
            accept_different_root: false,
            expect_root_id: None,
            root_override_captured_for: None,
            case_insensitive: cfg!(windows),
            ntfs_names: cfg!(windows),
            fold_destination_dirs: cfg!(windows),
            fold_boundaries: cfg!(windows),
            refuse_aliases: cfg!(windows),
            folding_dirs: Vec::new(),
            mode_observable: !cfg!(windows),
            store_prefix: None,
            floor_prefixes: Vec::new(),
        }
    }
}

impl ReconcilePolicy {
    /// Add what the destination filesystem says about names (asked of its
    /// root handle, `checkpoint_fs::RootedDir::name_semantics`): a
    /// case-insensitive or Win32-named destination on any OS (a FAT stick,
    /// an SMB share, NTFS through ntfs3 on Linux) gets the same refusals and
    /// the same folded boundaries as Windows (docs/HAZARDS.md W24). Only ever
    /// adds: a platform default of `true` is never turned off.
    pub fn for_destination(mut self, names: checkpoint_fs::NameSemantics) -> Self {
        self.case_insensitive |= names.case_insensitive;
        self.ntfs_names |= names.ntfs_names;
        self.fold_destination_dirs |= names.case_insensitive;
        self.fold_boundaries |= names.folds_boundaries();
        self.refuse_aliases |= names.refuses_aliases();
        self
    }

    /// Set the name rules from a held restore destination. Native APFS uses
    /// its component policy. The macOS fallback also protects boundaries
    /// under the destination's own fold when that fold applies.
    pub fn for_live_destination(self, authority: &crate::LiveTreeAuthority) -> Self {
        Self {
            apfs_names: authority.apfs_names(),
            fold_boundaries: authority.folds_restore_boundaries(),
            ..self.for_destination(authority.name_semantics())
        }
    }

    /// Classify a root-relative restore path against the plan's boundaries.
    pub fn boundary_for(&self, rel: &str) -> Option<crate::plan::Boundary> {
        BoundaryPolicy::new(self).check(rel)
    }
}

/// Is `rel` protected by a folded boundary and not by an exact one? Only
/// for such a path does it matter whether the directories above it fold
/// names (the caller then asks them, and lists the ones that do in
/// [`ReconcilePolicy::folding_dirs`]).
pub fn boundary_differs_by_case(policy: &ReconcilePolicy, rel: &str) -> bool {
    let exact = BoundaryPolicy {
        apfs: None,
        store_prefix: policy.store_prefix.as_deref(),
        floor_prefixes: &policy.floor_prefixes,
        fold: false,
        folding_dirs: &[],
    };
    let folded = BoundaryPolicy {
        fold: true,
        ..exact
    };
    exact.check(rel).is_none() && folded.check(rel).is_some()
}

/// Validate scope selectors, porting `normalizeScopeSelectors`
/// the empty string selects the
/// whole root; every other selector must be a C5-valid relative path. An
/// empty selector LIST is refused (`files/empty-scope`).
pub fn validate_selectors(selectors: &[String]) -> Result<(), CheckpointError> {
    if selectors.is_empty() {
        return Err(error::refusal(
            "files/empty-scope",
            "scope must name at least one selector",
            JsonObject::new(),
        ));
    }
    for selector in selectors {
        if selector.is_empty() {
            continue;
        }
        if let Err(err) = checkpoint_fs::validate_rel_path(selector) {
            return Err(error::refusal(
                "files/bad-scope",
                "scope selector is not a valid relative path",
                JsonObject::from([
                    ("selector", JsonValue::Str(selector.clone())),
                    ("reason", JsonValue::Str(err.message)),
                ]),
            ));
        }
    }
    Ok(())
}

/// Boundary classification, ported from `isProtectedPath`
/// Checks the store prefix
/// first, then floor prefixes, then protected directory names; a prefix equal
/// to the path, or the empty prefix, protects everything beneath it.
///
/// Where one name can open another (`fold_boundaries`: NTFS, FAT, SMB, a
/// casefold directory) every comparison folds case
/// (`checkpoint_fs::ntfs::fold_for_ntfs`): such a destination opens `.git`
/// for `.GIT` and the store for `.Checkpoints`, and the byte comparison
/// planned those as ordinary creates (docs/HAZARDS.md W23). Elsewhere the
/// comparison is exact: `.GIT` is project data there.
#[derive(Clone, Copy)]
pub(crate) struct BoundaryPolicy<'a> {
    apfs: Option<ApfsNamePolicy>,
    store_prefix: Option<&'a str>,
    floor_prefixes: &'a [String],
    fold: bool,
    folding_dirs: &'a [String],
}

impl<'a> BoundaryPolicy<'a> {
    pub(crate) fn new(policy: &'a ReconcilePolicy) -> Self {
        Self {
            apfs: policy.apfs_names,
            store_prefix: policy.store_prefix.as_deref(),
            floor_prefixes: &policy.floor_prefixes,
            fold: policy.fold_boundaries,
            folding_dirs: &policy.folding_dirs,
        }
    }

    /// Does a directory above `rel` fold names (listed by the caller)?
    fn under_folding_dir(&self, rel: &str) -> bool {
        self.folding_dirs.iter().any(|dir| {
            dir.is_empty() || (rel.len() > dir.len() && rel.starts_with(&format!("{dir}/")))
        })
    }

    /// Classify `rel` against the boundaries; `None` = not protected.
    pub(crate) fn check(&self, rel: &str) -> Option<crate::plan::Boundary> {
        if let Some(names) = self.apfs {
            return (ApfsBoundaryPolicy {
                names,
                fold_destination: self.fold,
            })
            .protected_boundary(rel, self.store_prefix, self.floor_prefixes)
            .map(|boundary| match boundary {
                ApfsBoundary::Store => crate::plan::Boundary::CheckpointStore,
                ApfsBoundary::Floor => crate::plan::Boundary::StateFloor,
                ApfsBoundary::Metadata(name) => {
                    crate::plan::Boundary::ProtectedName(name.to_string())
                }
            });
        }
        if !self.fold && self.under_folding_dir(rel) {
            return Self {
                fold: true,
                ..*self
            }
            .check(rel);
        }
        let contains = |prefix| prefix_contains(prefix, rel, self.fold);
        if let Some(store) = self.store_prefix {
            if contains(store) {
                return Some(crate::plan::Boundary::CheckpointStore);
            }
        }
        for floor in self.floor_prefixes {
            if contains(floor) {
                return Some(crate::plan::Boundary::StateFloor);
            }
        }
        // PROTECTED_DIR_NAMES: any path segment equal to a protected name
        // (in any case, where the destination folds) protects the subtree.
        let protected = if self.fold {
            checkpoint_fs::ntfs::protected_metadata_name_any_case(rel)
        } else {
            checkpoint_format::layout::protected_metadata_name(rel)
        };
        if let Some(name) = protected {
            return Some(crate::plan::Boundary::ProtectedName(name.to_string()));
        }
        None
    }
}

/// `prefix` contains `rel` when it is empty, equal to it, or a path prefix of
/// it — mirroring the ECMAScript string-prefix check after resolve
/// which is a plan-time *string* comparison, not
/// a realpath comparison. Components compare under the fold where the
/// destination folds (W23).
fn prefix_contains(prefix: &str, rel: &str, fold: bool) -> bool {
    if fold {
        checkpoint_fs::ntfs::prefix_contains_any_case(prefix, rel)
    } else {
        prefix.is_empty() || rel == prefix || rel.starts_with(&format!("{prefix}/"))
    }
}
