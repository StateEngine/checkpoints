//! checkpoint-reconcile — one pure tree reconciliation planner shared by
//! diff, take, restore, prove, and future merge planning, plus the
//! scratch-only materializer that executes a plan under
//! `ScratchMaterializeAuthority`.
//!
//! No live-tree authority is exposed by the planner or the scratch
//! materializer.
//!
//! # Design
//!
//! - [`plan::plan_reconcile`] is the DECISION LOGIC of "what would change if
//!   this manifest were restored onto this tree" — the one planner
//!   `restore-files`, `load`, `take`, `diff` (tree form) and `prove` all
//!   share. The planner is PURE — the tree walk and hashing move to the
//!   caller, which hands the
//!   observations in as data ([`manifest::TreeObservation`]). The rules are
//!   in `DESIGN-NOTES.md`.
//! - [`materialize::scratch_materialize`] is the scratch-only half of the
//!   shared materializer. It executes through `checkpoint-fs` `RootedDir`
//!   durable writes only, re-hashes every blob against the plan's
//!   expectation before a byte lands, and returns per-entry outcome
//!   RECORDS — data the integrity crate maps onto prove's
//!   `matched | wrong-bytes | missing | cannot-tell` vocabulary. This
//!   crate never invents verdicts, never deletes, never follows a
//!   symlink, and never touches a live tree.
//!
//! # What is deliberately NOT here
//!
//! - No deletion of anything, anywhere. The plan can DESCRIBE a delete
//!   (restore semantics needs the plan to say it); the scratch
//!   materializer has no delete primitive and refuses a plan whose delete
//!   effect has a present target.
//! - Symlink creation and chmod DO execute in the scratch (through
//!   `checkpoint-fs` `create_symlink`/`chmod`),
//!   reported as [`materialize::EntryOutcome::Linked`] /
//!   `Chmodded` / `ChmodSkipped`: prove must rehearse the same effects real
//!   FILES recovery performs.
//! - Ignore-file PARSING stays capture-side; rescue CAPTURE's store-backed
//!   impl (`StoreRescue`) lives in checkpoint-verbs so this crate stays
//!   below the {store,integrity} knot.
#![forbid(unsafe_code)]

pub mod announce;
mod apfs;
pub mod consequence_json;
pub mod describe;
pub mod engine;
pub mod execute;
pub mod fresh;
mod glob;
pub mod manifest;
pub mod materialize;
#[cfg(test)]
mod moved_restore_tests;
pub mod plan;
pub mod policy;
pub mod rescued;
pub mod resolve;
mod text;
pub mod write;

pub use crate::engine::{BlobSource, MODE_OBSERVABLE};
use crate::engine::{CoreOptions, EngineFailure, EngineOutcome, MaterializeEffect};
use checkpoint_format::CheckpointError;
use checkpoint_fs::PlatformRootedDir;
use std::path::{Component, Path, PathBuf};

pub use announce::{
    assess_delete_set, render_announcement, Announcement, CapturedPaths, DeleteThresholds,
    DEFAULT_DELETE_THRESHOLDS,
};
pub use checkpoint_fs::SymlinkOutcome;
pub use consequence_json::{announcement_json, assessment_json, frozen_announcement_json};
pub use describe::{
    describe_delete_set, describe_write_set, inspect_intent, inspect_intent_at,
    inspect_intent_in_store, interrupted_restore_advice, record_intent, record_intent_at,
    release_record_by_hand, unreadable_intent_advice, AnnouncedTotals, BlockedAdvice, Lineage,
    RescueNote, RestoreInspection, RestoreIntent, RestorePhase, RestoreTarget, VERB_LOAD,
    VERB_RESTORE_FILES, VERB_TAKE,
};
#[doc(hidden)]
/// Mechanical same-symbol evidence for the shared-core proofs.
pub use engine::{default_write_threads, engine_effect_applications, parallel_map};
pub use execute::{
    confirm_plan, execute_restore, execute_restore_with, ConsentToken, ExecuteArgs, ExecuteOutcome,
    RestoreContext, RestorePlan, RootOverrideEvidence,
};
pub use fresh::{
    fresh_plan, materialize_new_tree, stage_new_tree, write_fresh_tree, write_fresh_tree_stat,
    Durability, FreshOptions, FreshReport, Rehashing, StagedTree, VerifiedBlobs, WrittenStats,
    DEFAULT_BYTES_IN_FLIGHT, STAGING_PREFIX as FRESH_STAGING_PREFIX,
};
pub use manifest::{
    ManifestEntry, ObservedEntry, SpecialEntry, SpecialKind, TreeManifest, TreeObservation,
    MODE_MASK,
};
pub use materialize::{
    scratch_materialize, scratch_materialize_parallel, scratch_materialize_with_options,
    EntryOutcome, MaterializeOptions, MaterializeReport, ScratchMaterializeAuthority,
};
pub use plan::{
    plan_reconcile, Boundary, Conflict, DestinationMatcher, Effect, ObservedKind, PlanSummary,
    ReconcilePlan, RootOverride,
};
pub use policy::{boundary_differs_by_case, ReconcilePolicy};
pub use rescued::{RescueDigests, RescuedEntry};

// THE RESCUE SINK CONTRACT (no store dependency): destructive execution is
// generic over WHO captures the pre-restore tree. The store-backed impl
// (`StoreRescue`) lives in checkpoint-verbs because it needs checkpoint-store,
// which this crate must sit below (structural wall).
/// A rescue reference: what execute hands back as the recoverable identity.
#[derive(Debug, Clone)]
pub struct RescueRef {
    pub ref_: String,
    pub head: Option<String>,
    /// The full id of the rescue checkpoint, when the sink knows it. `--abort`
    /// goes back to exactly this record, never to whatever a name resolves to
    /// later; `None` only for a sink that cannot say (and for nothing-to-rescue).
    pub id: Option<String>,
    /// What the rescue holds, path by path, with the digests it read. The
    /// executor refuses to delete or replace a file whose bytes are not the
    /// ones recorded here (docs/HAZARDS.md S2-1), so a sink that cannot say
    /// (`None`) cannot stand behind a restore that changes anything: the run
    /// stops, before it records an intent, with `restore/rescue-unverifiable`.
    pub digests: Option<RescueDigests>,
}

/// THE RESCUE RULE, as a type: there is deliberately no flag to skip it.
///
/// A sink may answer [`NOTHING_TO_RESCUE`] and only that way skip: when the
/// capture it just took holds nothing and skipped nothing, there is nothing
/// in the directory for the restore to lose, and a head holding nothing
/// protects nobody.
pub trait RescueSink {
    fn capture(&self, root: &Path) -> Result<RescueRef, CheckpointError>;

    /// Capture with the listed paths a restore will need to find in the
    /// rescue. Sinks that capture the whole tree can use the default.
    fn capture_with_required_paths(
        &self,
        root: &Path,
        _required: &[&str],
    ) -> Result<RescueRef, CheckpointError> {
        self.capture(root)
    }
}

/// The reference a [`RescueSink`] returns when the directory held nothing.
/// It is not a checkpoint; [`rescue_ref_or_none`] turns it into `None`.
pub const NOTHING_TO_RESCUE: &str = "nothing-to-rescue";

/// Does this capture prove the directory holds nothing a restore could lose?
/// It must have no entry AND no skipped one: an unreadable file, a mount
/// point or a special file is something the walk could not claim, and a
/// directory with one of those is not known to be empty. A payload of an
/// unexpected shape proves nothing.
pub fn capture_holds_nothing(outcome: &checkpoint_capture::CaptureOutcome) -> bool {
    outcome.notices.is_empty()
        && outcome
            .payload
            .as_object()
            .and_then(|payload| payload.get("entries"))
            .and_then(checkpoint_format::JsonValue::as_array)
            .is_some_and(|entries| entries.is_empty())
}

/// `Some(ref)` for a rescue that exists, `None` for none or the
/// [`NOTHING_TO_RESCUE`] answer.
pub fn rescue_ref_or_none(rescue_ref: Option<String>) -> Option<String> {
    rescue_ref.filter(|r| r != NOTHING_TO_RESCUE)
}

/// The sentence a restore-like verb prints about its rescue: where the old
/// tree went (`what` is `pre-load`, `pre-take` or `pre-restore`; `tail` says
/// before what), or that nothing the restore would replace was present.
pub fn rescue_sentence(what: &str, rescue_ref: Option<&str>, tail: &str) -> String {
    match rescue_ref {
        Some(rescue_ref) => format!("rescued the {what} tree as checkpoint {rescue_ref} {tail}"),
        None => "nothing the restore would replace was present, so there was nothing to rescue"
            .to_string(),
    }
}

/// The write-authority token for live-tree mutation.
/// STRUCTURAL WALL: this type lives in the SAME crate
/// as the constructive effect engine AND the complete destructive facade.
/// Its public surface grants OBSERVATION ONLY (`walk_observed`,
/// `hash_file_observed`); every mutator and the engine door are
/// `pub(crate)` here, unreachable from any other crate — Rust has no friend
/// crates, so the wall is ownership, not naming. The ONLY public live
/// mutation operation anywhere in the workspace is [`execute_restore`], the
/// complete safe transaction: consent receipt bound to the measured
/// consequence, mandatory rescue capture before the first unlink, durable
/// intent at every phase boundary, per-effect plan verification, typed
/// refusals end to end (compile-fail proof:
/// `tests/seal_boundary_compile_fail.rs`).
pub struct LiveTreeAuthority {
    root_real: PathBuf,
    /// The OWNED witnessed handle. Every mutator runs through THIS.
    rooted: PlatformRootedDir,
    /// The root's name rules, asked once of the held handle (W24).
    names: checkpoint_fs::NameSemantics,
    apfs_names: Option<checkpoint_fs::apfs::ApfsNamePolicy>,
    native_apfs: bool,
    /// Directories below the root already asked whether they fold names
    /// (a `chattr +F` directory under a POSIX root; W24).
    dir_folds: std::sync::Mutex<std::collections::HashMap<String, bool>>,
}

impl LiveTreeAuthority {
    /// Mint the token FROM an already-witnessed rooted handle. The claimed
    /// path must canonicalize to a directory whose witnessed identity
    /// matches the handle's own. Unix (macOS/darwin enters this same leg):
    /// device+inode. Windows: volume serial + file index through the win32
    /// backend witness. Remaining targets fail closed.
    pub fn from_rooted(
        mut rooted: PlatformRootedDir,
        claimed_root: &Path,
    ) -> std::io::Result<Self> {
        // A live tree is somebody's directory: nothing this authority does
        // (unlink, write, replace, chmod) may follow a path into a mount that
        // appeared after the plan was made.
        rooted.refuse_mount_crossing();
        let identity = rooted.identity();
        let root_real = std::fs::canonicalize(claimed_root)?;
        #[cfg_attr(not(unix), allow(unused_variables))] // windows re-witnesses via backend
        let meta = std::fs::metadata(&root_real)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.dev() != identity.device || meta.ino() != identity.inode {
                return Err(std::io::Error::other(
                    "live-tree authority: claimed root does not match the rooted handle's witnessed identity",
                ));
            }
        }
        #[cfg(windows)]
        {
            use checkpoint_fs::backend::DirHandle as _;
            let claimed = checkpoint_fs::backend::windows_impl::WinDir::open_root(&root_real)?;
            let claimed_identity = claimed.identity()?;
            if claimed_identity.device != identity.device
                || claimed_identity.inode != identity.inode
            {
                return Err(std::io::Error::other(
                    "live-tree authority: claimed root does not match the rooted handle's witnessed identity",
                ));
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            // FAIL CLOSED on remaining targets: no witnessed comparison, no
            // token. Nothing anywhere mints authority without proof.
            let _ = (meta, identity);
            return Err(std::io::Error::other(
                "live-tree authority: root identity verification is unimplemented on this platform; refusing to mint (fail closed)",
            ));
        }
        #[cfg(target_os = "macos")]
        let apfs_probe = rooted.apfs_name_policy();
        let names = rooted
            .name_semantics()
            .or(checkpoint_fs::NameSemantics::PLATFORM);
        let authority = LiveTreeAuthority {
            root_real,
            rooted,
            names,
            apfs_names: None,
            native_apfs: false,
            dir_folds: std::sync::Mutex::new(std::collections::HashMap::new()),
        };
        #[cfg(target_os = "macos")]
        let authority = authority.with_macos_apfs_probe(apfs_probe);
        Ok(authority)
    }

    #[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
    fn with_macos_apfs_probe(mut self, probe: Option<checkpoint_fs::apfs::ApfsNamePolicy>) -> Self {
        self.apfs_names = Some(probe.unwrap_or(checkpoint_fs::apfs::ApfsNamePolicy::CONSERVATIVE));
        self.native_apfs = probe.is_some();
        self
    }

    /// Re-witness the root binding before each destructive phase.
    pub fn revalidate_binding(&self) -> Result<(), CheckpointError> {
        self.rooted.revalidate_binding()
    }

    /// Verify that another spelling of the root opens this held directory.
    pub fn assert_root_path(&self, path: &Path) -> Result<(), CheckpointError> {
        self.rooted.assert_path_binding(path)
    }

    /// The witnessed identity as a stable string for intent records.
    pub fn identity_summary(&self) -> String {
        let id = self.rooted.identity();
        format!("{}:{}", id.device, id.inode)
    }

    /// How the destination filesystem compares and accepts names at its
    /// root: the platform's, plus whatever the filesystem holding the root
    /// says (a FAT, exFAT, SMB or NTFS mount, an unrecognised filesystem, a
    /// casefold or case-probed root on Linux; W24), asked once when this
    /// authority was minted. Every policy the verbs plan with and every
    /// boundary the executor checks start from this answer.
    pub fn name_semantics(&self) -> checkpoint_fs::NameSemantics {
        self.names
    }

    /// The macOS restore comparison, conservatively folding even when the
    /// filesystem cannot be identified as APFS.
    pub fn apfs_names(&self) -> Option<checkpoint_fs::apfs::ApfsNamePolicy> {
        self.apfs_names
    }

    pub(crate) fn folds_restore_boundaries(&self) -> bool {
        !self.native_apfs && self.names.folds_boundaries()
    }

    /// The held destination's comparison for restore boundaries on macOS.
    pub fn apfs_boundary_names(&self) -> Option<checkpoint_fs::apfs::ApfsBoundaryPolicy> {
        self.apfs_names
            .map(|names| checkpoint_fs::apfs::ApfsBoundaryPolicy {
                names,
                fold_destination: self.folds_restore_boundaries(),
            })
    }

    /// Does the existing directory `rel_dir` (root-relative, `/`-separated;
    /// the root when empty) open names in another case? The root's answer
    /// covers the whole tree where it already folds; below a POSIX root a
    /// directory may still (`chattr +F` on ext4, f2fs, tmpfs), so it is
    /// asked of that directory, once. Unreachable: yes (fail closed).
    pub fn dir_folds(&self, rel_dir: &str) -> bool {
        if self.names.folds_boundaries() {
            return true;
        }
        if rel_dir.is_empty() {
            return false;
        }
        if let Ok(cache) = self.dir_folds.lock() {
            if let Some(known) = cache.get(rel_dir) {
                return *known;
            }
        }
        let folds = self.rooted.dir_name_semantics(rel_dir).folds_boundaries();
        if let Ok(mut cache) = self.dir_folds.lock() {
            cache.insert(rel_dir.to_string(), folds);
        }
        folds
    }

    /// Does any EXISTING ancestor directory of `rel` fold names? Asked only
    /// where it changes the answer: for a path that a folded boundary
    /// protects and an exact one does not.
    pub fn folds_under(&self, rel: &str) -> bool {
        if self.names.folds_boundaries() {
            return true;
        }
        let rel = rel.trim_matches('/');
        let mut dir = String::new();
        for part in rel
            .split('/')
            .take(rel.split('/').count().saturating_sub(1))
        {
            if !dir.is_empty() {
                dir.push('/');
            }
            dir.push_str(part);
            match self.rooted.metadata(&dir) {
                Ok(Some(meta)) if meta.kind == checkpoint_fs::EntryKind::Dir => {
                    if self.dir_folds(&dir) {
                        return true;
                    }
                }
                // The chain ends: what follows is created by the restore
                // and inherits the last existing directory's rule.
                Ok(_) => return false,
                Err(_) => return true,
            }
        }
        false
    }

    /// The REAL root this authority resolves to.
    pub fn root_real(&self) -> &Path {
        &self.root_real
    }

    /// The OWNED handle — the ONLY route to mutation. Crate-internal.
    pub(crate) fn rooted(&self) -> &PlatformRootedDir {
        &self.rooted
    }

    /// THE EFFECT DOOR (crate-private): one constructive effect through THE
    /// shared engine at this authority's own witnessed site. Only this
    /// crate's orchestration can call it.
    pub(crate) fn publish_effect<S: ?Sized + BlobSource>(
        &self,
        source: &S,
        effect: &MaterializeEffect,
        guard: Option<checkpoint_fs::ExistingGuard<'_>>,
        destination_check: Option<crate::engine::DestinationCheck<'_, checkpoint_fs::PlatformDir>>,
    ) -> Result<EngineOutcome, EngineFailure> {
        crate::engine::apply_effect_guarded(
            &self.rooted,
            "",
            source,
            // The live tree is made durable before `complete` is recorded:
            // in one barrier where the platform has one, else file by file
            // here (H132).
            &CoreOptions {
                content_fsync: !checkpoint_fs::FILESYSTEM_SYNC_AVAILABLE,
                ..CoreOptions::default()
            },
            effect,
            guard,
            destination_check,
        )
    }

    /// READ-ONLY observation doors: walking and hashing only, through the
    /// owned handle, so composition verbs plan against the SAME witnessed
    /// directory execution pins. No write or metadata-mutation operation is
    /// reachable outside this crate. Walk the tree through the owned handle.
    pub fn walk_observed(
        &self,
        boundary: &checkpoint_capture::walk::Boundary,
        ignore: &checkpoint_capture::ignore::IgnoreSet,
    ) -> Result<checkpoint_capture::walk::WalkOutput, CheckpointError> {
        checkpoint_capture::walk::walk_tree_strict_for(
            self.rooted(),
            boundary,
            ignore,
            checkpoint_capture::walk::WalkBudgets::default(),
            self.apfs_boundary_names(),
        )
        .map_err(|e| {
            checkpoint_format::error::refusal(
                "verbs/observe-failed",
                e.to_string(),
                checkpoint_format::JsonObject::new(),
            )
        })
    }

    /// Stream-hash one file through the owned handle.
    pub fn hash_file_observed(&self, rel: &str) -> Result<Option<String>, CheckpointError> {
        use checkpoint_fs::ByteBudget;
        Ok(self
            .rooted()
            .hash_file_streaming(rel, ByteBudget::FILES_CONTENT)?
            .map(|(_, hex)| hex))
    }
}

/// `is_inside_root` under `path.resolve`
/// normalization semantics: lexical normalization first, then component-wise
/// comparison against the root (a sibling-prefix trap refuses).
pub fn is_inside_root(root: &Path, target: &Path) -> bool {
    let Ok(rel) = target.strip_prefix(root) else {
        return false;
    };
    let mut depth: usize = 0;
    for component in rel.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                depth = match depth.checked_sub(1) {
                    Some(d) => d,
                    None => return false, // escaped above the root
                };
            }
            Component::Normal(_) => depth += 1,
            Component::Prefix(_) | Component::RootDir => return false,
        }
    }
    depth > 0
}

#[cfg(test)]
mod authority_tests {
    use super::*;

    #[test]
    fn containment_is_strict_and_component_wise() {
        let root = Path::new("/work/root");
        assert!(is_inside_root(root, Path::new("/work/root/a/b.txt")));
        assert!(!is_inside_root(root, Path::new("/work/root"))); // itself
        assert!(!is_inside_root(root, Path::new("/work/rooted"))); // sibling prefix
        assert!(!is_inside_root(root, Path::new("/elsewhere/x")));
        assert!(!is_inside_root(
            root,
            Path::new("/work/root/a/../../escape")
        ));
        assert!(!is_inside_root(
            root,
            Path::new("/work/root/a/b/../../../c")
        ));
    }

    #[test]
    fn authority_resolves_symlinks_at_open() {
        let dir = std::env::temp_dir().join(format!("ckpt-restore-auth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, dir.join("link")).unwrap();
        let rooted = checkpoint_fs::PlatformRootedDir::open(&real).unwrap();
        let auth = LiveTreeAuthority::from_rooted(rooted, &real).unwrap();
        assert_eq!(auth.root_real(), std::fs::canonicalize(&real).unwrap());

        let other = dir.join("other");
        std::fs::create_dir_all(&other).unwrap();
        let rooted2 = checkpoint_fs::PlatformRootedDir::open(&real).unwrap();
        assert!(LiveTreeAuthority::from_rooted(rooted2, &other).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use checkpoint_capture::payload::{Notice, NoticeRow};
    use checkpoint_capture::CaptureOutcome;
    use checkpoint_format::{JsonObject, JsonValue};

    fn outcome(entries: Vec<JsonValue>, notices: Vec<Notice>) -> CaptureOutcome {
        CaptureOutcome {
            payload: JsonValue::Object(JsonObject::from([("entries", JsonValue::Array(entries))])),
            notices,
        }
    }

    #[test]
    fn only_a_capture_with_no_entry_and_nothing_skipped_holds_nothing() {
        assert!(capture_holds_nothing(&outcome(vec![], vec![])));
        // One entry: something to lose.
        assert!(!capture_holds_nothing(&outcome(
            vec![JsonValue::Object(JsonObject::new())],
            vec![]
        )));
        // Nothing recorded but something the walk could not claim (an
        // unreadable file, a mount point): the directory is not known empty.
        let skipped = Notice {
            code: "files/mount-point-skipped",
            level: "notice",
            total_skipped: 1,
            rows: vec![NoticeRow {
                path: "mnt".to_string(),
                kind: "mount".to_string(),
            }],
        };
        assert!(!capture_holds_nothing(&outcome(vec![], vec![skipped])));
        // A payload that is not the expected shape proves nothing.
        let odd = CaptureOutcome {
            payload: JsonValue::Null,
            notices: vec![],
        };
        assert!(!capture_holds_nothing(&odd));
        let odd = CaptureOutcome {
            payload: JsonValue::Object(JsonObject::new()),
            notices: vec![],
        };
        assert!(!capture_holds_nothing(&odd));
    }

    #[test]
    fn the_sentinel_is_never_shown_as_a_rescue() {
        assert_eq!(rescue_ref_or_none(None), None);
        assert_eq!(
            rescue_ref_or_none(Some(NOTHING_TO_RESCUE.to_string())),
            None
        );
        assert_eq!(
            rescue_ref_or_none(Some("pre-restore-1021@1a2b3c4d".to_string())),
            Some("pre-restore-1021@1a2b3c4d".to_string())
        );
        assert_eq!(
            rescue_sentence("pre-load", Some("pre-load-1021@1a2b3c4d"), "BEFORE deleting anything"),
            "rescued the pre-load tree as checkpoint pre-load-1021@1a2b3c4d BEFORE deleting anything"
        );
        assert_eq!(
            rescue_sentence("pre-load", None, "BEFORE deleting anything"),
            "nothing the restore would replace was present, so there was nothing to rescue"
        );
    }
}
