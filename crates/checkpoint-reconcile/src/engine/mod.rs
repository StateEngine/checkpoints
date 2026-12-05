//! THE ONE CONSTRUCTIVE EFFECT-APPLICATION CORE: prove's scratch
//! rehearsal and the live restore's write pass
//! publish bytes, links, and modes through THIS module — one implementation,
//! not a shared trait over two independent executors.
//!
//! # Authority wall: STRUCTURAL, by co-location
//!
//! THE ENTIRE constructive engine — application function, effect model,
//! outcomes, and BOTH authority types — lives in THIS ONE CRATE
//! (checkpoint-reconcile), whose dependency direction nothing upstream can
//! invert (checkpoint-reconcile sits below verbs/integrity/store/cli and
//! depends on none of them). The single application function
//! (`apply_effect_internal`) is `pub(crate)`: NO external crate can name
//! it, and there is no public trait to implement. Every route to mutation
//! runs through:
//!
//! - [`crate::materialize::ScratchMaterializeAuthority`] — public type
//!   whose ONLY constructors witness emptiness (publishing into a
//!   witnessed-empty directory grants nothing dangerous);
//! - [`crate::LiveTreeAuthority`] — its public surface is READ-ONLY doors
//!   only (`walk_observed`, `hash_file_observed`); acquisition mints no
//!   capability beyond observation, and every mutator + the engine door are
//!   `pub(crate)`.
//!
//! Therefore a hostile downstream crate cannot COMPILE a bypass: it can
//! mint neither authority into mutation power nor reach the engine door
//! from a bare handle. The compile-fail boundary test
//! (`tests/seal_boundary_compile_fail.rs`) proves this EVERY build by
//! compiling a hostile downstream crate against this one and requiring the
//! attacks to fail with unresolved/private-symbol errors while the
//! sanctioned facade builds.
//!
//! One deliberate second writer exists, for a different job:
//! [`crate::fresh`] builds a NEW tree in a directory it has just created
//! (`ckpt materialize`, `ws restore`'s staged tree). It never replaces or
//! deletes anything, so it needs none of this engine's rename-over, guards
//! or modes-after-the-fact; it shares the planner, the name rules and the
//! integrity law (no unverified byte is written), and its authority is
//! creation (`checkpoint_fs::FreshTree`), never a handle to an existing tree.
//!
//! Consent, rescue, durable intent, and resume sequencing remain the
//! orchestration's duty ABOVE the engine: the only public destructive
//! operations (`execute_restore` and the verb compositions above it)
//! REQUIRE the durable admitted state — a consent receipt bound to the
//! measured consequence, a mandatory rescue sink, and a durable intent
//! record written before any unlink.
//!
//! # What lives here (and nowhere else)
//!
//! - the typed desired-effect model both paths speak: [`MaterializeEffect`];
//! - the validation pipeline in its binding order: hash-shape check →
//!   bounded blob read → size-cap check → **digest revalidation BEFORE
//!   publication** → staged atomic publication (mode fchmod'd onto the
//!   staging fd BEFORE the rename where modes are observable);
//! - application primitives over the site's rooted handle:
//!   `durable_write(_with_mode)` rename-over never following a final-
//!   component link, `create_symlink` (unlink-as-the-thing-it-is), `chmod`;
//! - typed per-effect outcomes ([`EngineOutcome`]) each consumer maps onto
//!   its own reporting shapes;
//! - the process-global application counter ([`engine_effect_applications`])
//!   used ONLY as mechanical same-symbol evidence.
//!
//! # Bounded reads and digest revalidation — UNCONDITIONAL (round-5 F2)
//!
//! EVERY byte publication is capped AND re-hashed HERE, before staging — no
//! source can vouch past validation. The CAS port verifies internally too,
//! making the second pass cheap in production while refusals stay byte-exact
//! from whichever layer sees the fault first.

use checkpoint_format::{error, CheckpointError, ContentHash, JsonObject, JsonValue};
use checkpoint_fs::backend::DirHandle;
use checkpoint_fs::{ExistingGuard, PublishOptions, RootedDir, SymlinkOutcome, MODE_MASK};

/// Whether this platform observes POSIX modes (a
/// `MODE_OBSERVABLE`). THE single consolidated constant: scratch defaults
/// and the live write pass derive from this definition.
pub const MODE_OBSERVABLE: bool = !cfg!(windows);

/// Default per-blob read cap, equal to `checkpoint_cas::MAX_READ_BYTES`
/// (256 MiB). Enforced by the engine unconditionally.
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 256 * 1024 * 1024;

/// Read access to the bytes a content address names. Deliberately a PLAIN
/// data port (review F2): implementations carry NO trust flags — every
/// consumer of their bytes goes through the engine's own cap + re-hash.
pub trait BlobSource {
    fn read_blob(&self, hash: &ContentHash) -> Result<Vec<u8>, CheckpointError>;
}

impl BlobSource for &checkpoint_cas::BlobReader {
    fn read_blob(&self, hash: &ContentHash) -> Result<Vec<u8>, CheckpointError> {
        checkpoint_cas::BlobReader::read_bytes(self, hash)
    }
}

/// One constructive desired effect. The single description of what the
/// materializer should publish — conversions from BOTH planner vocabularies
/// ([`crate::plan::Effect`] and the restore manifest entries) target these
/// variants and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaterializeEffect {
    /// Write a file whose bytes live at `hash`. A missing/malformed claim is
    /// refused typed at application time (`cas/bad-hash`), never guessed at.
    PublishFile {
        path: String,
        hash: Option<String>,
        claimed_size: Option<u64>,
        claimed_mode: Option<u32>,
    },
    /// Create or replace a symlink storing `target` verbatim (A5: never
    /// resolved).
    PublishLink { path: String, target: String },
    /// Apply a masked mode to an existing path (mode repair / planned chmod).
    SetMode { path: String, mode: u32 },
}

impl MaterializeEffect {
    pub fn path(&self) -> &str {
        match self {
            Self::PublishFile { path, .. }
            | Self::PublishLink { path, .. }
            | Self::SetMode { path, .. } => path,
        }
    }

    /// Which primitive a failure came from (error-code routing aid): the
    /// LIVE driver wraps `restore/*` codes by origin while the SCRATCH
    /// driver passes errors through verbatim — exactly as each does today.
    pub fn origin(&self) -> Origin {
        match self {
            Self::PublishFile { .. } => Origin::ContentWrite,
            Self::PublishLink { .. } => Origin::LinkCreate,
            Self::SetMode { .. } => Origin::ModeSet,
        }
    }
}

/// Which stage produced a failure (driver-side wrapping aid).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Reading/validating bytes.
    BlobRead,
    ContentWrite,
    LinkCreate,
    ModeSet,
}

/// Knobs shared by both consumers.
#[derive(Debug, Clone, Copy)]
pub struct CoreOptions {
    pub max_blob_bytes: u64,
    pub mode_observable: bool,
    /// Sync each published file before the rename that publishes it (and
    /// its directory after). The live restore sets this where the platform
    /// cannot make the whole tree durable in one barrier
    /// (`checkpoint_fs::FILESYSTEM_SYNC_AVAILABLE` is false: Windows), so
    /// that `complete` is never recorded over bytes a power loss could still
    /// take (docs/HAZARDS.md H132). Default false: a scratch materialization
    /// promises nothing about power loss.
    pub content_fsync: bool,
}

impl Default for CoreOptions {
    fn default() -> Self {
        Self {
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            mode_observable: MODE_OBSERVABLE,
            content_fsync: false,
        }
    }
}

/// Typed outcome of one successful effect application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineOutcome {
    /// File published rename-over. `mode_applied` records the masked mode
    /// actually fchmod'd onto the staging file BEFORE the rename, or that no
    /// mode ran (no claim / modes unobservable) — what happened, not what
    /// was requested.
    PublishedFile {
        bytes: u64,
        sha256: String,
        expected_size: Option<u64>,
        expected_mode: Option<u32>,
        mode_applied: Option<u32>,
    },
    /// Link created/replaced; `outcome` is the fs layer's own account.
    LinkApplied {
        target: String,
        outcome: SymlinkOutcome,
    },
    /// Mode set (masked value actually applied).
    ModeApplied { masked_mode: u32 },
    /// Mode target absent at apply time (C8): reported, not failed — the
    /// question was asked after the file vanished; nothing was mutated.
    ModeAbsent { reason: &'static str },
}

/// A failed effect application. `origin` routes driver-side refusal wrapping
/// (`restore/write-failed` etc.) without the engine guessing codes.
#[derive(Debug)]
pub struct EngineFailure {
    pub path: String,
    pub origin: Origin,
    pub error: CheckpointError,
}

fn fail(path: &str, origin: Origin, error: CheckpointError) -> EngineFailure {
    EngineFailure {
        path: path.to_string(),
        origin,
        error,
    }
}

// ---------------------------------------------------------------------------
// Mechanical proof counter — same-symbol evidence, not behavior
// ---------------------------------------------------------------------------

use std::sync::atomic::{AtomicU64, Ordering};
static ENGINE_APPLICATIONS: AtomicU64 = AtomicU64::new(0);

/// Successful effect applications through [`apply_effect_internal`] in this
/// process. Test-only mechanical evidence: a proof test asserts BOTH the
/// prove rehearsal and a live destructive restore advance THIS counter, i.e.
/// both enter the same compiled engine.
#[doc(hidden)]
pub fn engine_effect_applications() -> u64 {
    ENGINE_APPLICATIONS.load(Ordering::SeqCst)
}

// ---------------------------------------------------------------------------
// The engine — ONE door, validated sites only
// ---------------------------------------------------------------------------

/// THE ONE APPLICATION FUNCTION — crate-internal by design (see module
/// docs): no external crate can name it, so no unattested handle reaches it.
/// The two sanctioned callers are the authorities of this crate, which call
/// it with their OWN witnessed handles and prefixes.
pub(crate) fn apply_effect_internal<D: DirHandle, S: ?Sized + BlobSource>(
    root: &RootedDir<D>,
    prefix: &str,
    source: &S,
    options: &CoreOptions,
    effect: &MaterializeEffect,
) -> Result<EngineOutcome, EngineFailure> {
    apply_effect_guarded(root, prefix, source, options, effect, None, None)
}

pub(crate) enum DestinationCheckPoint<'a, D> {
    BeforeEffect,
    Staging(&'a D, &'a str, checkpoint_fs::WriteStagingPhase),
}

pub(crate) type DestinationCheck<'a, D> =
    &'a mut dyn FnMut(DestinationCheckPoint<'_, D>) -> Result<(), CheckpointError>;

/// [`apply_effect_internal`] with a GUARD on whatever the effect would
/// replace: a file or link effect shows `guard` the entry at the path, opened
/// if it is a regular file, immediately before the rename or unlink that
/// replaces it, and does nothing to it if the guard refuses (the live
/// restore's rescue check, `execute/rescue_check.rs`). The scratch rehearsal
/// passes none: its destination is a fresh directory it made itself.
/// The optional destination check runs before the filesystem effect and
/// around staging for a guarded file replacement.
pub(crate) fn apply_effect_guarded<D: DirHandle, S: ?Sized + BlobSource>(
    root: &RootedDir<D>,
    prefix: &str,
    source: &S,
    options: &CoreOptions,
    effect: &MaterializeEffect,
    guard: Option<ExistingGuard<'_>>,
    mut destination_check: Option<DestinationCheck<'_, D>>,
) -> Result<EngineOutcome, EngineFailure> {
    let full = |rel: &str| -> String {
        if prefix.is_empty() {
            rel.to_string()
        } else {
            format!("{prefix}/{rel}")
        }
    };
    let mut check_destination = || match destination_check {
        Some(ref mut check) => check(DestinationCheckPoint::BeforeEffect)
            .map_err(|error| fail(effect.path(), effect.origin(), error)),
        None => Ok(()),
    };
    match effect {
        MaterializeEffect::SetMode { path, mode } => {
            // PAUSE WINDOW: inputs observed, no fs mutation yet.
            checkpoint_format::seam::pause_point("materialize:pre-mode-set");
            check_destination()?;
            // No-follow end to end; the fs layer masks with MODE_MASK.
            // Ok(None) = absent at apply time (C8): reported, not failed.
            match root.chmod(&full(path), *mode) {
                Ok(Some(())) => {
                    ENGINE_APPLICATIONS.fetch_add(1, Ordering::SeqCst);
                    Ok(EngineOutcome::ModeApplied {
                        masked_mode: mode & MODE_MASK,
                    })
                }
                Ok(None) => {
                    ENGINE_APPLICATIONS.fetch_add(1, Ordering::SeqCst);
                    Ok(EngineOutcome::ModeAbsent {
                        reason: "absent at materialize time",
                    })
                }
                Err(error) => Err(fail(path, Origin::ModeSet, error)),
            }
        }
        MaterializeEffect::PublishLink {
            path,
            target: link_target,
        } => {
            // PAUSE WINDOW: observed, unmutated — hostile state planted here
            // meets create_symlink's own guard rails on release.
            checkpoint_format::seam::pause_point("materialize:pre-link-publish");
            check_destination()?;
            // rm force + symlink(target, resolved) as ONE typed fs call: the
            // layer unlinks an existing file/link/special AS THE THING IT IS,
            // refuses a directory typed, stores the target verbatim, never
            // creates parents. The driver creates them first: the scratch
            // link pass creates the link's own parent chain, and live
            // restore's post-consent creation already ran.
            let linked = match guard {
                Some(guard) => root.create_symlink_replacing(&full(path), link_target, guard),
                None => root.create_symlink(&full(path), link_target),
            };
            match linked {
                Ok(outcome) => {
                    ENGINE_APPLICATIONS.fetch_add(1, Ordering::SeqCst);
                    Ok(EngineOutcome::LinkApplied {
                        target: link_target.clone(),
                        outcome,
                    })
                }
                Err(error) => Err(fail(path, Origin::LinkCreate, error)),
            }
        }
        MaterializeEffect::PublishFile {
            path,
            hash,
            claimed_size,
            claimed_mode,
        } => {
            // A file effect without a well-formed hash can never be written;
            // the failure would otherwise surface when `cas.read` is handed
            // `undefined`. Exact spelling is pinned.
            let Some(hash) = hash else {
                return Err(fail(
                    path,
                    Origin::BlobRead,
                    error::refusal(
                        "cas/bad-hash",
                        "not a sha256 hex address: undefined",
                        JsonObject::from([("path", JsonValue::Str(path.clone()))]),
                    ),
                ));
            };
            let hash = ContentHash::new(hash).map_err(|mut e| {
                e.detail.set("path", JsonValue::Str(path.clone()));
                fail(path, Origin::BlobRead, e)
            })?;

            let bytes = source
                .read_blob(&hash)
                .map_err(|e| fail(path, Origin::BlobRead, e))?;
            // SIZE CAP — UNCONDITIONAL (review F2): no source can vouch past
            // the materialization read ceiling.
            if bytes.len() as u64 > options.max_blob_bytes {
                return Err(fail(
                    path,
                    Origin::BlobRead,
                    error::refusal(
                        "reconcile/blob-too-large",
                        "blob exceeds the materialization read cap",
                        JsonObject::from([
                            ("hash", JsonValue::Str(hash.as_str().to_string())),
                            ("size", JsonValue::Int(bytes.len() as i64)),
                            ("limit", JsonValue::Int(options.max_blob_bytes as i64)),
                        ]),
                    ),
                ));
            }
            // DIGEST REVALIDATION BEFORE PUBLICATION — UNCONDITIONAL (review
            // F2): re-hash the bytes against their content address and refuse
            // before a single byte is staged, no matter how trustworthy the
            // port claims to be.
            let actual = checkpoint_format::sha256_hex(&bytes);
            if actual != hash.as_str() {
                return Err(fail(
                    path,
                    Origin::BlobRead,
                    error::integrity_error(
                        "cas/corrupt-object",
                        "object bytes do not hash to their content address",
                        JsonObject::from([
                            ("hash", JsonValue::Str(hash.as_str().to_string())),
                            ("actual", JsonValue::Str(actual)),
                            ("quarantined", JsonValue::Null),
                        ]),
                    ),
                ));
            }

            // PAUSE WINDOW: bytes bounded-validated AND re-hashed, destination
            // untouched — the classic observation-to-effect window.
            checkpoint_format::seam::pause_point("materialize:before-file-publish");
            // A FRESH FILE IS BORN WITH THE UMASK'S MODE, NOT THE CHECKPOINT'S:
            // when the manifest claims a mode and this platform observes
            // modes, the mode is fchmod'd onto the STAGING fd BEFORE the
            // publish rename (no post-rename chmod window), skipped entirely
            // where modes are unobservable. Outcomes report what happened.
            let mode_applied = match (claimed_mode, options.mode_observable) {
                (Some(mode), true) => Some(*mode),
                _ => None,
            };
            // Atomic only, unless the caller cannot make the tree durable in
            // one barrier afterwards (`content_fsync`, H132).
            let publish = if options.content_fsync {
                PublishOptions::DURABLE
            } else {
                PublishOptions::ATOMIC_ONLY
            };
            check_destination()?;
            let written = match (guard, destination_check) {
                (Some(guard), Some(check)) => root.durable_write_replacing_with_staging_check(
                    &full(path),
                    &bytes,
                    mode_applied,
                    publish,
                    guard,
                    &mut |dir, staging, phase| {
                        check(DestinationCheckPoint::Staging(dir, staging, phase))
                    },
                ),
                // The live restore: the last look at what is replaced.
                (Some(guard), None) => {
                    root.durable_write_replacing(&full(path), &bytes, mode_applied, publish, guard)
                }
                (None, _) => match mode_applied {
                    Some(mode) => root.durable_write_with_mode(&full(path), &bytes, mode, publish),
                    None => root.durable_write(&full(path), &bytes, publish),
                },
            };
            written.map_err(|e| fail(path, Origin::ContentWrite, e))?;
            let published = mode_applied.map(|mode| mode & MODE_MASK);
            ENGINE_APPLICATIONS.fetch_add(1, Ordering::SeqCst);
            Ok(EngineOutcome::PublishedFile {
                bytes: bytes.len() as u64,
                sha256: hash.as_str().to_string(),
                expected_size: *claimed_size,
                expected_mode: *claimed_mode,
                mode_applied: published,
            })
        }
    }
}

mod scheduling;
pub use scheduling::{default_write_threads, parallel_map};
pub(crate) use scheduling::{run_pool, seams_armed};
