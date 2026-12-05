//! THE DESTRUCTIVE RESTORE.
//!
//! Laws carried from the oracle, each load-bearing:
//! - RESCUE IS REQUIRED and there is no flag beside it.
//! - The durable intent is written BEFORE anything is unlinked, and again
//!   at every phase boundary — a kill anywhere leaves a record naming the
//!   phase it never got past and the rescue that recovers it.
//! - Every delete and write is RE-CHECKED one syscall away, never trusted
//!   from the description moment (the dry-run-then-confirm gap IS that
//!   window). R-G4-1: handle refusals supersede classification.
//! - A link is unlinked AS A LINK; a manifest link is rewritten as a link;
//!   content lands through staged-write + rename that never follows a
//!   final-component link (`durable_write` through the authority).
//! - Husks go LAST: `rmdir` is asked its question about the FINAL tree,
//!   and its inability to remove a non-empty directory IS the guard.

mod admission;
mod apfs;
mod delete_pass;
mod husk_finalize;
mod preflight;
mod rescue_check;
mod rescue_intent;
mod verify;
mod write_pass;

pub use husk_finalize::tree_durability_barriers;

#[cfg(test)]
mod durability_tests;
#[cfg(all(test, unix))]
mod preview_tests;
pub use rescue_check::hash_open_file;

use std::{collections::HashSet, path::PathBuf};

use checkpoint_cas::BlobReader;
use checkpoint_format::error::refusal;
use checkpoint_format::{CheckpointError, JsonObject, JsonValue};

use crate::announce::{
    assess_delete_set, render_announcement, Announcement, CapturedPaths, DeleteThresholds,
    ManifestEntry,
};
use crate::describe::{
    apply_emptied_report, derive_emptied_directories, describe_delete_set, describe_write_set,
    inspect_intent_at, inspect_intent_no_follow, record_intent_at, RestoreIntent, RestoreTarget,
};
use crate::RescueSink;

/// Everything a destructive restore acts on. Assembled by composition above
/// the planning surfaces; `prove` will feed the SAME core.
#[derive(Clone)]
pub struct RestorePlan {
    pub delete_paths: Vec<String>,
    /// THE SOURCE WITNESS: the checkpoint tip being
    /// restored from. Part of the plan identity — a moved tip stales every
    /// outstanding token.
    pub source_tip: Option<String>,
    pub entries: Vec<ManifestEntry>,
    /// Real-resolved store root (boundary `"checkpoint-store"`), if any.
    pub store_root_real: Option<PathBuf>,
    pub floor_paths: Vec<PathBuf>,
    /// Plan-known boundary facts (distinct from runtime discoveries).
    pub protected_by_boundary: Vec<(String, String)>,
    pub inert_by_boundary: Vec<(String, String)>,
    /// THE DIFFERENT-ROOT FACT: planned acceptance of
    /// restoring outside the captured root. Part of consent identity and
    /// copied into every announcement — the loudest renderer line must be
    /// bound by the receipt like everything else.
    pub root_override: Option<RootOverrideEvidence>,
}

/// Typed expected/actual root identities for an accepted override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootOverrideEvidence {
    pub expected_root_id: String,
    pub actual_root_id: String,
}

impl RestorePlan {
    fn skipped_writes(&self) -> HashSet<&str> {
        crate::describe::skipped_write_paths(&self.protected_by_boundary, &self.inert_by_boundary)
    }

    /// THE STABLE PLAN IDENTITY: a canonical digest
    /// over the root witness, the exact planned effects, AND every
    /// effect-bearing boundary policy — store/floor boundaries and plan-
    /// known protected/inert rows decide what executes, so they are part
    /// of the identity. Confirmation binds to THIS.
    pub fn digest(&self, root_id: &str) -> Result<String, CheckpointError> {
        let int = |v: u64| -> Result<JsonValue, CheckpointError> {
            i64::try_from(v).map(JsonValue::Int).map_err(|_| {
                refusal(
                    "restore/plan-out-of-range",
                    format!("plan size {v} exceeds the safe integer range"),
                    JsonObject::new(),
                )
            })
        };
        use checkpoint_format::JsonObject;
        let mut writes: Vec<JsonValue> = Vec::new();
        for e in &self.entries {
            match e {
                ManifestEntry::File {
                    path,
                    digest,
                    size,
                    mode,
                } => writes.push(JsonValue::Object(JsonObject::from([
                    ("kind", JsonValue::from("file")),
                    ("path", JsonValue::from(path.as_str())),
                    ("digest", JsonValue::from(digest.as_str())),
                    ("size", int(*size)?),
                    (
                        "mode",
                        mode.map(|m| JsonValue::Int(i64::from(m)))
                            .unwrap_or(JsonValue::Null),
                    ),
                ]))),
                ManifestEntry::Link { path, target } => {
                    writes.push(JsonValue::Object(JsonObject::from([
                        ("kind", JsonValue::from("link")),
                        ("path", JsonValue::from(path.as_str())),
                        ("target", JsonValue::from(target.as_str())),
                    ])));
                }
            }
        }
        let mut deletes: Vec<&String> = self.delete_paths.iter().collect();
        deletes.sort();
        // EFFECT-BEARING POLICY IS IDENTITY TOO: removing an
        // inert row or moving a floor must stale every outstanding token.
        let opt_path = |p: &Option<PathBuf>| {
            p.as_deref()
                .map(|p| JsonValue::from(p.to_string_lossy().to_string()))
                .unwrap_or(JsonValue::Null)
        };
        let pairs = |rows: &[(String, String)]| {
            let mut v: Vec<(String, String)> = rows.to_vec();
            v.sort();
            JsonValue::Array(
                v.into_iter()
                    .map(|(a, b)| {
                        JsonValue::Object(JsonObject::from([
                            ("path", JsonValue::from(a.as_str())),
                            ("why", JsonValue::from(b.as_str())),
                        ]))
                    })
                    .collect(),
            )
        };
        let floors: Vec<String> = self
            .floor_paths
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect();
        let value = JsonValue::Object(JsonObject::from([
            ("root_id", JsonValue::from(root_id)),
            ("source_tip", opt_path_src(&self.source_tip)),
            (
                "deletes",
                JsonValue::Array(
                    deletes
                        .into_iter()
                        .map(|d| JsonValue::from(d.as_str()))
                        .collect(),
                ),
            ),
            ("writes", JsonValue::Array(writes)),
            ("store_root", opt_path(&self.store_root_real)),
            (
                "floor_paths",
                JsonValue::Array(floors.iter().map(|f| JsonValue::from(f.as_str())).collect()),
            ),
            ("protected_by_boundary", pairs(&self.protected_by_boundary)),
            ("inert_by_boundary", pairs(&self.inert_by_boundary)),
            (
                "root_override",
                match &self.root_override {
                    None => JsonValue::Null,
                    Some(ro) => JsonValue::Object(JsonObject::from([
                        ("expected", JsonValue::from(ro.expected_root_id.as_str())),
                        ("actual", JsonValue::from(ro.actual_root_id.as_str())),
                    ])),
                },
            ),
        ]));
        let bytes = checkpoint_format::canonical_bytes(&value)?;
        Ok(checkpoint_format::sha256_hex(&bytes))
    }

    /// The MEASURED CONSEQUENCE identity: a LOSSLESS canonical projection
    /// of the complete typed Announcement + Assessment. Canonical
    /// serialization for CheckpointError = {code, message, detail} with the
    /// detail canonicalized; every collection is order-normalized; no
    /// safety-relevant row or field is omitted.
    pub fn consequence_digest(
        announcement: &Announcement,
        assessment: &crate::announce::Assessment,
    ) -> Result<String, CheckpointError> {
        // ONE TRUE SERIALIZATION: the receipt
        // is EXACTLY the shared canonical objects — no second projection
        // exists to drift. Policy/witness identity is bound separately by
        // plan_digest and root_identity on the token.
        let announcement_canonical = crate::consequence_json::announcement_json(announcement)?;
        let assessment_canonical = crate::consequence_json::assessment_json(assessment)?;
        Ok(checkpoint_format::sha256_hex(
            &checkpoint_format::canonical_bytes(&JsonValue::Object(JsonObject::from([
                ("announcement", announcement_canonical),
                ("assessment", assessment_canonical),
            ])))?,
        ))
    }
}

fn opt_path_src(v: &Option<String>) -> JsonValue {
    v.as_deref().map(JsonValue::from).unwrap_or(JsonValue::Null)
}

/// A TYPED CONFIRMATION RECEIPT: bound to the exact
/// plan identity and root witness. A plain boolean authorizes whatever is
/// recomputed later; this token refuses stale plans by construction.
/// Constructed only through [`confirm_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentToken {
    pub(crate) plan_digest: String,
    pub(crate) root_identity: String,
    pub(crate) consequence_digest: String,
    pub(crate) confirmed_unusual: bool,
}

/// Mint a confirmation receipt for THIS OBSERVED CONSEQUENCE against THIS
/// live authority: the announcement and assessment
/// are DERIVED HERE and their digest is bound into the token. A receipt is
/// for what was measured, never for whatever gets recomputed later.
pub fn confirm_plan(
    authority: &crate::LiveTreeAuthority,
    plan: &RestorePlan,
    captured_paths: Option<&CapturedPaths>,
    thresholds: DeleteThresholds,
    accept_unusual: bool,
) -> Result<ConsentToken, CheckpointError> {
    let root_id = authority.identity_summary();
    let plan_digest = plan.digest(&root_id)?;
    let (announcement, _) = build_announcement(authority, plan, &plan.skipped_writes())?;
    let assessment = assess_delete_set(&announcement, captured_paths, thresholds);
    // THE CEREMONY'S DOOR: an unusual or unanswerable set refuses right
    // here unless the explicit second confirmation was given.
    if (assessment.unusual || assessment.cannot_tell) && !accept_unusual {
        return Err(refuse(
            if assessment.cannot_tell {
                "restore/cannot-assess-delete-set"
            } else {
                "restore/unusual-delete-set"
            },
            "refusing to confirm without a second confirmation: this delete set is unusual or cannot be assessed",
            JsonObject::from([(
                "recover",
                JsonValue::from(
                    "look at what it would delete with --dry-run; if that is what you want, run it \
                     again with --confirm-unusual (beside --yes)",
                ),
            )]),
        ));
    }
    Ok(ConsentToken {
        plan_digest,
        root_identity: root_id,
        consequence_digest: RestorePlan::consequence_digest(&announcement, &assessment)?,
        confirmed_unusual: accept_unusual,
    })
}

/// Executor inputs beyond the plan.
pub struct ExecuteArgs<'a> {
    /// The store's `restore/` directory, by path: what the advice and the
    /// refusals name.
    pub control_dir: PathBuf,
    /// THE HELD `restore/` (docs/HAZARDS.md R19): the directory the caller's
    /// restore guard was taken in. Given, the executor reads the record for
    /// admission and writes every phase of it (the intent, each pass, the
    /// barrier-pending record and `complete`) through this handle and never
    /// opens `control_dir`: a `restore/` renamed or replaced by a link while
    /// the restore runs cannot move the record out of the directory the lock
    /// stands in. Every destructive run of a verb passes it. `None`: a dry
    /// run (the verbs' previews, which hold no guard) looks the record up
    /// with `control_dir`'s last component opened no-follow, read rights
    /// only (`inspect_intent_no_follow`), so a link there is refused; a
    /// destructive run without one (tests that hold no guard) opens
    /// `control_dir` once, at the start, and uses that one handle throughout.
    pub control: Option<&'a checkpoint_fs::PlatformRootedDir>,
    /// There is no `resume`: an interrupted record is superseded by a fresh
    /// run with its own rescue (`RestoreContext::supersede`), never resumed
    /// on an earlier process's rescue (docs/HAZARDS.md H133).
    pub dry_run: bool,
}

#[derive(Debug)]
pub struct ExecuteOutcome {
    pub announcement: Announcement,
    pub lines: Vec<String>,
    pub deleted: Vec<String>,
    pub skipped: Vec<String>,
    pub written: Vec<String>,
    pub verified: Vec<String>,
    pub mode_repaired: Vec<String>,
    /// THREE MODE NUMBERS, NOT ONE: a path the platform
    /// could not ask about is NEVER reported as verified.
    pub mode_unclaimed: Vec<String>,
    pub mode_unenforceable: Vec<String>,
    pub removed_dirs: Vec<String>,
    pub kept_dirs: Vec<(String, String)>,
    pub rescue_ref: Option<String>,
    /// The rescue HEAD's name (discoverable identity): a caller can name
    /// it back to the store without scanning every head.
    pub rescue_head: Option<String>,
}

pub(crate) fn refuse(
    code: &'static str,
    message: impl Into<String>,
    detail: JsonObject,
) -> CheckpointError {
    refusal(code, message, detail)
}

/// Registration law: names live in checkpoint-store's CRASH_POINTS; firing
/// requires both env arms, then abort()s like SIGKILL.
pub(crate) fn crash_point(name: &str) {
    checkpoint_format::seam::crash_point(name);
}

/// ECMAScript `new Date(epoch_ms).toISOString()` — Hinnant civil-from-days, byte
/// identical to checkpoint_store's `iso_ms_utc` (which cannot be imported:
/// the wall requires reconcile to sit BELOW the {store,integrity} knot).
pub(crate) fn reconcile_now_iso(epoch_ms: i64) -> String {
    checkpoint_format::iso_ms_utc(epoch_ms)
}

pub(crate) fn now_iso() -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default();
    reconcile_now_iso(ms)
}

/// THE SHARED RUN SITE: the per-run data every destructive phase reads.
/// Phases take `(&Site, &mut RestoreIntent, ...)` with ONLY the extras
/// they need — no argument lists grow with the protocol.
///
/// THE ADMITTED GATE (rounds 5–8; superseded round 9 by co-location):
/// publication effects flow through `crate::LiveTreeAuthority::publish_effect`,
/// which is pub(crate) in THIS crate — the only live mutation route that
/// exists, reachable exclusively by this executor's phases after the durable
/// intent exists on disk. No raw-handle publication path exists anywhere.
pub(crate) struct Site<'a> {
    pub(crate) authority: &'a crate::LiveTreeAuthority,
    pub(crate) rooted: &'a checkpoint_fs::PlatformRootedDir,
    pub(crate) plan: &'a RestorePlan,
    skipped_writes: &'a HashSet<&'a str>,
    apfs: Option<&'a apfs::Bindings>,
    /// The held `restore/` every record of this run is written through.
    pub(crate) control: &'a checkpoint_fs::PlatformRootedDir,
    pub(crate) root_real: std::path::PathBuf,
    /// What the rescue holds, path by path: a file is deleted or replaced only
    /// if its bytes are the ones recorded here (`rescue_check.rs`). `None`
    /// only until the rescue is taken; the delete and write passes refuse
    /// without it rather than act unchecked (H133).
    pub(crate) rescued: Option<&'a crate::RescueDigests>,
    /// How the person finishes or undoes this restore, for the refusal that
    /// stops it at a file that changed after the rescue.
    pub(crate) resolve_with: String,
    /// Write every file entry from the checkpoint, even one whose bytes read
    /// as correct: set when this run finishes a restore whose durability
    /// barrier failed (`Lineage::durability_unconfirmed`, H132).
    pub(crate) rewrite_files: bool,
}

impl Site<'_> {
    fn effect_paths(&self) -> apfs::EffectPaths<'_> {
        apfs::EffectPaths::new(self.rooted, self.apfs)
    }
}

/// What a run knows beyond its plan: what it is FOR, and which interrupted
/// restore (if any) it replaces. The default is an ordinary run that records
/// no target and stands behind no interrupted record.
#[derive(Debug, Clone, Default)]
pub struct RestoreContext {
    /// Recorded in the durable intent of a first run, so that `--continue` and
    /// `--abort` can later say where to. Ignored when `supersede` is set (the
    /// superseded record's own target carries on).
    pub target: Option<RestoreTarget>,
    /// THE EXACT RECORD this run replaces (`--continue` / `--abort`): the one
    /// the caller read, showed the person and checked. The run is otherwise
    /// FRESH: it re-measures the tree as it is now, probes the files, asks for
    /// consent against what it measured and takes its own rescue before
    /// anything changes. It does not replay the old plan, and the old record is
    /// replaced only once the new rescue exists. See `docs/HAZARDS.md` R1.
    pub supersede: Option<RestoreIntent>,
}

/// Perform the destructive restore (an ordinary run: see [`RestoreContext`]).
///
/// The eight-parameter signature is the PUBLIC API (pinned by every
/// caller); the allow applies to this
/// entry point only — every INTERNAL phase function takes a Site or a
/// typed outcome struct.
#[allow(clippy::too_many_arguments)]
pub fn execute_restore<S: RescueSink>(
    authority: &crate::LiveTreeAuthority,
    plan: &RestorePlan,
    args: &ExecuteArgs<'_>,
    confirmation: Option<&ConsentToken>,
    rescue: Option<&S>,
    blobs: Option<&BlobReader>,
    captured_paths: Option<&CapturedPaths>,
    thresholds: DeleteThresholds,
) -> Result<ExecuteOutcome, CheckpointError> {
    execute_restore_with(
        authority,
        plan,
        args,
        confirmation,
        rescue,
        blobs,
        captured_paths,
        thresholds,
        &RestoreContext::default(),
    )
}

/// [`execute_restore`] with a [`RestoreContext`].
#[allow(clippy::too_many_arguments)]
pub fn execute_restore_with<S: RescueSink>(
    authority: &crate::LiveTreeAuthority,
    plan: &RestorePlan,
    args: &ExecuteArgs<'_>,
    confirmation: Option<&ConsentToken>,
    rescue: Option<&S>,
    blobs: Option<&BlobReader>,
    captured_paths: Option<&CapturedPaths>,
    thresholds: DeleteThresholds,
    ctx: &RestoreContext,
) -> Result<ExecuteOutcome, CheckpointError> {
    // THE ORCHESTRATOR IS A SEQUENCER: every phase body
    // lives in a typed `phase_*` function in a sibling module, moved
    // verbatim — the order of effects, refusals, intent states, consent
    // digests, rescue identity, and crash seams is unchanged.

    // ---- 0. DRY RUN: what is about to happen, WITHOUT it happening.
    if args.dry_run {
        // A rehearsal must not promise what the real run will refuse: an
        // interrupted earlier restore blocks both, and the dry run says so
        // (with the same steps) instead of printing a plan nobody can run.
        // Given no held `restore/` (the verbs' previews hold no guard), the
        // record is looked up WITHOUT FOLLOWING `control_dir`'s last
        // component: a link put at `<store>/restore` after the guard probe is
        // refused, never followed to a record somewhere else (R19).
        let existing = match args.control {
            Some(control) => inspect_intent_at(control),
            None => inspect_intent_no_follow(&args.control_dir),
        }
        .map_err(|e| {
            refusal(
                "restore/intent-inspect-failed",
                e.to_string(),
                JsonObject::new(),
            )
        })?;
        // The rehearsal of `--continue`/`--abort` stands where the real run
        // would: behind the exact record it would replace.
        admission::admit(&existing, ctx.supersede.as_ref(), &args.control_dir)?;
        return phase_dry_run(authority, plan, captured_paths, thresholds);
    }

    preflight_guard(args, rescue)?;

    // THE CONTROL DIRECTORY, HELD ONCE: admission reads the record through
    // it and every phase below writes the record through it (R19).
    let opened;
    let control = match args.control {
        Some(control) => Some(control),
        // Keep a direct library caller's unopened control directory
        // untouched if APFS preflight refuses the plan.
        None if authority.apfs_names().is_some() => None,
        None => {
            opened = open_control_dir(&args.control_dir)?;
            Some(&opened)
        }
    };
    checkpoint_format::seam::pause_point("restore:guard-held-before-admission");
    let existing = match control {
        Some(control) => inspect_intent_at(control),
        None => inspect_intent_no_follow(&args.control_dir),
    }
    .map_err(|e| {
        refusal(
            "restore/intent-inspect-failed",
            e.to_string(),
            JsonObject::new(),
        )
    })?;
    // ---- 1. ADMISSION: a fresh run, or one superseding the exact record the
    // caller read. Its consent is judged after measurement, exactly where the
    // ceremony always fired.
    admission::admit(&existing, ctx.supersede.as_ref(), &args.control_dir)?;

    // ---- 0b. ANNOUNCEMENT + ASSESSMENT, from the SAME derivation the
    // dry-run uses — computed BEFORE any consent comparison, so the token
    // is judged against what is about to happen, not what once was.
    let skipped_writes = plan.skipped_writes();
    let (announcement, apfs) = build_announcement(authority, plan, &skipped_writes)?;
    let assessment = assess_delete_set(&announcement, captured_paths, thresholds);

    // ---- 0c. PREFLIGHT: files the OS will refuse to delete or replace are
    // found NOW, before consent, rescue or any change.
    preflight::refuse_if_blocked(authority, &announcement)?;

    // ---- 1d. CONSENT: verification hands back the VERIFIED receipt, so no
    // phase below ever re-checks for a missing token.
    let verified =
        admission::verify_consent(authority, plan, confirmation, &announcement, &assessment)?;

    let opened_after_preflight;
    let control = match control {
        Some(control) => control,
        None => {
            opened_after_preflight = open_control_dir(&args.control_dir)?;
            let existing = inspect_intent_at(&opened_after_preflight).map_err(|e| {
                refusal(
                    "restore/intent-inspect-failed",
                    e.to_string(),
                    JsonObject::new(),
                )
            })?;
            admission::admit(&existing, ctx.supersede.as_ref(), &args.control_dir)?;
            &opened_after_preflight
        }
    };
    let verb = ctx
        .supersede
        .as_ref()
        .and_then(|prior| prior.lineage.as_ref().map(|l| l.target.verb.as_str()))
        .or(ctx.target.as_ref().map(|t| t.verb.as_str()));
    let site = Site {
        authority,
        rooted: authority.rooted(),
        plan,
        skipped_writes: &skipped_writes,
        apfs: apfs.as_ref(),
        control,
        root_real: authority.root_real().to_path_buf(),
        rescued: None,
        // A pass after a failed durability barrier rewrites every file
        // (H132): bytes that read correctly may be cache, not disk.
        rewrite_files: ctx
            .supersede
            .as_ref()
            .and_then(|prior| prior.lineage.as_ref())
            .is_some_and(|lineage| lineage.durability_unconfirmed),
        resolve_with: match verb {
            Some(verb) => format!("`ckpt {verb} --continue` (or `--abort`)"),
            None => "`--continue` (or `--abort`) of the same command".to_string(),
        },
    };

    // ---- 2. RESCUE FIRST. Nothing below this line may run before it.
    let witnessed = rescue_intent::phase_rescue(&site, rescue)?;
    // From here on a file is deleted or replaced only if it is what that
    // rescue holds.
    let site = Site {
        rescued: Some(&witnessed.digests),
        ..site
    };

    // EVERYTHING FROM HERE ON HAS A RESCUE BEHIND IT: a failure says so, naming
    // the head, so the person is never left to find the safety net by hand.
    let superseding = ctx.supersede.is_some();
    let after_rescue = || -> Result<ExecuteOutcome, CheckpointError> {
        // The rescue can take long enough for a program to open a file. Ask again
        // BEFORE the intent is recorded: a refusal here leaves a spare rescue head
        // and no interrupted restore (nothing was changed, and nothing blocks).
        checkpoint_format::seam::pause_point("restore:rescued-before-intent");
        if apfs::Bindings::probe(authority, plan, &skipped_writes)? != apfs {
            return Err(crate::apfs::unproven(
                "restore targets changed during rescue",
            ));
        }
        preflight::refuse_if_blocked(authority, &announcement)?;
        if let Some(bindings) = site.apfs {
            for path in bindings.required_rescue_paths() {
                if witnessed.digests.get(path).is_none() {
                    return Err(refuse(
                        "restore/changed-after-rescue",
                        format!(
                            "the rescue did not capture {path:?}, so the restore cannot change it"
                        ),
                        JsonObject::from([("path", JsonValue::from(path))]),
                    ));
                }
            }
        }

        // ---- 3. DURABLE INTENT: minted fresh, bound to this receipt.
        let mut intent = rescue_intent::mint_intent(
            &verified,
            &site,
            &witnessed,
            &announcement,
            &assessment,
            ctx,
        )?;

        // THE INTENT EXISTS AND NAMES THE RESCUE, AND STILL NOTHING IS UNLINKED.
        record_intent_at(site.control, &intent)?;
        crash_point("restore:rescued-nothing-deleted");

        // ---- 4. DELETE PASS
        let deletes = delete_pass::phase_delete_pass(&site, &mut intent, &witnessed.ref_)?;

        // ---- 5. WRITE PASS (every effect through site.authority.publish_effect
        // — the crate-private door; round-8 co-location makes that unforgeable)
        let writes = write_pass::phase_write_pass(&site, &mut intent, blobs)?;

        // ---- 6. THE HUSKS: after writes, never before.
        crash_point("restore:writes-done-husks-pending");
        // THE HUSK LIST IS ASKED OF THE PLAN, NOT THE MEASUREMENT: a run that
        // finishes an interrupted one may find its delete targets ALREADY GONE,
        // so the measured announcement names no delete rows and could never
        // re-derive the remaining husks — an interrupted husk pass would leak
        // empty directories forever. The derivation's own guards (surviving
        // manifest entries, unreadable directories, boundaries) are unchanged.
        let doomed = listed_deletes(site.apfs, &plan.delete_paths);
        let (emptied_for_husks, _kept_derive) =
            crate::describe::derive_emptied_directories(authority, &doomed, &plan.entries)
                .map_err(|e| {
                    refusal(
                        "restore/emptied-derive-failed",
                        e.to_string(),
                        JsonObject::new(),
                    )
                })?;
        let husks = husk_finalize::phase_husk_pass(&site, &emptied_for_husks)?;
        crash_point("restore:husks-done-complete-pending");

        // ---- 6b. A RESTORE THAT REPLACES AN INTERRUPTED ONE RELEASES THE RECORD
        // ONLY AFTER THE TREE HAS BEEN LOOKED AT AGAIN AND AGREES WITH THE PLAN.
        if ctx.supersede.is_some() {
            checkpoint_format::seam::pause_point("restore:written-before-verify");
            verify::verify_outcome(&site)?;
        }

        // ---- 7. DONE, once what was written is durable (H132).
        let written_paths: Vec<String> = plan
            .entries
            .iter()
            .map(|entry| entry.path().to_string())
            .collect();
        husk_finalize::finalize_intent(site.control, &mut intent, || {
            husk_finalize::make_tree_durable(site.rooted, &written_paths)
        })?;

        let lines = render_announcement(&announcement, &assessment);
        Ok(ExecuteOutcome {
            announcement,
            lines,
            deleted: deletes.deleted,
            skipped: deletes.skipped,
            written: writes.written,
            verified: writes.verified,
            mode_repaired: writes.mode_repaired,
            mode_unclaimed: writes.mode_unclaimed,
            mode_unenforceable: writes.mode_unenforceable,
            removed_dirs: husks.removed_dirs,
            kept_dirs: husks.kept_dirs,
            rescue_ref: Some(witnessed.ref_.clone()),
            rescue_head: witnessed.head.clone().filter(|h| !h.is_empty()),
        })
    };
    after_rescue().map_err(|error| name_the_rescue(error, &witnessed, superseding))
}

/// Say, on a failure that came after the rescue was taken, where the rescue is.
/// The message gains one sentence and the detail gains `rescue_ref` and
/// `rescue_head`; nothing else about the error changes. A directory that held
/// nothing has no rescue, and says nothing.
fn name_the_rescue(
    mut error: CheckpointError,
    witnessed: &admission::WitnessedRescue,
    superseding: bool,
) -> CheckpointError {
    if witnessed.ref_ == crate::NOTHING_TO_RESCUE || witnessed.ref_.is_empty() {
        return error;
    }
    let head = witnessed.head.as_deref().filter(|h| !h.is_empty());
    let saved = match head {
        Some(head) => format!("head \"{head}\" (checkpoint {})", witnessed.ref_),
        None => format!("checkpoint {}", witnessed.ref_),
    };
    let kept = if superseding {
        " It is kept, and listed in the interrupted-restore record, so `--abort` still goes back \
         to the tree before the first restore."
    } else {
        ""
    };
    // The error's own sentence may or may not end with a full stop.
    let said = error.message.trim_end();
    let stop = if said.ends_with(['.', '!', '?']) {
        ""
    } else {
        "."
    };
    error.message = format!(
        "{said}{stop} This attempt had already saved the tree as it was just before it began on {saved}.{kept}"
    );
    error
        .detail
        .set("rescue_ref", JsonValue::from(witnessed.ref_.as_str()));
    if let Some(head) = head {
        error.detail.set("rescue_head", JsonValue::from(head));
    }
    error
}

/// Phase 0 — the rehearsal. Touches nothing; returns before any
/// requirement only a destructive run has (no rescue, no control dir).
fn phase_dry_run(
    authority: &crate::LiveTreeAuthority,
    plan: &RestorePlan,
    captured_paths: Option<&CapturedPaths>,
    thresholds: DeleteThresholds,
) -> Result<ExecuteOutcome, CheckpointError> {
    // ---- 0. DRY RUN: what is about to happen, WITHOUT it happening.
    // Returns before any requirement only a destructive run has — no
    // rescue, no control dir. It touches nothing. (The caller checked
    // args.dry_run.)
    let (announcement, _) = build_announcement(authority, plan, &plan.skipped_writes())?;
    // The rehearsal refuses what the real run would: a plan nobody can run is
    // not printed as if it could be.
    preflight::refuse_if_blocked(authority, &announcement)?;
    let assessment = assess_delete_set(&announcement, captured_paths, thresholds);
    Ok(ExecuteOutcome {
        rescue_head: None,
        lines: render_announcement(&announcement, &assessment),
        announcement,
        deleted: vec![],
        skipped: vec![],
        written: vec![],
        verified: vec![],
        mode_repaired: vec![],
        mode_unclaimed: vec![],
        mode_unenforceable: vec![],
        removed_dirs: vec![],
        kept_dirs: vec![],
        rescue_ref: None,
    })
}

/// Phase preflight — the doors a destructive run cannot pass without:
/// a control directory to record into, and A RESCUE SINK — there is
/// deliberately no flag to skip it.
fn preflight_guard<S: RescueSink>(
    args: &ExecuteArgs,
    rescue: Option<&S>,
) -> Result<(), CheckpointError> {
    if args.control_dir.as_os_str().is_empty() {
        return Err(refuse(
            "restore/no-control-dir",
            "execute needs the control directory the intent was written to",
            JsonObject::new(),
        ));
    }
    if rescue.is_none() {
        // THE RESCUE RULE, enforced at the only door into this module:
        // there is deliberately no flag to skip it.
        return Err(refuse(
            "restore/no-rescue",
            "a destructive restore requires a rescue sink; the pre-restore tree is captured before anything is unlinked and that is not optional",
            JsonObject::from([(
                "recover",
                JsonValue::from("pass a RescueSink — there is no flag to skip it"),
            )]),
        ));
    }
    Ok(())
}

/// The control directory of a run given none held: created if missing and
/// opened once, by path (test callers only; every verb passes its guard's).
fn open_control_dir(
    control_dir: &std::path::Path,
) -> Result<checkpoint_fs::PlatformRootedDir, CheckpointError> {
    let failed = |e: String| refusal("restore/intent-record-failed", e, JsonObject::new());
    std::fs::create_dir_all(control_dir).map_err(|e| failed(e.to_string()))?;
    checkpoint_fs::PlatformRootedDir::open(control_dir).map_err(|e| failed(e.to_string()))
}

/// One derivation for dry run AND real run: what the user was shown and
/// what will be refused-or-done are the same object.
fn listed_deletes<'a>(
    bindings: Option<&apfs::Bindings>,
    paths: &'a [String],
) -> std::borrow::Cow<'a, [String]> {
    match bindings {
        Some(apfs) => paths
            .iter()
            .map(|path| apfs.delete_spelling(path).to_string())
            .collect::<Vec<_>>()
            .into(),
        None => paths.into(),
    }
}

fn build_announcement(
    authority: &crate::LiveTreeAuthority,
    plan: &RestorePlan,
    skipped_writes: &HashSet<&str>,
) -> Result<(Announcement, Option<apfs::Bindings>), CheckpointError> {
    let apfs = apfs::Bindings::probe(authority, plan, skipped_writes)?;
    let root_label = authority.root_real().to_string_lossy().to_string();
    let mut announcement = describe_delete_set(
        authority,
        &root_label,
        &plan.delete_paths,
        plan.store_root_real.as_deref(),
        &plan.floor_paths,
    );
    let wd = describe_write_set(
        authority,
        &plan.entries,
        plan.store_root_real.as_deref(),
        &plan.floor_paths,
        &plan.protected_by_boundary,
        &plan.inert_by_boundary,
    )
    .map_err(|e| {
        refusal(
            "restore/describe-write-failed",
            e.to_string(),
            JsonObject::new(),
        )
    })?;
    wd.apply_to(&mut announcement);
    let planned_deletes = announcement.delete_paths();
    let doomed = listed_deletes(apfs.as_ref(), &planned_deletes);
    let report = derive_emptied_directories(authority, &doomed, &plan.entries).map_err(|e| {
        refusal(
            "restore/emptied-derive-failed",
            e.to_string(),
            JsonObject::new(),
        )
    })?;
    apply_emptied_report(&report, &mut announcement);
    // THE DIFFERENT-ROOT FACT rides every announcement — dry run and real
    // run alike — so the operator sees the field they confirmed.
    announcement.root_override =
        plan.root_override
            .as_ref()
            .map(|ro| crate::announce::RootOverride {
                expected_root_id: ro.expected_root_id.clone(),
                actual_root_id: ro.actual_root_id.clone(),
            });
    Ok((announcement, apfs))
}

#[cfg(test)]
mod name_the_rescue_tests {
    use super::*;

    fn rescued() -> admission::WitnessedRescue {
        admission::WitnessedRescue {
            ref_: "pre-load-1022@abcd1234".to_string(),
            head: Some("pre-load-1022".to_string()),
            id: None,
            digests: crate::RescueDigests::empty(),
        }
    }

    fn error(message: &str) -> CheckpointError {
        refusal("restore/test", message, JsonObject::new())
    }

    /// PR #4 review 2, item 4: a sentence that does not end in a full stop got
    /// "...carries on This attempt..." glued on.
    #[test]
    fn the_added_sentence_starts_a_new_sentence() {
        for message in ["it stops here", "it stops here.", "it stops here. "] {
            let said = name_the_rescue(error(message), &rescued(), false).message;
            assert!(
                said.starts_with("it stops here. This attempt had already saved the tree"),
                "{message:?} -> {said:?}"
            );
            assert!(!said.contains(".."), "{said:?}");
            assert!(
                said.contains("head \"pre-load-1022\" (checkpoint pre-load-1022@abcd1234)"),
                "{said:?}"
            );
        }
        let said = name_the_rescue(error("why?"), &rescued(), true).message;
        assert!(said.starts_with("why? This attempt"), "{said:?}");
        assert!(said.contains("`--abort` still goes back"), "{said:?}");
    }

    #[test]
    fn nothing_to_rescue_says_nothing() {
        let mut none = rescued();
        none.ref_ = crate::NOTHING_TO_RESCUE.to_string();
        assert_eq!(
            name_the_rescue(error("it stops here"), &none, false).message,
            "it stops here"
        );
    }
}
