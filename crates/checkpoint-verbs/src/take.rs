//! `take_files` — `take` PULLS A FEW FILES FROM ANOTHER LINE.
//!
//! ===== THE ONE RULE: A TAKE NEVER DELETES. =====
//!
//! A SELECTOR A USER TYPED IS NOT A CAPTURE — the checkpoint has no
//! opinion about the file sitting next to the one that was asked for.
//! The scoped plan has no reachable delete by construction (the shared
//! planner disarms deletes under ANY effective scope); absence of a
//! selected path is NAMED (`left_alone`) and never inferred as deletion
//! authority. The outcome prints the executor's own deleted count, so a
//! take that ever deleted anything would print a non-zero there.
//!
//! Overwriting is destroying, so take carries the whole heavy ceremony:
//! measured consequence first, a typed yes, and the pre-take tree
//! rescued onto its own head BEFORE the first byte is written.

use std::path::{Path, PathBuf};

use crate::rescue_core::StoreRescue;
use checkpoint_format::{error, JsonObject, JsonValue};
use checkpoint_history::lanes::{read_manifest, FILES_LANE};
use checkpoint_history::records::RecordStoreReader;
use checkpoint_reconcile::announce::{
    assess_delete_set, Announcement, Assessment, DeleteThresholds,
};
use checkpoint_reconcile::execute::{
    confirm_plan, execute_restore_with, ExecuteArgs, RestoreContext, RestorePlan,
};
use checkpoint_store::Publisher;

use crate::interrupted::{bind_root, RestoreRun};
use crate::plan::{build_restore_plan, captured_paths, open_authority};
use crate::restore_guard::RestoreGuard;
use crate::source_check::preflight_blobs;

/// The rescue head's basis, so a pre-take rescue is named for what displaced it.
const RESCUE_BASIS: &str = "take";

fn refuse(
    code: &'static str,
    message: impl Into<String>,
    detail: JsonObject,
) -> checkpoint_format::CheckpointError {
    error::refusal(code, message, detail)
}

/// Flatten a history-crate error into the typed surface (same shape the
/// store's own verbs use): codes and messages are preserved verbatim.
use crate::history_error::flatten;

/// What one `take_files` run did.
#[derive(Debug)]
pub struct TakeOutcome {
    pub dry_run: bool,
    pub from: JsonObject,
    /// The ref as given plus the resolved record id.
    pub from_ref: String,
    pub from_id: String,
    pub root: PathBuf,
    pub selectors: Vec<String>,
    /// Which manifest paths each selector matched.
    pub per_selector: Vec<(String, usize)>,
    /// The paths actually being taken.
    pub taking: Vec<String>,
    /// STATED AS A NUMBER on every result: "a take never deletes" is the
    /// sentence; this is the measurement (planner's own delete list).
    pub deletes: usize,
    /// THE EXECUTOR'S OWN COUNT: what the write pass
    /// ACTUALLY deleted. Zero on dry runs. A non-zero here means the
    /// never-deletes law broke upstream — printed, not hidden.
    pub executed_deleted: usize,
    pub left_alone: Vec<String>,
    pub sentence: String,
    pub lines: Vec<String>,
    pub announcement: Option<Announcement>,
    pub assessment: Option<Assessment>,
    pub rescue_ref: Option<String>,
    pub rescue_head: Option<String>,
    pub written: usize,
    pub verified: usize,
    pub root_override: JsonValue,
    pub summary: Option<JsonObject>,
}

#[allow(clippy::too_many_arguments)]
pub fn take_files(
    publisher: &Publisher,
    reference: &str,
    root: Option<&Path>,
    paths: &[&str],
    yes: bool,
    confirm_unusual: bool,
    accept_different_root: bool,
    dry_run: bool,
    thresholds: DeleteThresholds,
) -> Result<TakeOutcome, checkpoint_format::CheckpointError> {
    take_files_with(
        publisher,
        reference,
        root,
        paths,
        yes,
        confirm_unusual,
        accept_different_root,
        dry_run,
        thresholds,
        &RestoreRun::default(),
    )
}

/// [`take_files`] for a run that may be `ckpt take --continue` or the
/// `--abort` of a take (see [`RestoreRun`]): the same plan, probes, consent and
/// rescue, standing behind the interrupted record it replaces.
#[allow(clippy::too_many_arguments)]
pub fn take_files_with(
    publisher: &Publisher,
    reference: &str,
    root: Option<&Path>,
    paths: &[&str],
    yes: bool,
    confirm_unusual: bool,
    accept_different_root: bool,
    dry_run: bool,
    thresholds: DeleteThresholds,
    run: &RestoreRun,
) -> Result<TakeOutcome, checkpoint_format::CheckpointError> {
    if reference.is_empty() {
        return Err(refuse(
            "take/no-ref",
            "take needs the checkpoint or save file to take FROM — `ckpt heads` lists them",
            JsonObject::new(),
        ));
    }
    // NO PATHS IS NOT "ALL PATHS". An empty selection could only mean the
    // whole tree, which is a different verb with a different contract.
    if paths.is_empty() && run.selectors.is_none() {
        return Err(refuse(
            "take/no-paths",
            "take needs at least one path to take, after a `--` separator",
            JsonObject::from([(
                "recover",
                JsonValue::from(
                    "ckpt take <ref> -- <path> [<path>...]   (the `--` is required: it is what makes a path a path and never a flag)",
                ),
            )]),
        ));
    }
    let target_root = match root {
        Some(r) => checkpoint_capture::walk::lexical_resolve(r),
        None => {
            return Err(refuse(
                "take/no-root",
                "take needs the root to take INTO; it is never inferred here",
                JsonObject::from([("ref", JsonValue::from(reference))]),
            ))
        }
    };
    let store_root = publisher.paths().root.clone();
    // ONE RESTORE AT A TIME (a dry run only asks).
    RestoreGuard::probe(&store_root)?;

    // RESOLVED ONCE, through the HEAD DOOR FIRST (head names are
    // resolved before serials/ids). A ref resolved twice can
    // name two different records if a head moves under the verb; the
    // bytes we announce must be the bytes we write.
    // `--continue` and `--abort` name their source by the exact record id they
    // recorded; no head or name is consulted, so nothing can redirect them.
    let resolved = match &run.source_id {
        Some(id) => ResolvedReference {
            id: checkpoint_format::RecordId::new(id.as_str())?,
            kind: "checkpoint",
            head: None,
        },
        None => resolve_reference(publisher, reference)?,
    };
    let from_id = resolved.id;
    let from = JsonObject::from([
        ("kind", JsonValue::from(resolved.kind)),
        (
            "head",
            resolved
                .head
                .as_deref()
                .map(JsonValue::from)
                .unwrap_or(JsonValue::Null),
        ),
        ("id", JsonValue::from(from_id.as_str())),
        ("ref", JsonValue::from(reference)),
    ]);
    let record = RecordStoreReader::new(&publisher.paths().records_dir)
        .read(&from_id)
        .map_err(flatten)?;

    let blobs = checkpoint_cas::BlobReader::new(publisher.paths());
    let registry = checkpoint_history::lanes::LaneRegistryReader::engine_lanes();
    // THE FILES LANE OF THE CHECKPOINT BEING TAKEN FROM. No files is not
    // an error the caller made; only lane/absent is translated.
    let payload = match read_manifest(&blobs, &registry, &record, FILES_LANE).map_err(flatten) {
        Ok(p) => p,
        Err(e) => {
            if e.code == "lane/absent" {
                return Err(refuse(
                    "take/no-files-lane",
                    format!("{reference} ({}) carries no files lane, so there are no files in it to take", short_id(from_id.as_str())),
                    JsonObject::from([
                        ("ref", JsonValue::from(reference)),
                        ("checkpoint", JsonValue::from(from_id.as_str())),
                        ("recover", JsonValue::from("`ckpt show <ref>` lists the lanes a checkpoint holds")),
                    ]),
                ));
            }
            return Err(e);
        }
    };

    // For `--abort` of a restore into an empty directory the source is the
    // target with no entries (see `RestoreRun::empty_source`).
    let payload = crate::restore_files::run_payload(run, payload);
    let mac_authority = if cfg!(target_os = "macos") {
        Some(open_authority(&target_root)?)
    } else {
        None
    };
    let apfs = mac_authority
        .as_ref()
        .and_then(|authority| authority.apfs_names());
    let floor_paths = state_floors(
        &blobs,
        &registry,
        &record,
        &target_root,
        mac_authority.as_ref(),
    )?;
    // `.GIT` is a boundary only where the destination opens `.git` for it (W23).
    let fold_names =
        apfs.is_none() && checkpoint_fs::name_semantics_at(&target_root).folds_boundaries();
    let selectors = match &run.selectors {
        // Recorded when the take began. NOT trusted as recorded: it is put
        // through the same validation a path typed on the command line gets
        // (inside the root, outside every protected boundary, not empty), and
        // must come out exactly as it went in, so a record edited or damaged
        // since cannot widen what an abort or a continue writes.
        Some(recorded) => {
            let refs: Vec<&str> = recorded.iter().map(String::as_str).collect();
            let invalid = |why: String| {
                refuse(
                    "restore/record-scope-invalid",
                    format!(
                        "the interrupted take's record names the paths {recorded:?}, and they are \
                         not valid now ({why}), so ckpt will not write them. {}. Nothing was \
                         changed",
                        run.by_hand.as_deref().unwrap_or(
                            "By hand: move restore/restore-intent.json in the store aside \
                             (rename it, keep it)"
                        )
                    ),
                    JsonObject::from([(
                        "scope",
                        JsonValue::Array(
                            recorded
                                .iter()
                                .map(|p| JsonValue::from(p.as_str()))
                                .collect(),
                        ),
                    )]),
                )
            };
            let again = normalize_selectors(
                &refs,
                &target_root,
                &store_root,
                &floor_paths,
                fold_names,
                mac_authority.as_ref(),
            )
            .map_err(|e| invalid(format!("{}: {}", e.code, e.message)))?;
            if again != *recorded {
                return Err(invalid(format!("they normalize to {again:?}")));
            }
            again
        }
        None => normalize_selectors(
            paths,
            &target_root,
            &store_root,
            &floor_paths,
            fold_names,
            mac_authority.as_ref(),
        )?,
    };
    let selection = select_entries(&payload, &selectors, run.lenient_scope, apfs)?;

    // THE SCOPED PAYLOAD IS THE ONE THE PLANNER SEES — an entry that is
    // not selected is not written by any code path, and the scope also
    // disarms the delete branch by construction.
    // ACQUIRE FIRST: the plan is derived from the SAME
    // witnessed directory execution will own.
    let authority = match mac_authority {
        Some(authority) => authority,
        None => open_authority(&target_root)?,
    };
    bind_root(run, &authority)?;
    let mut planned = build_restore_plan(
        publisher,
        &payload,
        &target_root,
        &authority,
        Some(&store_root),
        floor_paths.clone(),
        Some(selectors.clone()),
        accept_different_root,
    )?;

    // Tip witness when a head currently names the taken-from record; raw
    // serial/id takes pin nothing (the plan
    // digest is the binding).
    planned.plan.source_tip = if run.source_id.is_some() {
        None
    } else {
        head_witness(publisher, reference, from_id.as_str())?
    };
    if run.is_resolution() {
        // A source that cannot be read in full is found now, before consent,
        // rescue or any change, not in the middle of the write pass.
        preflight_blobs(&blobs, &planned)?;
    }
    let ctx = RestoreContext {
        target: Some(checkpoint_reconcile::RestoreTarget {
            verb: checkpoint_reconcile::VERB_TAKE.to_string(),
            target_id: from_id.as_str().to_string(),
            target_head: resolved.head.clone(),
            target_ref: reference.to_string(),
            scope: Some(selectors.clone()),
        }),
        supersede: run.supersede.clone(),
    };

    let plan: &RestorePlan = &planned.plan;
    let root_override = planned
        .wire
        .get("root_override")
        .cloned()
        .unwrap_or(JsonValue::Null);

    // The consequence, measured by the same derivation the dry run prints.
    let captured = captured_paths(publisher)?;
    let args = ExecuteArgs {
        control_dir: store_root.join("restore"),
        control: None,
        dry_run: true,
    };
    let preview = execute_restore_with(
        &authority,
        plan,
        &args,
        None,
        None::<&StoreRescue>,
        Some(&blobs),
        Some(&captured),
        thresholds,
        &ctx,
    )?;
    let announcement = preview.announcement;
    let assessment = assess_delete_set(&announcement, Some(&captured), thresholds);

    let sentence = take_sentence(
        reference,
        &target_root,
        selection.taking.len(),
        &announcement,
    );

    checkpoint_format::seam::pause_point("take:planned-before-confirm");

    if dry_run {
        let mut lines = render_take(
            reference,
            &target_root,
            &selectors,
            selection.taking.len(),
            plan.delete_paths.len(),
            &planned.left_alone,
            &announcement,
            &assessment,
        );
        lines.push(String::new());
        lines.push("nothing was changed — this was a dry run".to_string());
        return Ok(TakeOutcome {
            dry_run: true,
            from,
            from_ref: reference.to_string(),
            from_id: from_id.as_str().to_string(),
            root: target_root,
            selectors,
            per_selector: selection.per_selector,
            taking: selection.taking,
            deletes: plan.delete_paths.len(),
            executed_deleted: 0,
            left_alone: planned.left_alone,
            sentence,
            lines,
            announcement: Some(announcement),
            assessment: Some(assessment),
            rescue_ref: None,
            rescue_head: None,
            written: 0,
            verified: 0,
            root_override,
            summary: None,
        });
    }

    // ONE FLAG FOR A CROSS-ROOT TAKE. SCOPED TO THE RUN IT DESCRIBES: the
    // waiver needs the planner's own answer that the roots really differ
    // — on a same-root take the flag is a no-op and the ceremony STANDS.
    let cross_root_intent_stated = plan.root_override.is_some() && accept_different_root;
    if !yes && !cross_root_intent_stated {
        // destructive is a property of THIS tree at THIS instant, not of
        // the verb: a take with nothing to overwrite still asks — and the
        // flag rides INSIDE the consequence, as the oracle shapes it.
        let destructive = announcement.overwrite_count() > 0;
        return Err(refuse(
            "ceremony/confirmation-required",
            sentence.clone(),
            ceremony_detail(
                "take",
                &sentence,
                reference,
                paths,
                &target_root,
                selection.taking.len(),
                destructive,
                &announcement,
                &assessment,
            )?,
        ));
    }

    // THE RESCUE COVERS EVERYTHING AT RISK, and its ignore set is the
    // SOURCE checkpoint's rather than this tree's. On macOS the executor
    // also passes the listed spellings of the affected paths, which can
    // match an ignore pattern the manifest spelling did not match.
    // ONE RESTORE AT A TIME: the guard is taken here, once the person has said
    // yes and just before anything is rescued or changed (a run that only
    // looks or refuses writes nothing to the store). The executor reads the
    // restore record again under it.
    let guard = RestoreGuard::acquire(&store_root)?;
    let token = confirm_plan(
        &authority,
        plan,
        Some(&captured),
        thresholds,
        confirm_unusual,
    )?;
    let rescue = StoreRescue {
        store_root: store_root.clone(),
        basis: run.basis.unwrap_or(RESCUE_BASIS).to_string(),
        floor_paths: plan.floor_paths.clone(),
        ignore: Some(crate::payload::ignore_set(
            &payload,
            crate::payload::IgnoreContext::Take,
        )?),
    };
    let real_args = ExecuteArgs {
        control_dir: store_root.join("restore"),
        // The executor reads and writes the record only through the
        // `restore/` the guard was taken in (HAZARDS R19).
        control: Some(guard.control()),
        dry_run: false,
    };
    let taken = execute_restore_with(
        &authority,
        plan,
        &real_args,
        Some(&token),
        Some(&rescue),
        Some(&blobs),
        Some(&captured),
        thresholds,
        &ctx,
    )?;
    let rescue_ref = checkpoint_reconcile::rescue_ref_or_none(taken.rescue_ref.clone());

    let mut lines = vec![
        checkpoint_reconcile::rescue_sentence(
            "pre-take",
            rescue_ref.as_deref(),
            "BEFORE writing anything",
        ),
        format!(
            "took {} file(s) from {} ({} of them OVERWRITING {} bytes of changed content), {} already matched",
            taken.written.len(),
            // A take being aborted into a directory that held nothing has no
            // source at all; the target's id beside "nothing" would read as
            // if it were the source.
            if run.empty_source {
                reference.to_string()
            } else {
                format!("{reference} ({})", short_id(from_id.as_str()))
            },
            announcement.overwrite_count(),
            announcement.overwrite_bytes(),
            taken.verified.len()
        ),
        // SAID ON THE RUN THAT DID IT, not only in the plan nobody re-reads.
        format!(
            "deleted {} file(s) — a take never deletes{}",
            taken.deleted.len(),
            if planned.left_alone.is_empty() {
                String::new()
            } else {
                format!(
                    "; {} file(s) in the paths you named are not in that checkpoint and were LEFT ALONE",
                    planned.left_alone.len()
                )
            }
        ),
    ];
    for row in &planned.left_alone {
        lines.push(format!(
            "-- {row} is here and NOT in that checkpoint — left alone (`restore-files` is the verb that makes a whole tree match)"
        ));
    }
    let summary = JsonObject::from([
        ("deleted", JsonValue::Int(taken.deleted.len() as i64)),
        ("skipped", JsonValue::Int(taken.skipped.len() as i64)),
        ("written", JsonValue::Int(taken.written.len() as i64)),
        ("verified", JsonValue::Int(taken.verified.len() as i64)),
        ("announced", JsonValue::Int(announcement.count() as i64)),
        (
            "announced_overwrites",
            JsonValue::Int(announcement.overwrite_count() as i64),
        ),
        (
            "announced_overwrite_bytes",
            JsonValue::Int(announcement.overwrite_bytes() as i64),
        ),
        (
            "removed_dirs",
            JsonValue::Int(taken.removed_dirs.len() as i64),
        ),
        (
            "announced_dirs",
            JsonValue::Int(announcement.emptied_dirs.len() as i64),
        ),
        (
            "mode_repaired",
            JsonValue::Int(taken.mode_repaired.len() as i64),
        ),
        (
            "mode_unclaimed",
            JsonValue::Int(taken.mode_unclaimed.len() as i64),
        ),
        (
            "mode_unenforceable",
            JsonValue::Int(taken.mode_unenforceable.len() as i64),
        ),
    ]);
    Ok(TakeOutcome {
        dry_run: false,
        from,
        from_ref: reference.to_string(),
        from_id: from_id.as_str().to_string(),
        root: target_root,
        selectors,
        per_selector: selection.per_selector,
        taking: selection.taking,
        deletes: plan.delete_paths.len(),
        executed_deleted: taken.deleted.len(),
        left_alone: planned.left_alone,
        sentence,
        lines,
        announcement: Some(announcement),
        assessment: Some(assessment),
        rescue_ref,
        rescue_head: taken.rescue_head,
        written: taken.written.len(),
        verified: taken.verified.len(),
        root_override,
        summary: Some(summary),
    })
}

mod render;
mod selection;

use render::{ceremony_detail, short_id};
use selection::{
    head_witness, normalize_selectors, resolve_reference, select_entries, state_floors,
    ResolvedReference,
};

/// One sentence carrying the full measured take consequence.
pub fn take_sentence(
    reference: &str,
    root: &Path,
    taking: usize,
    announcement: &Announcement,
) -> String {
    render::take_sentence(reference, root, taking, announcement)
}

/// Render the take plan from the same announcement and assessment used by
/// the confirmation ceremony.
#[allow(clippy::too_many_arguments)]
pub fn render_take(
    reference: &str,
    root: &Path,
    selectors: &[String],
    taking: usize,
    planned_deletes: usize,
    left_alone: &[String],
    announcement: &Announcement,
    assessment: &Assessment,
) -> Vec<String> {
    render::render_take(
        reference,
        root,
        selectors,
        taking,
        planned_deletes,
        left_alone,
        announcement,
        assessment,
    )
}
