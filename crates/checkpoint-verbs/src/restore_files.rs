//! `restore_files` — make a directory match a checkpoint: the whole-tree
//! restore behind `ckpt restore-files`, and the engine of `restore-files
//! --continue` and of every `--abort`.
//!
//! The composition order is the law, shared with `load` and `take`:
//!
//! 1. the restore guard (only one restore at a time per store);
//! 2. the live tree's authority is acquired FIRST over the named root;
//! 3. the plan is built through the shared bridge, against that handle;
//! 4. the measured consequence is derived once and used for every branch: a
//!    dry run prints it, a run without `yes` is refused with it, a confirmed
//!    run binds a consent token to it;
//! 5. only then the executor, behind a consent token, with the rescue.

use std::path::{Path, PathBuf};

use checkpoint_capture::ignore::IgnoreSet;
use checkpoint_cas::BlobReader;
use checkpoint_format::error::refusal;
use checkpoint_format::{CheckpointError, JsonObject, JsonValue, RecordId};
use checkpoint_history::lanes::{
    read_manifest, read_manifest_if_present, LaneRegistryReader, FILES_LANE, STATE_LANE,
};
use checkpoint_history::records::{EntryState, RecordStoreReader};
use checkpoint_reconcile::announce::{
    assess_delete_set, Announcement, Assessment, DeleteThresholds,
};
use checkpoint_reconcile::execute::{
    confirm_plan, execute_restore_with, ExecuteArgs, ExecuteOutcome, RestoreContext,
};
use checkpoint_store::Publisher;

use crate::history_error::flatten;
use crate::interrupted::RestoreRun;
use crate::plan::{build_restore_plan, captured_paths, floors_inside_root_for, state_floor_rows};
use crate::rescue_core::StoreRescue;
use crate::restore_guard::RestoreGuard;

/// What the person asked a whole-tree restore to do.
pub struct RestoreFilesRequest<'a> {
    pub publisher: &'a Publisher,
    /// The full id of the checkpoint to restore from, already resolved.
    pub source_id: &'a str,
    /// The head that named it, when the ref was a head: the plan then pins
    /// the head's tip, so a head that moves before the run stales the consent.
    pub source_head: Option<&'a str>,
    /// What the person typed (messages and the interrupted-restore record).
    pub reference: &'a str,
    pub root: &'a Path,
    pub accept_different_root: bool,
    pub dry_run: bool,
    pub yes: bool,
    pub confirm_unusual: bool,
    pub thresholds: DeleteThresholds,
    pub run: &'a RestoreRun,
}

/// What a restore-files run measured and, if it went that far, did.
pub struct RestoreFilesOutcome {
    pub target_root: PathBuf,
    pub announcement: Announcement,
    pub assessment: Assessment,
    /// The dry run's lines (the same ones a refusal for want of `yes` prints).
    pub rendered: Vec<String>,
    pub cross_root: bool,
    /// `Some` only when the executor ran.
    pub executed: Option<ExecuteOutcome>,
    /// Strays inside the scope that the checkpoint does not hold and a scoped
    /// restore does not delete (empty for a whole-tree restore).
    pub left_alone: Vec<String>,
}

/// Rebuild the typed ignore set from the lane payload's `{source, patterns}`
/// shape (the codec refuses payloads without an ignore set).
fn payload_ignore_set(payload: &JsonValue) -> Result<IgnoreSet, CheckpointError> {
    let obj = payload.as_object().ok_or_else(|| {
        refusal(
            "restore-files/bad-payload",
            "files lane payload is not an object",
            JsonObject::new(),
        )
    })?;
    let ignore = obj
        .get("ignore")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| {
            refusal(
                "restore-files/no-ignore-set",
                "files lane carries no ignore set",
                JsonObject::new(),
            )
        })?;
    let source = match ignore.get("source") {
        Some(JsonValue::Str(s)) => Some(s.clone()),
        _ => None,
    };
    let patterns = match ignore.get("patterns") {
        Some(JsonValue::Array(rows)) => rows
            .iter()
            .filter_map(|row| match row {
                JsonValue::Str(p) => Some(p.clone()),
                _ => None,
            })
            .collect(),
        _ => {
            return Err(refusal(
                "restore-files/no-ignore-set",
                "ignore set carries no patterns array",
                JsonObject::new(),
            ))
        }
    };
    Ok(IgnoreSet::explicit(source, patterns))
}

pub fn restore_files(
    request: &RestoreFilesRequest<'_>,
) -> Result<RestoreFilesOutcome, CheckpointError> {
    let publisher = request.publisher;
    let store_root = publisher.paths().root.clone();

    // ---- 1. ONE RESTORE AT A TIME. A dry run only asks.
    RestoreGuard::probe(&store_root)?;

    // ---- 2. AUTHORITY ACQUIRED FIRST: planning observes through THIS handle
    // so the plan belongs to the directory execution will own.
    let target_root = checkpoint_capture::walk::lexical_resolve(request.root);
    let authority = crate::plan::open_authority(&target_root)?;
    crate::interrupted::bind_root(request.run, &authority)?;

    // ---- 3. THE CHECKPOINT. `store_root_real` travels the way load carries
    // it: ALWAYS, real-resolved (the planner turns it into a root-relative
    // prefix, which is None when the store lives outside the planned tree).
    // Floors come from the checkpoint's own state lane or nowhere at all.
    let registry = LaneRegistryReader::engine_lanes();
    let blobs = BlobReader::new(publisher.paths());
    let records = RecordStoreReader::new(&publisher.paths().records_dir);
    let record_id = RecordId::new(request.source_id)?;
    let tip = records.read_if_present(&record_id).map_err(flatten)?;
    if tip.state != EntryState::Present {
        let short: String = record_id.as_str().chars().take(8).collect();
        return Err(refusal(
            "record/missing",
            format!("checkpoint record {short} is absent"),
            JsonObject::from([("id", JsonValue::from(record_id.as_str()))]),
        ));
    }
    let record = tip.record.ok_or_else(|| {
        refusal(
            "restore-files/files-cannot-tell",
            "present tip carried no readable record",
            JsonObject::new(),
        )
    })?;
    let files_payload = read_manifest(&blobs, &registry, &record, FILES_LANE).map_err(flatten)?;
    // Only an ABSENT state lane means "no floors"; any other read failure
    // refuses (a corrupt state manifest must not silently drop protections).
    let floor_paths =
        match read_manifest_if_present(&blobs, &registry, &record, STATE_LANE).map_err(flatten)? {
            Some(state_payload) => floors_inside_root_for(
                &target_root,
                &state_floor_rows(&state_payload),
                Some(&authority),
            ),
            None => Vec::new(),
        };
    let store_real = checkpoint_capture::walk::lexical_resolve(&store_root);
    // `run.empty_source` stands in for the original rescue when the directory
    // held nothing to rescue: the same checkpoint's settings with no entries.
    let payload = run_payload(request.run, files_payload.clone());
    let mut planned = build_restore_plan(
        publisher,
        &payload,
        &target_root,
        &authority,
        Some(&store_real),
        floor_paths,
        None,
        request.accept_different_root,
    )?;
    planned.plan.source_tip = request
        .source_head
        .map(|head| format!("{head}@{}", request.source_id));
    if request.run.is_resolution() {
        // A source that cannot be read in full is found now, before consent,
        // rescue or any change, not in the middle of the write pass.
        crate::source_check::preflight_blobs(&blobs, &planned)?;
    }

    // ---- 4. MEASURED CONSEQUENCE — one derivation for every branch.
    let captured = captured_paths(publisher)?;
    let control_dir = store_root.join("restore");
    let ctx = RestoreContext {
        target: Some(checkpoint_reconcile::RestoreTarget {
            verb: checkpoint_reconcile::VERB_RESTORE_FILES.to_string(),
            target_id: request.source_id.to_string(),
            target_head: request.source_head.map(str::to_string),
            target_ref: request.reference.to_string(),
            scope: None,
        }),
        supersede: request.run.supersede.clone(),
    };
    let preview = execute_restore_with::<StoreRescue>(
        &authority,
        &planned.plan,
        &ExecuteArgs {
            control_dir: control_dir.clone(),
            control: None,
            dry_run: true,
        },
        None,
        None::<&StoreRescue>,
        Some(&blobs),
        Some(&captured),
        request.thresholds,
        &ctx,
    )?;
    let announcement = preview.announcement;
    let rendered = preview.lines;
    let assessment = assess_delete_set(&announcement, Some(&captured), request.thresholds);
    let cross_root = planned.plan.root_override.is_some();
    let outcome = |executed: Option<ExecuteOutcome>| RestoreFilesOutcome {
        target_root: target_root.clone(),
        announcement: announcement.clone(),
        assessment: assessment.clone(),
        rendered: rendered.clone(),
        cross_root,
        executed,
        left_alone: planned.left_alone.clone(),
    };
    if request.dry_run || !request.yes {
        return Ok(outcome(None));
    }

    // ---- 5. CONFIRMED RUN. The unusual gate (restore/unusual-delete-set)
    // falls out of the assessment verbatim; the rescue inherits the boundary
    // and the source capture's own ignore set.
    // ONE RESTORE AT A TIME: the guard is taken here, once the person has said
    // yes and just before anything is rescued or changed (a run that only
    // looks or refuses writes nothing to the store). The executor reads the
    // restore record again under it.
    let guard = RestoreGuard::acquire(&store_root)?;
    let token = confirm_plan(
        &authority,
        &planned.plan,
        Some(&captured),
        request.thresholds,
        request.confirm_unusual,
    )?;
    let rescue = StoreRescue {
        store_root: store_root.clone(),
        basis: request.run.basis.unwrap_or("restore").to_string(),
        floor_paths: planned.plan.floor_paths.clone(),
        ignore: Some(payload_ignore_set(&payload)?),
    };
    let executed = execute_restore_with(
        &authority,
        &planned.plan,
        &ExecuteArgs {
            control_dir,
            // The executor reads and writes the record only through the
            // `restore/` the guard was taken in (HAZARDS R19).
            control: Some(guard.control()),
            dry_run: false,
        },
        Some(&token),
        Some(&rescue),
        Some(&blobs),
        Some(&captured),
        request.thresholds,
        &ctx,
    )?;
    Ok(outcome(Some(executed)))
}

/// The files payload the plan is built from: the checkpoint's own, or, for an
/// `--abort` of a restore into a directory that held nothing, the same
/// payload with no entries (so that what the restore wrote is what gets
/// removed, under the same ignore patterns the restore used).
pub(crate) fn run_payload(run: &RestoreRun, payload: JsonValue) -> JsonValue {
    if !run.empty_source {
        return payload;
    }
    match payload {
        JsonValue::Object(mut object) => {
            object.set("entries", JsonValue::Array(Vec::new()));
            // A whole-tree payload only: a scoped capture's scope would turn
            // the removal into a scoped (never-deleting) plan.
            object.remove("scope");
            JsonValue::Object(object)
        }
        other => other,
    }
}
