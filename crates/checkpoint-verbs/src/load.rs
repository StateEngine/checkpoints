//! `load_save_file` — `load` PUTS THE FILES BACK.
//!
//! THE ORDER IS FILES-THEN-POINTER, chosen by which failure is
//! survivable: a failed pointer move leaves the TREE at the save point
//! with `current` still on the old head — nothing lost, the rescue head
//! holds the pre-load tree, and re-running load is idempotent. The
//! reverse order reintroduces H8 (the picker naming a tree that was
//! never written).
//!
//! The composition sits ABOVE the store (the store lock is not
//! reentrant): each step takes the lock for its own duration — rescue,
//! then the executor's project-tree phases, then the pointer verb.

use std::path::Path;

use crate::rescue_core::{witness_source, StoreRescue};
use checkpoint_capture::ignore::IgnoreSet;
use checkpoint_format::{error, JsonObject, JsonValue, RecordId};
use checkpoint_history::heads::{CurrentHead, HeadStoreReader};
use checkpoint_history::lanes::{read_manifest, read_manifest_if_present, FILES_LANE, STATE_LANE};
use checkpoint_history::records::{EntryState, RecordStoreReader};
use checkpoint_reconcile::announce::{
    assess_delete_set, render_announcement, Announcement, Assessment, CapturedPaths,
    DeleteThresholds,
};
use checkpoint_reconcile::execute::{
    confirm_plan, execute_restore_with, ExecuteArgs, RestoreContext,
};
use checkpoint_reconcile::LiveTreeAuthority;
use checkpoint_store::verbs::{load_head, LoadArgs};
use checkpoint_store::Publisher;

use crate::interrupted::{
    bind_root, refuse_if_held_record_open, refuse_if_restore_record_open, RestoreRun,
};
use crate::plan::{
    build_restore_plan, captured_paths, floors_inside_root_for, open_authority, state_floor_rows,
    PlannedRestore,
};
use crate::restore_guard::RestoreGuard;
use crate::source_check::preflight_blobs;

/// The rescue head's basis, so a pre-load rescue is named for what displaced it.
const RESCUE_BASIS: &str = "load";

/// A loud-or-quiet note riding back beside the outcome.
#[derive(Debug, Clone)]
pub struct Notice {
    pub level: &'static str,
    pub code: &'static str,
    pub message: String,
}

/// What the files half of a load could be — THREE states, because
/// collapsing them is how a load reports a tree it never wrote:
///
/// - [`FilesHalf::Restored`] — the checkpoint carries a files lane and it
///   was planned against the live root;
/// - [`FilesHalf::Absent`] — no files lane; nothing to put back, the tree
///   is deliberately not touched;
/// - [`FilesHalf::CannotTell`] — the tip record's bytes are gone (pruned),
///   so whether it ever held a files lane is UNKNOWABLE from here.
///
/// `Absent` and `CannotTell` are the same OUTCOME (tree untouched) and
/// different FACTS: absent is not unreadable.
pub enum FilesHalf {
    Restored(Box<RestoredFiles>),
    Absent { notice: Notice },
    CannotTell { notice: Notice },
}

/// The restored-half bundle: the planned restore PLUS the source
/// capture's own ignore set (the rescue covers exactly what the manifest
/// could touch).
#[derive(Debug)]
pub struct RestoredFiles {
    pub planned: PlannedRestore,
    pub ignore: IgnoreSet,
    pub payload: JsonValue,
    pub captured: CapturedPaths,
}

impl FilesHalf {
    pub fn state(&self) -> &'static str {
        match self {
            FilesHalf::Restored(_) => "restored",
            FilesHalf::Absent { .. } => "absent",
            FilesHalf::CannotTell { .. } => "cannot-tell",
        }
    }

    pub fn notice(&self) -> Option<&Notice> {
        match self {
            FilesHalf::Restored(_) => None,
            FilesHalf::Absent { notice } | FilesHalf::CannotTell { notice } => Some(notice),
        }
    }
}

/// What one `load_save_file` run did.
#[derive(Debug)]
pub struct LoadOutcome {
    pub dry_run: bool,
    /// The head object observed by the engine (authoritative locked reread on
    /// real pointer moves), carried so presentation never rereads mutable state.
    pub head: JsonObject,
    pub name: String,
    pub previous: Option<String>,
    /// The tip pinned BEFORE anything was planned.
    pub pinned_tip: String,
    pub files_state: &'static str,
    /// The files-preparation context, derived during the engine's single plan.
    pub files: JsonObject,
    /// Set when this run moved the pointer onto `name`.
    pub current: Option<String>,
    pub notices: Vec<Notice>,
    pub sentence: Option<String>,
    pub lines: Vec<String>,
    pub announcement: Option<Announcement>,
    pub assessment: Option<Assessment>,
    pub rescue_ref: Option<String>,
    pub rescue_head: Option<String>,
    /// Exact executor summary for the restored success path.
    pub summary: Option<JsonObject>,
    /// Executor's own numbers on the real run (empty on dry runs).
    pub deleted: Vec<String>,
    pub written: Vec<String>,
    pub verified: Vec<String>,
}

fn refuse(
    code: &'static str,
    message: impl Into<String>,
    detail: JsonObject,
) -> checkpoint_format::CheckpointError {
    error::refusal(code, message, detail)
}

fn notice_from_row(row: JsonObject) -> Notice {
    let level = match row.get("level").and_then(JsonValue::as_str) {
        Some("loud") => "loud",
        Some("notice") => "notice",
        other => unreachable!("capture provenance returned unknown notice level: {other:?}"),
    };
    let code = match row.get("code").and_then(JsonValue::as_str) {
        Some("env/capture-unreadable") => "env/capture-unreadable",
        Some("env/evidence-pruned") => "env/evidence-pruned",
        Some("env/capture-shared-ambiguous-order") => "env/capture-shared-ambiguous-order",
        Some("env/capture-reused") => "env/capture-reused",
        other => unreachable!("capture provenance returned unknown notice code: {other:?}"),
    };
    let message = row
        .get("message")
        .and_then(JsonValue::as_str)
        .unwrap_or_default()
        .to_string();
    Notice {
        level,
        code,
        message,
    }
}

fn notice_value(notice: &Notice) -> JsonValue {
    JsonValue::Object(JsonObject::from([
        ("level", JsonValue::from(notice.level)),
        ("code", JsonValue::from(notice.code)),
        ("message", JsonValue::from(notice.message.as_str())),
    ]))
}

fn pointer_files_context(state: &str, notice: &Notice) -> JsonObject {
    JsonObject::from([
        ("state", JsonValue::from(state)),
        ("root", JsonValue::Null),
        ("notice", notice_value(notice)),
    ])
}

fn captured_value(captured: &CapturedPaths) -> JsonValue {
    match captured {
        CapturedPaths::Enumerated(_) => JsonValue::Object(JsonObject::from([
            ("status", JsonValue::from("enumerated")),
            // JSON.stringify(new Set(...)) is `{}`.
            ("paths", JsonValue::Object(JsonObject::new())),
        ])),
        CapturedPaths::CannotTell { reason } => JsonValue::Object(JsonObject::from([
            ("status", JsonValue::from("cannot-tell")),
            ("reason", JsonValue::from(reason.as_str())),
        ])),
    }
}

fn restored_files_context(files: &RestoredFiles) -> JsonObject {
    JsonObject::from([
        ("state", JsonValue::from("restored")),
        (
            "root",
            JsonValue::from(files.planned.target_root.display().to_string()),
        ),
        ("payload", files.payload.clone()),
        ("plan", JsonValue::Object(files.planned.wire.clone())),
        (
            "floor_paths",
            JsonValue::Array(
                files
                    .planned
                    .plan
                    .floor_paths
                    .iter()
                    .map(|path| JsonValue::from(path.display().to_string()))
                    .collect(),
            ),
        ),
        ("captured_paths", captured_value(&files.captured)),
    ])
}

/// Flatten a history-crate error into the typed surface (same shape the
/// store's own verbs use): codes and messages are preserved verbatim.
use crate::history_error::flatten;

fn heads_reader(publisher: &Publisher) -> HeadStoreReader {
    HeadStoreReader::new(
        &publisher.paths().heads_dir,
        &publisher.paths().current_file,
    )
}

fn records_reader(publisher: &Publisher) -> RecordStoreReader {
    RecordStoreReader::new(&publisher.paths().records_dir)
}

fn current_name(current: &CurrentHead) -> Option<String> {
    // The reader hands back the `name` VALUE itself.
    match current {
        CurrentHead::Name(value) => value.as_str().map(str::to_string),
        _ => None,
    }
}

/// Load a save file: restore its files, THEN move `current` onto it.
///
/// `yes` gates the whole act, once. The files half computes its own
/// consequence (the same derivation the dry run prints) and refuses until
/// confirmed; a checkpoint with no files lane falls through to the store
/// pointer verb's own ceremony, so exactly one yes is needed on either
/// path and there is never a second prompt.
#[allow(clippy::too_many_arguments)]
pub fn load_save_file<F>(
    publisher: &Publisher,
    now: F,
    name: &str,
    root: Option<&Path>,
    expect_tip: Option<&str>,
    yes: bool,
    confirm_unusual: bool,
    accept_different_root: bool,
    dry_run: bool,
    thresholds: DeleteThresholds,
) -> Result<LoadOutcome, checkpoint_format::CheckpointError>
where
    F: Fn() -> u64 + Send + Sync + Clone + 'static,
{
    load_save_file_with(
        publisher,
        now,
        name,
        root,
        expect_tip,
        yes,
        confirm_unusual,
        accept_different_root,
        dry_run,
        thresholds,
        &RestoreRun::default(),
    )
}

/// [`load_save_file`] for a run that may be `ckpt load --continue` (see
/// [`RestoreRun`]): the same plan, probes, consent, rescue and pointer move,
/// standing behind the interrupted record it replaces.
#[allow(clippy::too_many_arguments)]
pub fn load_save_file_with<F>(
    publisher: &Publisher,
    now: F,
    name: &str,
    root: Option<&Path>,
    expect_tip: Option<&str>,
    yes: bool,
    confirm_unusual: bool,
    accept_different_root: bool,
    dry_run: bool,
    thresholds: DeleteThresholds,
    run: &RestoreRun,
) -> Result<LoadOutcome, checkpoint_format::CheckpointError>
where
    F: Fn() -> u64 + Send + Sync + Clone + 'static,
{
    if name.is_empty() {
        return Err(refuse(
            "load/no-head",
            "load needs the name of a save file — `ckpt heads` lists them",
            JsonObject::new(),
        ));
    }

    let store_root = publisher.paths().root.clone();
    // ONE RESTORE AT A TIME (a dry run only asks). Held until this function
    // returns, pointer move included.
    RestoreGuard::probe(&store_root)?;
    let reader = heads_reader(publisher);
    let head = reader.read(name).map_err(flatten)?;
    let head_object = head.as_object().cloned().unwrap_or_default();
    let previous = current_name(&reader.current().map_err(flatten)?);

    // THE TIP IS PINNED BEFORE ANYTHING IS PLANNED, whether or not the
    // caller passed one. The caller's own expect_tip is checked FIRST, so
    // a stale pick refuses while it is still free.
    let record_id =
        RecordId::from_json_field(head.as_object().and_then(|head| head.get("checkpoint_id")))?;
    let pinned_tip = record_id.as_str().to_string();
    // `--continue` finishes the move to the checkpoint the interrupted load
    // recorded; a head that names another one now is refused, never followed.
    if let Some(source) = &run.source_id {
        if *source != pinned_tip {
            return Err(refuse(
                "restore/target-moved",
                format!(
                    "head \"{name}\" now names {}, not {} which the interrupted load was moving \
                     to; nothing was changed. `ckpt load --abort` puts the tree back",
                    pinned_tip.chars().take(8).collect::<String>(),
                    source.chars().take(8).collect::<String>()
                ),
                JsonObject::new(),
            ));
        }
    }
    if let Some(expected) = expect_tip.filter(|e| !e.is_empty()) {
        let expected_id = records_reader(publisher)
            .resolve(expected)
            .map_err(flatten)?;
        checkpoint_format::heads::assert_tip_unmoved(
            name,
            Some(expected_id.as_str()),
            Some(&pinned_tip),
        )?;
    }

    // ACQUIRE FIRST: planning observes through THIS
    // handle, so the plan belongs to the directory execution will own.
    let target_root_for_open = root.map(checkpoint_capture::walk::lexical_resolve);
    let authority = match &target_root_for_open {
        Some(r) => Some(open_authority(r)?),
        None => None,
    };
    if let Some(authority) = &authority {
        bind_root(run, authority)?;
    }
    let files = prepare_files(
        publisher,
        name,
        &record_id,
        root,
        authority.as_ref(),
        accept_different_root,
    )?;

    if !matches!(files, FilesHalf::Restored(_)) {
        // POINTER-ONLY, AND IT SAYS SO. The pointer verb owns the ceremony
        // on this path — one verb, one confirmation — and the reason the
        // tree was not touched rides back as a notice rather than silence.
        // THE PIN IS NOT CARRIED ONTO THIS PATH: nothing was written here,
        // and an automatic pin turned a load onto a pruned tip into a
        // refusal when records.resolve refuses collected ids.
        //
        // A pointer-only load moves `current`, which is what `save` and the
        // next rescue are made against: not while a restore is half done.
        // And a `--continue` has files to put back or it has nothing to do.
        refuse_if_restore_record_open(&store_root, "restore/incomplete-restore-present")?;
        if run.is_resolution() {
            return Err(refuse(
                "restore/target-damaged",
                "the checkpoint the interrupted load was moving to no longer carries files that \
                 can be put back, so there is nothing to continue; `ckpt load --abort` puts the \
                 tree back from the rescue copy. Nothing was changed",
                JsonObject::new(),
            ));
        }
        let notice = files.notice().cloned();
        let files_state = files.state();
        let pointer_context =
            pointer_files_context(files_state, notice.as_ref().expect("pointer files notice"));
        if dry_run {
            return Ok(LoadOutcome {
                dry_run: true,
                head: head_object.clone(),
                name: name.to_string(),
                previous: previous.clone(),
                pinned_tip,
                files_state,
                files: pointer_context,
                current: None,
                notices: notice.iter().cloned().collect(),
                sentence: None,
                lines: vec![
                    format!(
                        "would load \"{name}\"{}",
                        leaving_clause(previous.as_deref(), name)
                    ),
                    format!("-- {}", notice.map(|n| n.message).unwrap_or_default()),
                ],
                announcement: None,
                assessment: None,
                rescue_ref: None,
                rescue_head: None,
                summary: None,
                deleted: vec![],
                written: vec![],
                verified: vec![],
            });
        }
        // The head move is held against a restore that would start under it
        // (shared guard, to the end of this block: HAZARDS R8). A dry run took
        // no hold and left no guard file; the record is read again under it.
        let pointer_hold = RestoreGuard::acquire_shared(&store_root)?;
        refuse_if_held_record_open(
            &pointer_hold,
            &store_root,
            "restore/incomplete-restore-present",
        )?;
        let moved = load_head(
            publisher,
            now,
            &LoadArgs {
                name,
                expect_tip,
                confirm: yes,
            },
        )?;
        return Ok(LoadOutcome {
            dry_run: false,
            head: moved.head,
            name: name.to_string(),
            previous,
            pinned_tip,
            files_state,
            files: pointer_context,
            current: Some(moved.current),
            notices: moved
                .notices
                .into_iter()
                .map(notice_from_row)
                .chain(notice)
                .collect(),
            sentence: None,
            lines: vec![],
            announcement: None,
            assessment: None,
            rescue_ref: None,
            rescue_head: None,
            summary: None,
            deleted: vec![],
            written: vec![],
            verified: vec![],
        });
    }

    // ---- the files half: consequence measured by the same derivation the
    // dry run prints. Nothing below has touched the tree yet.
    let FilesHalf::Restored(restored_files) = files else {
        unreachable!("checked Restored above")
    };
    let files_context = restored_files_context(&restored_files);
    let PlannedRestore {
        plan, target_root, ..
    } = &restored_files.planned;

    let authority = open_authority(target_root)?;
    bind_root(run, &authority)?;
    let blobs = checkpoint_cas::BlobReader::new(publisher.paths());
    if run.is_resolution() {
        // A source that cannot be read in full is found now, before consent,
        // rescue or any change, not in the middle of the write pass.
        preflight_blobs(&blobs, &restored_files.planned)?;
    }
    let captured = &restored_files.captured;
    let ctx = RestoreContext {
        target: Some(checkpoint_reconcile::RestoreTarget {
            verb: checkpoint_reconcile::VERB_LOAD.to_string(),
            target_id: pinned_tip.clone(),
            target_head: Some(name.to_string()),
            target_ref: name.to_string(),
            scope: None,
        }),
        supersede: run.supersede.clone(),
    };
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
        Some(captured),
        thresholds,
        &ctx,
    )?;
    let announcement = preview.announcement;
    let assessment = assess_delete_set(&announcement, Some(captured), thresholds);

    let sentence = load_sentence(name, previous.as_deref(), target_root, &announcement);

    checkpoint_format::seam::pause_point("load:planned-before-confirm");

    if dry_run {
        let mut lines = vec![format!(
            "would load \"{name}\"{} and restore its files into {}",
            leaving_clause(previous.as_deref(), name),
            target_root.display()
        )];
        lines.extend(render_announcement(&announcement, &assessment));
        return Ok(LoadOutcome {
            dry_run: true,
            head: head_object,
            name: name.to_string(),
            previous,
            pinned_tip,
            files_state: "restored",
            files: files_context.clone(),
            current: None,
            notices: vec![],
            sentence: Some(sentence),
            lines,
            announcement: Some(announcement),
            assessment: Some(assessment),
            rescue_ref: None,
            rescue_head: None,
            summary: None,
            deleted: vec![],
            written: vec![],
            verified: vec![],
        });
    }

    if !yes {
        // ONE refusal code on both paths of this verb: a verb must not
        // have two vocabularies for "you have not said yes yet".
        let previous = previous.clone();
        return Err(refuse(
            "ceremony/confirmation-required",
            sentence.clone(),
            ceremony_detail(
                "load",
                &sentence,
                name,
                previous.as_deref(),
                target_root,
                &announcement,
                &assessment,
            )?,
        ));
    }

    // ---- RESCUE FIRST, THEN THE TREE, THEN THE POINTER. The rescue is
    // minted off the head the user is standing on RIGHT NOW, which is why
    // it happens before the pointer moves rather than after.
    // ONE RESTORE AT A TIME: the guard is taken here, once the person has said
    // yes and just before anything is rescued or changed (a run that only
    // looks or refuses writes nothing to the store). The executor reads the
    // restore record again under it.
    let guard = RestoreGuard::acquire(&store_root)?;
    let token = confirm_plan(
        &authority,
        plan,
        Some(captured),
        thresholds,
        confirm_unusual,
    )?;
    let rescue = StoreRescue {
        store_root: store_root.clone(),
        basis: run.basis.unwrap_or(RESCUE_BASIS).to_string(),
        floor_paths: plan.floor_paths.clone(),
        ignore: Some(restored_files.ignore.clone()),
    };
    let real_args = ExecuteArgs {
        control_dir: store_root.join("restore"),
        // The executor reads and writes the record only through the
        // `restore/` the guard was taken in (HAZARDS R19).
        control: Some(guard.control()),
        dry_run: false,
    };
    let executed = execute_restore_with(
        &authority,
        plan,
        &real_args,
        Some(&token),
        Some(&rescue),
        Some(&blobs),
        Some(captured),
        thresholds,
        &ctx,
    )?;
    let rescue_ref = checkpoint_reconcile::rescue_ref_or_none(executed.rescue_ref.clone());

    // THE ORDER-LAW WINDOW (declared Rust advantage): files are at the
    // save point and `current` is unmoved. A kill here recovers by simply
    // re-running load — the files half verifies everything, writes
    // nothing, and the pointer completes.
    checkpoint_store::seam::crash_point("load:files-restored-current-unmoved");

    let moved = load_head(
        publisher,
        now,
        &LoadArgs {
            name,
            expect_tip: Some(&pinned_tip),
            confirm: true,
        },
    )?;

    let summary = JsonObject::from([
        ("deleted", JsonValue::Int(executed.deleted.len() as i64)),
        ("skipped", JsonValue::Int(executed.skipped.len() as i64)),
        ("written", JsonValue::Int(executed.written.len() as i64)),
        ("verified", JsonValue::Int(executed.verified.len() as i64)),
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
            JsonValue::Int(executed.removed_dirs.len() as i64),
        ),
        (
            "announced_dirs",
            JsonValue::Int(announcement.emptied_dirs.len() as i64),
        ),
        (
            "mode_repaired",
            JsonValue::Int(executed.mode_repaired.len() as i64),
        ),
        (
            "mode_unclaimed",
            JsonValue::Int(executed.mode_unclaimed.len() as i64),
        ),
        (
            "mode_unenforceable",
            JsonValue::Int(executed.mode_unenforceable.len() as i64),
        ),
    ]);

    Ok(LoadOutcome {
        dry_run: false,
        head: moved.head,
        name: name.to_string(),
        previous,
        pinned_tip,
        files_state: "restored",
        files: files_context,
        current: Some(moved.current),
        notices: moved.notices.into_iter().map(notice_from_row).collect(),
        sentence: Some(sentence),
        lines: vec![checkpoint_reconcile::rescue_sentence(
            "pre-load",
            rescue_ref.as_deref(),
            "BEFORE writing anything",
        )],
        announcement: Some(announcement),
        assessment: Some(assessment),
        rescue_ref,
        rescue_head: executed.rescue_head,
        summary: Some(summary),
        deleted: executed.deleted,
        written: executed.written,
        verified: executed.verified,
    })
}

/// Read the files half of the checkpoint a head names, without touching a
/// thing. A pruned tip is answered as cannot-tell rather than "no files
/// lane": the record's bytes are what would say which lanes it carried.
#[allow(clippy::too_many_arguments)]
fn prepare_files(
    publisher: &Publisher,
    head_name: &str,
    record_id: &RecordId,
    root: Option<&Path>,
    authority: Option<&LiveTreeAuthority>,
    accept_different_root: bool,
) -> Result<FilesHalf, checkpoint_format::CheckpointError> {
    let records = records_reader(publisher);
    let tip = records.read_if_present(record_id).map_err(flatten)?;
    if tip.state != EntryState::Present {
        let short: String = record_id.as_str().chars().take(8).collect();
        return Ok(FilesHalf::CannotTell {
            notice: Notice {
                level: "loud",
                code: "load/files-cannot-tell",
                message: format!(
                    "the record for {short} has been collected, so whether this \
                     save file held any files is UNKNOWABLE — your working tree \
                     was NOT touched"
                ),
            },
        });
    }
    let record = match tip.record {
        Some(r) => r,
        None => {
            return Err(refuse(
                "load/files-cannot-tell",
                "present tip carried no readable record",
                JsonObject::new(),
            ))
        }
    };

    let blobs = checkpoint_cas::BlobReader::new(publisher.paths());
    let registry = publisher_registry();
    let payload = match read_manifest(&blobs, &registry, &record, FILES_LANE).map_err(flatten) {
        Ok(p) => p,
        Err(e) => {
            if e.code == "lane/absent" {
                return Ok(FilesHalf::Absent {
                    notice: Notice {
                        level: "notice",
                        code: "load/files-absent",
                        message: format!(
                            "save file \"{head_name}\" carries no files lane, so \
                             there is nothing to put back — your working tree was \
                             not touched"
                        ),
                    },
                });
            }
            return Err(e);
        }
    };

    // THE TARGET ROOT IS NOT INFERRED HERE. A caller that means "here"
    // says so; what makes the caller's choice safe is the ROOT IDENTITY
    // the manifest carries.
    let root_path = match root {
        Some(r) => r.to_path_buf(),
        None => {
            return Err(refuse(
                "load/no-root",
                "loading a save file that carries files needs the root to restore into; it is never inferred here",
                JsonObject::from([("head", JsonValue::from(head_name))]),
            ))
        }
    };
    let root_resolved = checkpoint_capture::walk::lexical_resolve(&root_path);
    let store_root_real = publisher.paths().root.clone();

    // Floors come from the checkpoint itself, never from a flag. ONLY an
    // absent state lane declares no floors; a lane that is present but
    // unreadable (corrupt manifest, hash mismatch, codec fault) refuses —
    // swallowing it would silently drop the protections it carried.
    let floor_paths =
        match read_manifest_if_present(&blobs, &registry, &record, STATE_LANE).map_err(flatten)? {
            Some(state_payload) => {
                floors_inside_root_for(&root_resolved, &state_floor_rows(&state_payload), authority)
            }
            None => Vec::new(),
        };

    // The caller acquired the authority BEFORE this function ran; observe
    // through ITS handle so plan and execution share one witness.
    let authority = match authority {
        Some(a) => a,
        None => {
            return Err(refuse(
                "load/no-root",
                "loading a save file that carries files needs an acquired live-tree authority",
                JsonObject::new(),
            ))
        }
    };
    let mut planned = build_restore_plan(
        publisher,
        &payload,
        &root_resolved,
        authority,
        Some(&store_root_real),
        floor_paths,
        None,
        accept_different_root,
    )?;
    planned.plan.source_tip = Some(witness_source(&store_root_real, head_name)?);

    // The rescue uses the SOURCE capture's ignore set: paths the capture
    // ignored were never in the manifest, so they are not at risk from
    // restoring it.
    let ignore = crate::payload::ignore_set(&payload, crate::payload::IgnoreContext::Load)?;
    let captured = captured_paths(publisher)?;

    Ok(FilesHalf::Restored(Box::new(RestoredFiles {
        planned,
        ignore,
        payload,
        captured,
    })))
}

fn publisher_registry() -> checkpoint_history::lanes::LaneRegistryReader {
    checkpoint_history::lanes::LaneRegistryReader::engine_lanes()
}

/// One sentence carrying BOTH halves of what `load` does (byte-exact; the
/// wording is part of the contract). A ceremony that states the cheap half
/// of a destructive act and omits the expensive one is every ceremony defect
/// this engine's hazard register has taken.
pub fn load_sentence(
    name: &str,
    previous: Option<&str>,
    root: &Path,
    announcement: &Announcement,
) -> String {
    let leaving = leaving_clause(previous, name);
    let deletes = announcement.count();
    let overwrites = announcement.overwrite_count();
    let writes = (announcement.creates.len() + announcement.relinks.len()) as u64 + overwrites;
    let overwrite_bytes = announcement.overwrite_bytes();
    let overwrite_clause = if overwrites > 0 {
        format!(" ({overwrites} of them OVERWRITING {overwrite_bytes} bytes of changed content)")
    } else {
        String::new()
    };
    format!(
        "Loading save file \"{name}\"{leaving}. This RESTORES YOUR FILES to that \
         save point in {}: {deletes} file(s) will be DELETED ({} bytes) and \
         {writes} written{overwrite_clause}. The tree you have right now is \
         rescued onto its own head BEFORE anything is deleted.",
        root.display(),
        announcement.total_bytes()
    )
}

fn leaving_clause(previous: Option<&str>, name: &str) -> String {
    match previous {
        Some(prev) if prev != name => {
            format!(" (you are leaving \"{prev}\", which keeps its own line)")
        }
        _ => String::new(),
    }
}

/// The FULL machine contract: the refusal detail
/// carries the sentence, both identity fields, and the complete measured
/// announcement + assessment — never a reduced summary of itself.
#[allow(clippy::too_many_arguments)]
fn ceremony_detail(
    verb: &str,
    sentence: &str,
    head_name: &str,
    previous: Option<&str>,
    root: &Path,
    announcement: &Announcement,
    assessment: &Assessment,
) -> Result<JsonObject, checkpoint_format::CheckpointError> {
    let announcement_obj = crate::consequence_wrap::announcement(announcement)?;
    let assessment_obj = crate::consequence_wrap::assessment(assessment)?;
    let str = |v: &str| JsonValue::Str(v.to_string());
    Ok(JsonObject::from([
        ("verb", str(verb)),
        (
            "consequence",
            JsonValue::Object(JsonObject::from([
                ("verb", str(verb)),
                ("sentence", str(sentence)),
                ("head", str(head_name)),
                (
                    "from",
                    match previous {
                        Some(p) => str(p),
                        None => JsonValue::Null,
                    },
                ),
                ("destructive", JsonValue::Bool(true)),
                ("root", str(&root.display().to_string())),
                ("announcement", announcement_obj),
                ("assessment", assessment_obj),
                // Capture provenance is unwired this wave (declared pin).
                ("capture_notices", JsonValue::Array(vec![])),
            ])),
        ),
        ("confirm_with", str("confirm: true (CLI: --yes)")),
        (
            "recover",
            str(&format!(
                "run `ckpt load {head_name} --dry-run` first — it prints the whole plan and touches nothing"
            )),
        ),
    ]))
}
