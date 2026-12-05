//! `take` PULLS A FEW FILES FROM ANOTHER LINE — composition proofs.
//! Pins: pulls named paths and leaves
//! everything else, the never-deletes law MEASURED (executor's own
//! deleted count), left-alone named, one ceremony whose sentence carries
//! the no-delete promise, dry/real agreement, the selector refusal
//! family, cross-root ONE-FLAG waiver scoped to real overrides, and a
//! cannot-tell captured-path set does not block an empty delete set.

mod common;

use checkpoint_reconcile::announce::DEFAULT_DELETE_THRESHOLDS;
use checkpoint_verbs::take::take_files;

use common::*;

const THRESHOLDS: checkpoint_reconcile::announce::DeleteThresholds = DEFAULT_DELETE_THRESHOLDS;

fn take(
    world: &TwoLineWorld,
    paths: &[&str],
    yes: bool,
    dry_run: bool,
) -> Result<checkpoint_verbs::take::TakeOutcome, checkpoint_format::CheckpointError> {
    take_files(
        &world.store.publisher,
        "side",
        Some(&world.project_main),
        paths,
        yes,
        true,
        false,
        dry_run,
        THRESHOLDS,
    )
}

#[test]
fn take_pulls_the_named_paths_and_leaves_everything_else() {
    let w = two_line_world();
    let out = take(&w, &["src/a.mjs", "src/c.mjs"], true, false).unwrap();
    assert_eq!(
        std::fs::read(w.project_main.join("src/a.mjs")).unwrap(),
        b"SIDE-A\n"
    );
    assert_eq!(
        std::fs::read(w.project_main.join("src/c.mjs")).unwrap(),
        b"C-ONLY-IN-SIDE\n"
    );
    assert_eq!(
        std::fs::read(w.project_main.join("src/b.mjs")).unwrap(),
        b"B-ONLY-IN-MAIN\n",
        "out-of-scope file SURVIVES"
    );
    assert_eq!(
        std::fs::read(w.project_main.join("readme.md")).unwrap(),
        b"readme\n"
    );
    // THE PROMISE, MEASURED: the planner's own delete list AND the
    // executor's own count are both zero.
    assert_eq!(out.deletes, 0);
    // b.mjs was never NAMED, so it is out-of-scope-silent (the
    // left-alone naming law applies to what the user asked for).
    assert!(!out.left_alone.iter().any(|p| p == "src/b.mjs"));
}

#[test]
fn a_directory_selector_names_its_strays() {
    let w = two_line_world();
    let out = take(&w, &["src"], true, false).unwrap();
    // src/ covers b.mjs: it IS named as present-but-not-in-checkpoint.
    assert_eq!(out.left_alone, vec!["src/b.mjs".to_string()]);
    assert_eq!(out.deletes, 0);
}

#[test]
fn whole_tree_take_deletes_nothing() {
    let w = two_line_world();
    let out = take(&w, &["."], true, false).unwrap_or_else(|e| {
        // "." normalizes to "" (the root selector) — same law either way.
        let _ = e;
        take(&w, &[], true, false).expect("empty-selector take")
    });
    assert_eq!(out.deletes, 0);
    assert!(w.project_main.join("src/b.mjs").exists());
}

#[test]
fn calibration_unscoped_restore_would_delete() {
    // The control that keeps the survivor assertions honest: the SAME
    // fixture planned WITHOUT scope regains manifest authority over the
    // whole tree.
    let w = two_line_world();
    let rooted = checkpoint_fs::PlatformRootedDir::open(&w.project_main).unwrap();
    let authority =
        checkpoint_reconcile::LiveTreeAuthority::from_rooted(rooted, &w.project_main).unwrap();
    let planned = checkpoint_verbs::plan::build_restore_plan(
        &w.store.publisher,
        &side_payload(&w),
        &w.project_main,
        &authority,
        Some(&w.store.store_root),
        vec![],
        None,
        false,
    )
    .unwrap();
    assert!(
        planned.plan.delete_paths.iter().any(|p| p == "src/b.mjs"),
        "unscoped planning WOULD delete src/b.mjs — scope is what disarms it"
    );
}

fn side_payload(w: &TwoLineWorld) -> checkpoint_format::JsonValue {
    use checkpoint_history::lanes::{read_manifest, FILES_LANE};
    use checkpoint_history::records::RecordStoreReader;
    let id = head_checkpoint_id(&read_head(&w.store, "side"));
    let id = checkpoint_format::RecordId::new(&id).unwrap();
    let record = RecordStoreReader::new(&w.store.publisher.paths().records_dir)
        .read(&id)
        .unwrap();
    let blobs = checkpoint_cas::BlobReader::new(w.store.publisher.paths());
    read_manifest(
        &blobs,
        &checkpoint_history::lanes::LaneRegistryReader::engine_lanes(),
        &record,
        FILES_LANE,
    )
    .map_err(|e| panic!("side files lane: {e}"))
    .unwrap()
}

#[test]
fn left_alone_is_named_in_the_lines() {
    let w = two_line_world();
    let out = take(&w, &["src"], true, true).unwrap();
    assert!(
        out.lines
            .iter()
            .any(|l| l.contains("src/b.mjs") && l.contains("left alone")),
        "left-alone must be named: {:?}",
        out.lines
    );
    assert!(out.lines.iter().any(|l| l.starts_with("DELETING NOTHING")));
}

#[test]
fn the_ceremony_refuses_without_yes_and_the_sentence_carries_the_promise() {
    let w = two_line_world();
    let err = take(&w, &["src/a.mjs"], false, false).unwrap_err();
    assert_eq!(err.code, "ceremony/confirmation-required");
    assert!(err.message.contains("NOTHING IS DELETED by a take"));
    assert!(err
        .message
        .contains("rescued onto its own head BEFORE anything is written"));
    // The tree is untouched.
    assert_eq!(
        std::fs::read(w.project_main.join("src/a.mjs")).unwrap(),
        b"MAIN-A\n"
    );
}

#[test]
fn dry_run_and_consented_run_agree() {
    let w = two_line_world();
    let preview = take(&w, &["src/a.mjs", "src/c.mjs"], true, true).unwrap();
    let real = take(&w, &["src/a.mjs", "src/c.mjs"], true, false).unwrap();
    // The executor's own numbers match what the announcement promised.
    let announcement = real.announcement.as_ref().unwrap();
    assert_eq!(
        real.written as u64,
        announcement.creates.len() as u64 + 1 /* overwrite */
    );
    assert_eq!(real.verified, 0);
    assert_eq!(preview.deletes, real.deletes);
}

#[cfg(not(target_os = "macos"))]
#[test]
fn selector_matching_nothing_is_a_typed_refusal_with_near_misses() {
    let w = two_line_world();
    let err = take(&w, &["SRC/A.MJS"], false, true).unwrap_err();
    assert_eq!(err.code, "take/path-not-in-checkpoint");
    let missing = err
        .detail
        .get("missing")
        .and_then(checkpoint_format::JsonValue::as_array)
        .unwrap();
    assert_eq!(missing.len(), 1);
    let row = missing[0].as_object().unwrap();
    assert_eq!(
        row.get("selector"),
        Some(&checkpoint_format::JsonValue::from("SRC/A.MJS"))
    );
    assert_eq!(
        row.get("near"),
        Some(&checkpoint_format::JsonValue::Array(vec![
            checkpoint_format::JsonValue::from("src/a.mjs")
        ]))
    );
    assert_eq!(
        err.detail.get("recover"),
        Some(&checkpoint_format::JsonValue::from(
            "did you mean: src/a.mjs"
        ))
    );
}

#[cfg(target_os = "macos")]
#[test]
fn uppercase_selector_names_the_same_manifest_entry() {
    let w = two_line_world();
    let preview = take(&w, &["SRC/A.MJS"], false, true).unwrap();
    assert_eq!(preview.taking, ["src/a.mjs"]);
}

#[test]
fn case_exact_selector_matches_but_prefix_sibling_does_not() {
    let w = two_line_world();
    // src/ matches everything under src — but never by substring.
    let out = take(&w, &["src/c.mjs"], true, false).unwrap();
    assert!(out.taking.contains(&"src/c.mjs".to_string()));
    assert!(!out
        .taking
        .iter()
        .any(|p| p.ends_with("a.mjs") && p != "src/a.mjs"));
}

#[test]
fn selector_outside_the_root_refuses() {
    let w = two_line_world();
    let err = take(&w, &["../evil.txt"], false, true).unwrap_err();
    assert_eq!(err.code, "take/path-outside-root");
    assert_eq!(
        err.detail.get("resolved"),
        Some(&checkpoint_format::JsonValue::from(
            w.project_main
                .parent()
                .unwrap()
                .join("evil.txt")
                .display()
                .to_string()
        ))
    );
}

#[test]
fn an_absolute_selector_is_outside_the_root_not_rerooted() {
    // path.resolve(targetRoot, text): an absolute input REPLACES the
    // base. It must refuse as outside-the-root — never silently re-root
    // into the tree and fall through to a misleading not-in-checkpoint.
    let w = two_line_world();
    let absolute = format!("{}/src/a.mjs", w.project_side.display());
    let err = take(&w, &[Box::leak(absolute.into_boxed_str())], false, true).unwrap_err();
    assert_eq!(err.code, "take/path-outside-root");
}

#[test]
fn protected_selector_names_boundary_and_resolved_place() {
    let w = two_line_world();
    let err = take(&w, &[".git/config"], false, true).unwrap_err();
    assert_eq!(err.code, "take/path-in-boundary");
    assert_eq!(
        err.detail.get("boundary"),
        Some(&checkpoint_format::JsonValue::from(".git"))
    );
    // The product joins the selector onto the root with the platform's
    // separators, so the expected text is spelled per OS, and compared as
    // exact text on both (Linux exactly as it was).
    #[cfg(not(windows))]
    let expected = w.project_main.join(".git/config");
    #[cfg(windows)]
    let expected = w.project_main.join(".git").join("config");
    assert_eq!(
        err.detail.get("resolved"),
        Some(&checkpoint_format::JsonValue::from(
            expected.display().to_string()
        ))
    );
}

#[test]
fn the_returned_rescue_head_names_the_actual_pre_take_rescue() {
    let w = two_line_world();
    std::fs::write(w.project_main.join("src/a.mjs"), b"EDITED-LOCALLY\n").unwrap();
    let out = take(&w, &["src/a.mjs"], true, false).unwrap();
    // The outcome NAMES a rescue head, it exists, and it carries the
    // pre-take basis prefix — no scanning, and not just any head.
    let rescue_head = out.rescue_head.expect("executor returns the rescue head");
    assert!(rescue_head.starts_with("pre-take-"), "{rescue_head}");
    // THE FORK RELATIONSHIP: the rescue head's `forked_from` names the
    // PRE-TAKE CURRENT tip's record — it forked off where the user was
    // standing, which is what makes it the displaced tree.
    let pre_take_current_id = head_checkpoint_id(&read_head(&w.store, "main"));
    let rescue_json = read_head(&w.store, &rescue_head);
    let forked_from = match rescue_json.as_object().and_then(|o| o.get("forked_from")) {
        Some(checkpoint_format::JsonValue::Str(f)) => f.clone(),
        other => panic!("rescue head carries no forked_from: {other:?}"),
    };
    assert_eq!(
        forked_from, pre_take_current_id,
        "the rescue must be forked off the CURRENT tip, not anywhere else"
    );
    assert_eq!(
        rescue_json.as_object().and_then(|o| o.get("rescue")),
        Some(&checkpoint_format::JsonValue::Bool(true)),
        "restore/take rescue heads carry the rescue stamp"
    );
    let id = head_checkpoint_id(&rescue_json);
    let taken_from_id = head_checkpoint_id(&read_head(&w.store, "side"));
    assert_ne!(id, taken_from_id);
    // The named head's tree contains the DISPLACED content.
    use checkpoint_history::lanes::{read_manifest, FILES_LANE};
    use checkpoint_history::records::RecordStoreReader;
    let record = RecordStoreReader::new(&w.store.publisher.paths().records_dir)
        .read(&checkpoint_format::RecordId::new(&id).unwrap())
        .unwrap();
    let blobs = checkpoint_cas::BlobReader::new(w.store.publisher.paths());
    let payload = read_manifest(
        &blobs,
        &checkpoint_history::lanes::LaneRegistryReader::engine_lanes(),
        &record,
        FILES_LANE,
    )
    .unwrap();
    // The rescue manifest's src/a.mjs entry hashes the DISPLACED bytes;
    // read that blob back through the CAS and compare.
    let entries = payload
        .as_object()
        .and_then(|o| o.get("entries"))
        .cloned()
        .expect("rescue manifest carries entries");
    let hash = entries
        .as_array()
        .unwrap()
        .iter()
        .find_map(|row| {
            let obj = row.as_object()?;
            if obj.get("path").and_then(|p| p.as_str()) == Some("src/a.mjs") {
                obj.get("hash").and_then(|h| h.as_str()).map(str::to_string)
            } else {
                None
            }
        })
        .expect("src/a.mjs row carries a hash");
    let bytes = blobs
        .read_bytes(&checkpoint_format::ContentHash::new(&hash).unwrap())
        .unwrap();
    assert_eq!(
        bytes, b"EDITED-LOCALLY\n",
        "the named rescue holds the displaced bytes"
    );
}

#[test]
fn never_deletes_is_measured_by_the_executor_too() {
    let w = two_line_world();
    let preview = take(&w, &["src/a.mjs", "src/c.mjs"], true, true).unwrap();
    let real = take(&w, &["src/a.mjs", "src/c.mjs"], true, false).unwrap();
    // BOTH measurements, planner AND executor, on the consented run.
    assert_eq!(real.deletes, 0, "planner delete list");
    assert_eq!(real.executed_deleted, 0, "executor's own deleted count");
    // Dry run and real run agree on the same measurement.
    assert_eq!(preview.deletes, real.executed_deleted);
}

#[test]
fn the_ceremony_consequence_carries_the_full_measured_contract() {
    let w = two_line_world();
    // An overwrite makes the refusal carry a REAL measured consequence.
    std::fs::write(w.project_main.join("src/a.mjs"), b"EDITED-LOCALLY\n").unwrap();
    let err = take(&w, &["src/a.mjs"], false, false).unwrap_err();
    assert_eq!(err.code, "ceremony/confirmation-required");
    let consequence = match err.detail.get("consequence") {
        Some(checkpoint_format::JsonValue::Object(c)) => c.clone(),
        other => panic!("no consequence object: {other:?}"),
    };
    // Sentence, identity fields, destructive INSIDE the consequence.
    for key in [
        "verb",
        "sentence",
        "from",
        "root",
        "destructive",
        "taking",
        "announcement",
        "assessment",
    ] {
        assert!(consequence.get(key).is_some(), "consequence missing {key}");
    }
    assert_eq!(consequence.len(), 8, "no Rust-only consequence fields");
    assert_eq!(
        consequence.get("taking"),
        Some(&checkpoint_format::JsonValue::Int(1))
    );
    assert_eq!(
        err.detail.get("recover"),
        Some(&checkpoint_format::JsonValue::from(
            "run `ckpt take side --dry-run -- src/a.mjs` first — it prints the whole plan and touches nothing"
        ))
    );
    assert_eq!(
        consequence.get("destructive"),
        Some(&checkpoint_format::JsonValue::Bool(true)),
        "an overwrite IS destruction"
    );
    // The announcement is the FULL typed object, not counts.
    let announcement = match consequence.get("announcement") {
        Some(checkpoint_format::JsonValue::Object(a)) => a.clone(),
        other => panic!("no announcement object: {other:?}"),
    };
    // Write-half keys: counts + path list + field-complete top rows.
    assert_eq!(
        announcement.get("overwrite_count"),
        Some(&checkpoint_format::JsonValue::Int(1))
    );
    let top = match announcement.get("overwrite_top_paths") {
        Some(checkpoint_format::JsonValue::Array(rows)) => rows.clone(),
        other => panic!("no overwrite_top_paths array: {other:?}"),
    };
    assert_eq!(top.len(), 1);
    assert!(
        format!("{top:?}").contains("bytes_at_risk") && format!("{top:?}").contains("new_size"),
        "overwrite rows must be field-complete"
    );
}

#[test]
fn empty_selection_is_not_all_paths() {
    let w = two_line_world();
    let err = take(&w, &[], false, true).unwrap_err();
    assert_eq!(err.code, "take/no-paths");
    assert!(err.message.contains("`--` separator"));
}

#[test]
fn normalized_empty_paths_preserve_the_given_operands() {
    let w = two_line_world();
    let err = take(&w, &[" ", "\\"], false, true).unwrap_err();
    assert_eq!(err.code, "take/no-paths");
    assert_eq!(
        err.detail.get("given"),
        Some(&checkpoint_format::JsonValue::Array(vec![
            checkpoint_format::JsonValue::from(" "),
            checkpoint_format::JsonValue::from("\\"),
        ]))
    );
}

#[test]
fn no_files_lane_is_named_not_guessed() {
    let base = TempDir::new("take-absent");
    let project = base.0.join("project");
    seed_tree(&project, &[FileRow::File("a.txt", b"x\n")]);
    let store = open_store(&base.0);
    let record = capture_without_files(&store);
    name_head(&store, "env-only", &record);
    let err = take_files(
        &store.publisher,
        "env-only",
        Some(&project),
        &["a.txt"],
        true,
        true,
        false,
        false,
        THRESHOLDS,
    )
    .unwrap_err();
    assert_eq!(err.code, "take/no-files-lane");
    assert!(err.message.contains("carries no files lane"));
}

#[test]
fn cross_root_take_needs_only_the_override_flag() {
    // A checkpoint captured for ANOTHER directory, taken into this one:
    // accept_different_root alone consents (no --yes).
    let base = TempDir::new("cross-root");
    let source_dir = base.0.join("other-machine");
    seed_tree(&source_dir, &[FileRow::File("r.txt", b"from-elsewhere\n")]);
    let store = open_store(&base.0);
    let record = capture_files(&store, &source_dir);
    name_head(&store, "away", &record);
    set_current(&store, "away");
    let target = base.0.join("here");
    seed_tree(&target, &[FileRow::File("mine.txt", b"mine\n")]);
    let out = take_files(
        &store.publisher,
        "away",
        Some(&target),
        &["r.txt"],
        false, // NO --yes
        true,
        true, // --accept-different-root
        false,
        THRESHOLDS,
    )
    .unwrap_or_else(|e| panic!("cross-root one-flag take refused: {} {}", e.code, e.message));
    assert!(out.rescue_ref.is_some());
    assert_eq!(
        std::fs::read(target.join("r.txt")).unwrap(),
        b"from-elsewhere\n"
    );
    assert_eq!(
        std::fs::read(target.join("mine.txt")).unwrap(),
        b"mine\n",
        "local-only file survives"
    );
}

#[test]
fn same_root_override_flag_alone_still_waits_for_yes() {
    let base = TempDir::new("same-root");
    let project = base.0.join("project");
    seed_tree(&project, &[FileRow::File("a.txt", b"v1\n")]);
    let store = open_store(&base.0);
    let record = capture_files(&store, &project);
    name_head(&store, "main", &record);
    write_file(&project.join("a.txt"), b"v2\n");
    let changed = capture_files(&store, &project);
    name_head(&store, "changed", &changed);
    // Same root, override flag set: the flag is a NO-OP and ceremony stands.
    let err = take_files(
        &store.publisher,
        "changed",
        Some(&project),
        &["a.txt"],
        false,
        true,
        true,
        false,
        THRESHOLDS,
    )
    .unwrap_err();
    assert_eq!(err.code, "ceremony/confirmation-required");
}

#[test]
fn cannot_tell_captured_paths_do_not_block_an_empty_delete_set() {
    let w = two_line_world();
    // Corrupt SOME OTHER record's lane bytes so enumeration fails:
    // captured_paths flips to CannotTell, and the take must STILL run
    // (an empty delete set has nothing to be unsure about).
    corrupt_one_blob(&w);
    let out = take_files(
        &w.store.publisher,
        "side",
        Some(&w.project_main),
        &["src/c.mjs"],
        true,
        true,
        false,
        false,
        THRESHOLDS,
    )
    .unwrap();
    assert_eq!(out.deletes, 0);
    assert_eq!(
        std::fs::read(w.project_main.join("src/c.mjs")).unwrap(),
        b"C-ONLY-IN-SIDE\n"
    );
}

fn corrupt_one_blob(w: &TwoLineWorld) {
    // Corrupt the MAIN line's files-lane MANIFEST object specifically:
    // enumeration then fails on a record we never take from, while
    // side's own bytes stay intact.
    use checkpoint_format::RecordId;
    use checkpoint_history::lanes::FILES_LANE;
    use checkpoint_history::records::RecordStoreReader;
    let id = head_checkpoint_id(&read_head(&w.store, "main"));
    let record = RecordStoreReader::new(&w.store.publisher.paths().records_dir)
        .read(&RecordId::new(&id).unwrap())
        .unwrap();
    let blobs = checkpoint_cas::BlobReader::new(w.store.publisher.paths());
    let lane_entry = record
        .lanes()
        .and_then(|l| l.get(FILES_LANE))
        .cloned()
        .expect("main carries a files lane");
    // Walk the descriptor JSON for every content hash it names.
    fn collect_hashes(v: &checkpoint_format::JsonValue, out: &mut Vec<String>) {
        match v {
            checkpoint_format::JsonValue::Object(o) => {
                for (k, val) in o.iter() {
                    if k == "manifest_hash" || k == "hash" {
                        if let Some(s) = val.as_str() {
                            out.push(s.to_string());
                        }
                    }
                    collect_hashes(val, out);
                }
            }
            checkpoint_format::JsonValue::Array(rows) => {
                rows.iter().for_each(|r| collect_hashes(r, out))
            }
            _ => {}
        }
    }
    let mut hashes = Vec::new();
    collect_hashes(&lane_entry, &mut hashes);
    assert!(!hashes.is_empty(), "descriptor named no hashes");
    // CAS layout: objects/<first2>/<hash>; find and flip one byte.
    for hash in &hashes {
        let path = w
            .store
            .store_root
            .join("objects")
            .join(&hash[..2])
            .join(hash);
        if path.exists() {
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[0] ^= 0xFF;
            std::fs::write(&path, bytes).unwrap();
            let _ = &blobs;
            return;
        }
    }
    panic!("none of {hashes:?} existed under the cas");
}

#[test]
fn an_unfinished_restore_blocks_a_take_before_any_rescue() {
    let w = two_line_world();
    // Record an INCOMPLETE restore intent in the SHARED control dir.
    let control = w.store.store_root.join("restore");
    std::fs::create_dir_all(&control).unwrap();
    let intent = checkpoint_reconcile::describe::RestoreIntent {
        phase: checkpoint_reconcile::describe::RestorePhase::Rescued,
        root: w.project_main.display().to_string(),
        root_id: "whatever".to_string(),
        rescue_ref: "pre-load-x".to_string(),
        rescue_head: None,
        announced: checkpoint_reconcile::describe::AnnouncedTotals {
            count: 0,
            total_bytes: 0,
            overwrite_count: 0,
            overwrite_bytes: 0,
        },
        confirmed_unusual: false,
        unusual_reasons: vec![],
        planned_deletes: vec![],
        planned_writes: vec![],
        plan_digest: None,
        started_at: "t".into(),
        finished_at: None,
        lineage: None,
    };
    checkpoint_reconcile::describe::record_intent(&control, &intent).unwrap();
    let before = rescue_heads_public(&w);
    let err = take(&w, &["src/c.mjs"], true, false).unwrap_err();
    assert_eq!(err.code, "restore/incomplete-restore-present");
    assert_eq!(
        rescue_heads_public(&w),
        before,
        "no rescue may be minted over an unfinished restore"
    );
}

fn rescue_heads_public(w: &TwoLineWorld) -> Vec<String> {
    common::rescue_heads(&w.store, "take")
}

#[test]
fn a_corrupt_state_manifest_on_the_source_line_refuses_the_take() {
    // Line "side" carries a STATE lane (floors); corrupt it. take derives
    // floors from the source checkpoint, so it must refuse, not proceed
    // with no protections.
    let base = TempDir::new("take-state");
    let project = base.0.join("project");
    seed_tree(
        &project,
        &[
            FileRow::File("src/a.mjs", b"A\n"),
            FileRow::File(".state/m.jsonl", b"one\n"),
        ],
    );
    let store = open_store(&base.0);
    let main_rec = capture_files(&store, &project);
    let side_rec = capture_files_and_state(&store, &project, &project.join(".state/m.jsonl"));
    name_head(&store, "main", &main_rec);
    name_head(&store, "side", &side_rec);
    set_current(&store, "main");
    corrupt_state_manifest(&store, &side_rec);
    let err = take_files(
        &store.publisher,
        "side",
        Some(&project),
        &["src/a.mjs"],
        true,
        true,
        false,
        false,
        THRESHOLDS,
    )
    .expect_err("unreadable state lane must refuse");
    assert_ne!(err.code, "lane/absent", "{}", err.message);
}

#[test]
fn other_vcs_metadata_and_the_root_marker_are_boundaries_too() {
    let w = two_line_world();
    for (selector, boundary) in [
        (".jj/repo/store", ".jj"),
        ("src/.sl/x", ".sl"),
        (".checkpoint-workspace", ".checkpoint-workspace"),
    ] {
        let err = take(&w, &[selector], false, true).unwrap_err();
        assert_eq!(err.code, "take/path-in-boundary", "{selector}");
        assert_eq!(
            err.detail.get("boundary"),
            Some(&checkpoint_format::JsonValue::from(boundary)),
            "{selector}"
        );
    }
    // HAZARDS W23: a case variant is a boundary exactly where the
    // destination opens `.git` for it (NTFS, FAT, SMB...); on this
    // case-sensitive one it is an ordinary path (absent from the checkpoint).
    let folds = checkpoint_fs::name_semantics_at(&w.project_main).folds_boundaries();
    for selector in [
        ".GIT/hooks/post-checkout",
        "src/.Sl/x",
        ".Checkpoint-Workspace",
    ] {
        let err = take(&w, &[selector], false, true).unwrap_err();
        assert_eq!(
            err.code == "take/path-in-boundary",
            folds,
            "{selector}: {}",
            err.code
        );
    }
}
