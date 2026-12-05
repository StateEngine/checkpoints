use checkpoint_format::{JsonObject, JsonValue};

// ---------------------------------------------------------------------------
// CASE COLLISIONS (restore torture law 5). PLANNER RUNGS called DIRECTLY
// (`checkpoint_reconcile::plan_reconcile`; this crate's dependency edge
// allows it), then the case-sensitive executor half.
// ---------------------------------------------------------------------------

/// A minimal files payload holding the given entry paths — entries that
/// fold together on a case-insensitive destination.
fn collision_payload(paths: &[&str]) -> JsonValue {
    let entry = |path: &str| {
        JsonValue::Object(JsonObject::from([
            ("path", JsonValue::from(path)),
            ("kind", JsonValue::from("file")),
            (
                "hash",
                JsonValue::from("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
            ),
            ("size", JsonValue::Int(3)),
        ]))
    };
    JsonValue::Object(JsonObject::from([
        (
            "ignore",
            JsonValue::Object(JsonObject::from([("patterns", JsonValue::Array(vec![]))])),
        ),
        (
            "entries",
            JsonValue::Array(paths.iter().map(|p| entry(p)).collect()),
        ),
    ]))
}

/// Rung (a): under a case-INSENSITIVE policy the pure planner refuses with
/// typed `files/case-collision` BEFORE any per-entry planning, and the
/// detail NAMES the folded group — parsed as JSON and asserted EXACTLY.
///
/// Detail shape (read back from checkpoint-reconcile plan.rs, the actual
/// emitted shape): `detail` is `{collisions: [{folded, paths}]}` — one
/// object per adjacent folded pair, `paths` holding exactly the two
/// colliding manifest names. (The shorthand `detail["paths"]` corresponds
/// to `detail["collisions"][0]["paths"]`; asserted against the shape the
/// planner really emits.)
#[test]
fn case_collision_planner_refuses_and_names_the_folded_group() {
    use checkpoint_reconcile::manifest::TreeManifest;
    use checkpoint_reconcile::plan::plan_reconcile;
    use checkpoint_reconcile::policy::ReconcilePolicy;

    let manifest =
        TreeManifest::from_payload(&collision_payload(&["Flag.txt", "flag.txt"])).unwrap();
    // Minimal observation: nothing on the dest side can change the folded
    // collision verdict, which fires before per-entry planning.
    let observation = checkpoint_reconcile::manifest::TreeObservation::empty();
    let policy = ReconcilePolicy {
        apfs_names: None,
        case_insensitive: true,
        ..ReconcilePolicy::default()
    };
    let err = plan_reconcile(&manifest, &observation, &policy).unwrap_err();
    assert_eq!(err.code, "files/case-collision", "got {}", err.message);

    // EXACT GROUP: one collision row, paths EXACTLY the two folded names.
    let collisions = err
        .detail
        .get("collisions")
        .and_then(|c| c.as_array())
        .unwrap_or_else(|| panic!("detail carries no collisions array: {:?}", err.detail));
    assert_eq!(collisions.len(), 1, "exactly one group: {collisions:?}");
    let group = collisions[0].as_object().expect("group is an object");
    let named: Vec<&str> = group
        .get("paths")
        .and_then(|p| p.as_array())
        .expect("group names its paths")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(named, vec!["Flag.txt".to_string(), "flag.txt".to_string()]);
}

/// Rung (a2), second fixture: FOUR paths folding into TWO groups — the
/// detail must name BOTH groups, each with its full pair.
#[test]
fn case_collision_two_groups_both_named_with_all_four_paths() {
    use checkpoint_reconcile::manifest::TreeManifest;
    use checkpoint_reconcile::plan::plan_reconcile;
    use checkpoint_reconcile::policy::ReconcilePolicy;

    let manifest =
        TreeManifest::from_payload(&collision_payload(&["A.txt", "a.txt", "B.txt", "b.txt"]))
            .unwrap();
    let observation = checkpoint_reconcile::manifest::TreeObservation::empty();
    let policy = ReconcilePolicy {
        apfs_names: None,
        case_insensitive: true,
        ..ReconcilePolicy::default()
    };
    let err = plan_reconcile(&manifest, &observation, &policy).unwrap_err();
    assert_eq!(err.code, "files/case-collision", "got {}", err.message);
    let collisions = err
        .detail
        .get("collisions")
        .and_then(|c| c.as_array())
        .unwrap_or_else(|| panic!("detail carries no collisions array: {:?}", err.detail));
    // BOTH groups present; the planner sorts by folded name, so a-group
    // then b-group, each listing BOTH of its members.
    let groups: Vec<(String, Vec<String>)> = collisions
        .iter()
        .map(|g| {
            let o = g.as_object().expect("group is an object");
            (
                o.get("folded")
                    .and_then(|f| f.as_str())
                    .unwrap_or_default()
                    .to_string(),
                o.get("paths")
                    .and_then(|p| p.as_array())
                    .expect("group names its paths")
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect::<Vec<String>>(),
            )
        })
        .collect();
    assert_eq!(
        groups,
        vec![
            (
                "a.txt".to_string(),
                vec!["A.txt".to_string(), "a.txt".to_string()]
            ),
            (
                "b.txt".to_string(),
                vec!["B.txt".to_string(), "b.txt".to_string()]
            ),
        ],
        "both folded groups must be named with all four paths"
    );
}

/// Rung (b) — CONTROL: the SAME manifest under the case-SENSITIVE policy
/// plans OK and keeps BOTH entries distinct (two create effects).
#[test]
fn case_collision_control_plans_ok_keeping_both_distinct() {
    use checkpoint_reconcile::manifest::TreeManifest;
    use checkpoint_reconcile::plan::{plan_reconcile, Effect};
    use checkpoint_reconcile::policy::ReconcilePolicy;

    let manifest =
        TreeManifest::from_payload(&collision_payload(&["Flag.txt", "flag.txt"])).unwrap();
    let observation = checkpoint_reconcile::manifest::TreeObservation::empty();
    let policy = ReconcilePolicy {
        apfs_names: None,
        case_insensitive: false,
        fold_destination_dirs: false,
        ..ReconcilePolicy::default()
    };
    let rp = plan_reconcile(&manifest, &observation, &policy).unwrap();
    let mut created: Vec<String> = rp
        .effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::CreateFile { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect();
    created.sort();
    assert_eq!(
        created,
        vec!["Flag.txt".to_string(), "flag.txt".to_string()]
    );
}

/// EXECUTOR HALF: on THIS (case-sensitive) platform two entries differing
/// only in case are TWO DISTINCT FILES, each restored BYTE-CORRECT against
/// ITS OWN digest, through the real executor and the real CAS reader.
///
/// The POSIX leg exercises distinct names. Windows folds case, and the
/// conservative macOS policy also refuses pairs on either APFS image.
#[cfg(not(any(windows, target_os = "macos")))]
#[test]
fn case_collision_stays_distinct_on_case_sensitive_platforms() {
    use checkpoint_reconcile::announce::ManifestEntry;
    use checkpoint_reconcile::execute::{confirm_plan, execute_restore, RestorePlan};

    use super::common::TempDir;
    use super::support::{args, authority, put_blob, FakeRescue, THRESHOLDS};

    let upper = b"FLAG UPPER BYTES";
    let lower = b"flag lower bytes";
    // A real store holding both blobs; the executor reads content ONLY
    // through BlobReader.
    let store = TempDir::new("casecoll-store");
    let upper_hash = put_blob(&store.0, upper);
    let lower_hash = put_blob(&store.0, lower);

    let p = TempDir::new("casecoll");
    let plan = RestorePlan {
        source_tip: None,
        root_override: None,
        delete_paths: vec![],
        entries: vec![
            ManifestEntry::File {
                path: "Flag.txt".into(),
                digest: upper_hash.clone(),
                size: upper.len() as u64,
                mode: None,
            },
            ManifestEntry::File {
                path: "flag.txt".into(),
                digest: lower_hash.clone(),
                size: lower.len() as u64,
                mode: None,
            },
        ],
        store_root_real: None,
        floor_paths: vec![],
        protected_by_boundary: vec![],
        inert_by_boundary: vec![],
    };
    let auth = authority(&p.0);
    let control = p.0.join("control");
    std::fs::create_dir_all(&control).unwrap();
    let token = confirm_plan(&auth, &plan, None, THRESHOLDS, true).unwrap();
    let blobs = checkpoint_cas::BlobReader::new(&checkpoint_format::layout(&store.0));
    let outcome = execute_restore::<FakeRescue>(
        &auth,
        &plan,
        &args(&control),
        Some(&token),
        Some(&FakeRescue),
        Some(&blobs),
        None,
        THRESHOLDS,
    )
    .unwrap();

    // BOTH landed, as WRITES (creates), not folded into one another.
    let mut written = outcome.written.clone();
    written.sort();
    assert_eq!(
        written,
        vec!["Flag.txt".to_string(), "flag.txt".to_string()]
    );
    // Byte-correct PER NAME: each file carries its OWN entry's bytes.
    assert_eq!(std::fs::read(p.0.join("Flag.txt")).unwrap(), upper);
    assert_eq!(std::fs::read(p.0.join("flag.txt")).unwrap(), lower);
}
