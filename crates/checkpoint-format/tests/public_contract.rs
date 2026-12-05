use checkpoint_format::canonical::{canonical_bytes, canonicalize, stringify_json};
use checkpoint_format::parse::parse_json;
use checkpoint_format::{ApiNumber, CheckpointError, JsonObject, JsonValue, RecordId};

#[test]
fn api_number_is_finite_public_and_never_canonical_entity_data() {
    let constructor: fn(f64) -> Option<ApiNumber> = ApiNumber::finite;
    assert!(constructor(f64::NAN).is_none());
    assert!(constructor(f64::INFINITY).is_none());
    assert!(constructor(f64::NEG_INFINITY).is_none());

    let value = JsonValue::ApiNumber(constructor(42.0).unwrap());
    assert_eq!(value.as_api_number().unwrap().get(), 42.0);
    for error in [canonicalize(&value), stringify_json(&value)] {
        let error = error.unwrap_err();
        assert_eq!(error.code, "canonical/api-number");
        assert_eq!(
            error.message,
            "canonical encoding refuses an API-only number at $"
        );
        assert_eq!(error.detail.get("path"), Some(&JsonValue::from("$")));
        assert_eq!(error.detail.get("value"), Some(&JsonValue::from("42")));
    }
}

#[test]
fn api_compact_serializer_is_explicit_and_cannot_relax_persistence() {
    let number = checkpoint_format::ApiNumber::finite(1.5).unwrap();
    let value = checkpoint_format::JsonValue::Object(checkpoint_format::JsonObject::from([(
        "requested_bytes",
        checkpoint_format::JsonValue::ApiNumber(number),
    )]));
    assert_eq!(
        checkpoint_format::stringify_api_json(&value).unwrap(),
        r#"{"requested_bytes":1.5}"#
    );
    assert_eq!(
        checkpoint_format::stringify_json(&value).unwrap_err().code,
        "canonical/api-number"
    );
    assert_eq!(
        checkpoint_format::canonicalize(&value).unwrap_err().code,
        "canonical/api-number"
    );
}

#[test]
fn persisted_parser_never_constructs_api_numbers_and_existing_bytes_stay_exact() {
    fn assert_no_api_number(value: &JsonValue) {
        match value {
            JsonValue::ApiNumber(_) => panic!("persisted parser constructed an API number"),
            JsonValue::Array(entries) => entries.iter().for_each(assert_no_api_number),
            JsonValue::Object(object) => object.iter().for_each(|(_, v)| assert_no_api_number(v)),
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::Str(_) => {}
        }
    }

    let parsed = parse_json(r#"{"z":[0,42,9007199254740991],"a":{"ok":true}}"#).unwrap();
    assert_no_api_number(&parsed);
    assert_eq!(
        stringify_json(&parsed).unwrap(),
        r#"{"z":[0,42,9007199254740991],"a":{"ok":true}}"#
    );
    assert_eq!(
        canonicalize(&parsed).unwrap(),
        r#"{"a":{"ok":true},"z":[0,42,9007199254740991]}"#
    );
    assert!(parse_json("9007199254740992").is_err());

    let hand_built = JsonValue::Object(JsonObject::from([
        ("a", JsonValue::Int(1)),
        ("b", JsonValue::from("same bytes")),
    ]));
    assert_eq!(
        canonicalize(&hand_built).unwrap(),
        r#"{"a":1,"b":"same bytes"}"#
    );
}

#[test]
fn plain_json_number_policy_round_trips_without_relaxing_canonical_entities() {
    let _: fn(&str) -> Result<JsonValue, CheckpointError> = checkpoint_format::parse_plain_json;
    let _: fn(&JsonValue) -> Result<String, CheckpointError> =
        checkpoint_format::stringify_plain_json;
    let parsed = checkpoint_format::parse_plain_json(
        r#"{"safe":42,"fraction":1.25,"large":9007199254740992}"#,
    )
    .unwrap();
    let object = parsed.as_object().unwrap();
    assert_eq!(object.get("safe"), Some(&JsonValue::Int(42)));
    assert_eq!(
        object
            .get("fraction")
            .and_then(JsonValue::as_api_number)
            .unwrap()
            .get(),
        1.25
    );
    assert_eq!(
        object
            .get("large")
            .and_then(JsonValue::as_api_number)
            .unwrap()
            .get(),
        9_007_199_254_740_992.0
    );
    assert_eq!(
        checkpoint_format::stringify_plain_json(&parsed).unwrap(),
        r#"{"safe":42,"fraction":1.25,"large":9007199254740992}"#
    );
    for result in [
        checkpoint_format::stringify_json(&parsed),
        checkpoint_format::canonicalize(&parsed),
    ] {
        assert_eq!(result.unwrap_err().code, "canonical/api-number");
    }
    assert_eq!(
        canonical_bytes(&parsed).unwrap_err().code,
        "canonical/api-number"
    );
    assert_eq!(
        checkpoint_format::parse_json("1.25").unwrap_err().code,
        "canonical/non-integer"
    );
    assert_eq!(
        checkpoint_format::parse_json("9007199254740992")
            .unwrap_err()
            .code,
        "canonical/unsafe-integer"
    );
}

#[test]
fn plain_json_rejects_nonfinite_overflow_with_exact_detail() {
    let error = checkpoint_format::parse_plain_json(r#"{"age_ms":1e400}"#).unwrap_err();
    assert_eq!(error.code, "json/non-finite-number");
    assert_eq!(
        error.message,
        "plain JSON refuses a non-finite number at $.age_ms"
    );
    assert_eq!(error.detail.len(), 2);
    assert_eq!(error.detail.get("path"), Some(&JsonValue::from("$.age_ms")));
    assert_eq!(
        error.detail.get("value"),
        Some(&JsonValue::from("Infinity"))
    );
}

#[test]
fn plain_json_call_sites_are_firewalled_to_format_gc_receipts_and_api_contexts() {
    fn visit(root: &std::path::Path, files: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit(&path, files);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                files.push(path);
            }
        }
    }

    let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .unwrap();
    let mut files = Vec::new();
    visit(&workspace.join("crates"), &mut files);
    let format_boundary = [
        "crates/checkpoint-format/src/canonical.rs",
        "crates/checkpoint-format/src/lib.rs",
        "crates/checkpoint-format/src/parse.rs",
        "crates/checkpoint-format/tests/public_contract.rs",
    ];
    let mut receipt_parser_present = false;
    for path in files {
        let rel = path
            .strip_prefix(workspace)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(&path).unwrap();
        if text.contains("parse_plain_json") {
            receipt_parser_present |= rel == "crates/checkpoint-integrity/src/receipts.rs";
            assert!(
                format_boundary.contains(&rel.as_ref())
                    || rel == "crates/checkpoint-integrity/src/receipts.rs"
                    || rel.starts_with("crates/checkpoint-store/src/gc/")
                    || matches!(
                        rel.as_ref(),
                        "crates/checkpoint-store/tests/gc/receipts.rs"
                            | "crates/checkpoint-store/tests/gc/core.rs"
                            | "crates/checkpoint-cli/tests/cli/gc/output.rs"
                            | "crates/checkpoint-cli/tests/cli/gc/safety.rs"
                    ),
                "unapproved plain parser call site: {rel}"
            );
        }
        if text.contains("stringify_plain_json") {
            assert!(
                format_boundary.contains(&rel.as_ref())
                    || rel.starts_with("crates/checkpoint-store/src/gc/")
                    || matches!(
                        rel.as_ref(),
                        "crates/checkpoint-store/tests/gc/receipts.rs"
                            | "crates/checkpoint-store/tests/gc/core.rs"
                            | "crates/checkpoint-store/tests/crash_seams_gc.rs"
                    ),
                "unapproved plain writer call site: {rel}"
            );
        }
    }
    assert!(
        receipt_parser_present,
        "GC receipt parser is not using the plain-JSON boundary"
    );
}

#[test]
fn persisted_record_id_field_owner_is_public_and_typed() {
    let constructor: fn(Option<&JsonValue>) -> Result<RecordId, CheckpointError> =
        RecordId::from_json_field;
    let error = constructor(Some(&JsonValue::Bool(false))).unwrap_err();
    assert_eq!(error.code, "record/bad-id");
    assert_eq!(error.message, "not a checkpoint id: false");
    assert_eq!(error.detail.get("id"), Some(&JsonValue::Bool(false)));
}

#[test]
fn verb_pause_surfaces_are_exact() {
    assert_eq!(
        checkpoint_format::seam::LOAD_PAUSE_POINTS,
        &["load:planned-before-confirm"]
    );
    assert!(checkpoint_format::seam::PAUSE_POINTS.contains(&"load:planned-before-confirm"));
    assert_eq!(
        checkpoint_format::seam::TAKE_PAUSE_POINTS,
        &["take:planned-before-confirm"]
    );
    assert!(checkpoint_format::seam::PAUSE_POINTS.contains(&"take:planned-before-confirm"));
    assert_eq!(
        checkpoint_format::seam::DIFF_PAUSE_POINTS,
        &["diff:tree-observed-before-compare"]
    );
    assert!(checkpoint_format::seam::PAUSE_POINTS.contains(&"diff:tree-observed-before-compare"));
    assert_eq!(
        checkpoint_format::seam::SAVE_PAUSE_POINTS,
        &[
            "save:captured-before-lock",
            "save:walked-before-read",
            "store:lock-held-before-work"
        ]
    );
    assert!(checkpoint_format::seam::PAUSE_POINTS.contains(&"store:lock-held-before-work"));
    assert!(checkpoint_format::seam::PAUSE_POINTS.contains(&"save:walked-before-read"));
    assert!(checkpoint_format::seam::PAUSE_POINTS.contains(&"save:captured-before-lock"));
    assert_eq!(
        checkpoint_format::seam::RESTORE_PAUSE_POINTS,
        &[
            "restore:resolved-before-unlink",
            "restore:verified-before-removal",
            "restore:guard-held-before-record-read",
            "restore:guard-held-before-admission",
            "restore:rescued-before-intent",
            "restore:written-before-verify"
        ]
    );
    assert!(checkpoint_format::seam::PAUSE_POINTS.contains(&"restore:rescued-before-intent"));
    assert!(checkpoint_format::seam::PAUSE_POINTS.contains(&"restore:resolved-before-unlink"));
    assert_eq!(
        checkpoint_format::seam::APFS_RESTORE_PAUSE_POINTS,
        &["fs:staged-before-replace"]
    );
    assert!(checkpoint_format::seam::PAUSE_POINTS.contains(&"fs:staged-before-replace"));
    assert_eq!(
        checkpoint_format::seam::FS_BACKEND_PAUSE_POINTS,
        &[
            "fs:rename-prepared-before-call",
            "fs:enumerate-opened-before-read"
        ]
    );
    for name in checkpoint_format::seam::FS_BACKEND_PAUSE_POINTS {
        assert!(checkpoint_format::seam::PAUSE_POINTS.contains(name));
    }
    assert_eq!(
        checkpoint_format::seam::WS_PAUSE_POINTS,
        &[
            "ws-reclaim:deleting-recorded-before-delete",
            "ws-reclaim:contents-deleted-git-standing",
            "ws-reclaim:intent-recorded-before-rename"
        ]
    );
    assert!(checkpoint_format::seam::PAUSE_POINTS
        .contains(&"ws-reclaim:deleting-recorded-before-delete"));
    assert_eq!(
        checkpoint_format::seam::GC_PAUSE_POINTS,
        &[
            "gc:authority-opened-before-lock",
            "gc:lock-bound-before-mark",
            "gc:authority-opened-before-mark",
            "gc:marked-before-plan",
            "gc:planned-before-receipts",
            "gc:transition-staged-before-unlink",
            "gc:transition-validated-before-restore",
            "gc:recovery-preflight-complete-before-publish",
            "gc:recovery-target-published"
        ]
    );
}
