use std::path::{Path, PathBuf};

use checkpoint_format::{JsonObject, JsonValue};
use checkpoint_fs::apfs::ApfsNamePolicy;
use checkpoint_history::records::RecordStoreReader;
use checkpoint_reconcile::LiveTreeAuthority;
use checkpoint_store::Publisher;

use crate::plan::{
    boundary_string, floors_inside_root_for, near_misses_for, realize_restore_boundaries,
    restore_boundary_policy, state_floor_rows,
};
use crate::rescue_core::witness_source;
use checkpoint_capture::in_selection_for;

use super::{flatten, refuse};

pub(super) struct Selection {
    pub(super) per_selector: Vec<(String, usize)>,
    /// The manifest paths being taken (sorted).
    pub(super) taking: Vec<String>,
}

pub(super) struct ResolvedReference {
    pub(super) id: checkpoint_format::RecordId,
    pub(super) kind: &'static str,
    pub(super) head: Option<String>,
}

/// Turn what the user typed into manifest-shaped relative paths.
///
/// THREE refusals, each naming a different mistake: outside the root is
/// not a path in this tree at all; inside a protected boundary is one
/// this engine never writes; (in select) a path the checkpoint does not
/// hold.
pub(super) fn normalize_selectors(
    paths: &[&str],
    target_root: &Path,
    store_root: &Path,
    floor_paths: &[PathBuf],
    fold_names: bool,
    authority: Option<&LiveTreeAuthority>,
) -> Result<Vec<String>, checkpoint_format::CheckpointError> {
    let apfs = authority.and_then(LiveTreeAuthority::apfs_names);
    let boundaries = if let Some(held) = authority.filter(|_| apfs.is_some()) {
        let (store, floors) =
            realize_restore_boundaries(target_root, held, Some(store_root), floor_paths)?;
        Some(restore_boundary_policy(held, store.as_deref(), &floors))
    } else {
        None
    };
    let mut selectors: Vec<String> = Vec::new();
    for raw in paths {
        let text = raw.trim().trim_end_matches(['/', '\\']);
        if text.is_empty() {
            continue;
        }
        // path.resolve(targetRoot, text): an ABSOLUTE input REPLACES
        // the base, so it lands wherever it points — outside this take.
        let resolved: PathBuf = if Path::new(text).is_absolute() {
            checkpoint_capture::walk::lexical_resolve(Path::new(text))
        } else if apfs.is_some() {
            checkpoint_capture::walk::lexical_resolve(&target_root.join(text))
        } else {
            let joined = format!("{}/{}", target_root.display(), text);
            checkpoint_capture::walk::lexical_resolve(Path::new(&joined))
        };
        let relative = resolved.strip_prefix(target_root).ok().or_else(|| {
            let held = authority?;
            let policy = apfs?;
            let rel = policy
                .strip_boundary_prefix(target_root, &resolved)
                .or_else(|| policy.strip_boundary_prefix(held.root_real(), &resolved))?;
            // Only the root portion has to exist. Opening the selected file
            // would reject a valid take that needs to create it.
            let prefix = resolved.ancestors().nth(rel.components().count())?;
            held.assert_root_path(prefix).ok()?;
            Some(rel)
        });
        let rel = match relative {
            Some(rel) => rel.to_string_lossy(),
            None => return Err(refuse(
                "take/path-outside-root",
                format!(
                    "{raw} is not inside {}, so it is not a path this take could write",
                    target_root.display()
                ),
                JsonObject::from([
                    ("path", JsonValue::from(*raw)),
                    ("resolved", JsonValue::from(resolved.display().to_string())),
                    ("root", JsonValue::from(target_root.display().to_string())),
                    (
                        "recover",
                        JsonValue::from(
                            "name paths relative to the root you are taking into, or pass --root",
                        ),
                    ),
                ]),
            )),
        };
        // `resolved` rather than the raw text: a boundary is a PLACE, and
        // the same check the plan and the executor make decides here.
        let normalized = rel.replace('\\', "/");
        let boundary = if let Some(boundaries) = &boundaries {
            boundaries
                .boundary_for(&normalized)
                .as_ref()
                .map(boundary_string)
        } else {
            lexical_boundary(store_root, floor_paths, target_root, &resolved, fold_names)
        };
        if let Some(b) = boundary {
            return Err(refuse(
                "take/path-in-boundary",
                format!("{raw} is inside a protected boundary ({b}) and ckpt never writes there"),
                JsonObject::from([
                    ("path", JsonValue::from(*raw)),
                    ("boundary", JsonValue::from(b)),
                    ("resolved", JsonValue::from(resolved.display().to_string())),
                ]),
            ));
        }
        if !selectors.contains(&normalized) {
            selectors.push(normalized);
        }
    }
    if selectors.is_empty() {
        return Err(refuse(
            "take/no-paths",
            "every path given to take was empty",
            JsonObject::from([(
                "given",
                JsonValue::Array(paths.iter().map(|path| JsonValue::from(*path)).collect()),
            )]),
        ));
    }
    Ok(selectors)
}

/// Lexical protected-place verdict over the resolved candidate (store root
/// → floors → protected metadata names), matching capture-side ordering.
fn lexical_boundary(
    store_root: &Path,
    floor_paths: &[PathBuf],
    root: &Path,
    resolved: &Path,
    fold_names: bool,
) -> Option<String> {
    if let Ok(rest) = resolved.strip_prefix(store_root) {
        if !rest.as_os_str().is_empty() || resolved == store_root && store_root.starts_with(root) {
            return Some("checkpoint-store".to_string());
        }
    }
    for floor in floor_paths {
        if resolved == floor || resolved.starts_with(floor) {
            return Some("state-lane-floor".to_string());
        }
    }
    // Scan RELATIVE segments only (path.relative(root, resolved)):
    // an ancestor directory literally named .git above the project must
    // never make every selector refuse. In any case where the destination folds names, as the plan (W23).
    if let Ok(rel) = resolved.strip_prefix(root) {
        let rel: Vec<String> = rel
            .components()
            .map(|component| component.as_os_str().to_string_lossy().into_owned())
            .collect();
        let rel = rel.join("/");
        let protected = if fold_names {
            checkpoint_fs::ntfs::protected_metadata_name_any_case(&rel)
        } else {
            checkpoint_format::layout::protected_metadata_name(&rel)
        };
        if let Some(name) = protected {
            return Some(name.to_string());
        }
    }
    None
}

fn payload_entry_paths(payload: &JsonValue) -> Vec<String> {
    match payload {
        JsonValue::Object(obj) => match obj.get("entries") {
            Some(JsonValue::Array(rows)) => rows
                .iter()
                .filter_map(|row| match row {
                    JsonValue::Object(o) => match o.get("path") {
                        Some(JsonValue::Str(p)) => Some(p.clone()),
                        _ => None,
                    },
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// Which manifest paths the selectors name — and a REFUSAL for any
/// selector that names none. A selector matching nothing is a typo or the
/// wrong ref; doing nothing quietly would leave a take reporting success
/// having taken three of the four files it was asked for. The near-miss
/// list is why this is a door rather than a wall.
pub(super) fn select_entries(
    payload: &JsonValue,
    selectors: &[String],
    lenient: bool,
    apfs: Option<ApfsNamePolicy>,
) -> Result<Selection, checkpoint_format::CheckpointError> {
    let all_paths = payload_entry_paths(payload);
    let mut per_selector: Vec<(String, usize)> = Vec::new();
    let mut taking: Vec<String> = Vec::new();
    let mut empty: Vec<(String, Vec<String>)> = Vec::new();
    for selector in selectors {
        let matched: Vec<&String> = all_paths
            .iter()
            .filter(|p| in_selection_for(std::slice::from_ref(selector), p, apfs))
            .collect();
        per_selector.push((selector.clone(), matched.len()));
        if matched.is_empty() {
            empty.push((
                selector.clone(),
                near_misses_for(&all_paths, selector, apfs),
            ));
            continue;
        }
        for path in matched {
            if !taking.contains(path) {
                taking.push(path.clone());
            }
        }
    }
    // `lenient` is the `--abort` of a take: a path the take created is not in
    // the rescue copy, which is a fact to report (it is left alone), not a typo.
    if !empty.is_empty() && !lenient {
        let names: Vec<String> = empty
            .iter()
            .map(|(s, _)| {
                if s.is_empty() {
                    ".".to_string()
                } else {
                    s.clone()
                }
            })
            .collect();
        let recover = if empty.iter().any(|(_, near)| !near.is_empty()) {
            let suggestions: Vec<String> = empty
                .iter()
                .flat_map(|(_, near)| near.iter().cloned())
                .take(5)
                .collect();
            format!("did you mean: {}", suggestions.join(", "))
        } else {
            "`ckpt show <ref> --json` lists what that checkpoint holds".to_string()
        };
        return Err(refuse(
            "take/path-not-in-checkpoint",
            format!(
                "{} path(s) you asked for are not in that checkpoint: {}",
                empty.len(),
                names.join(", ")
            ),
            JsonObject::from([
                (
                    "missing",
                    JsonValue::Array(
                        empty
                            .iter()
                            .map(|(selector, near)| {
                                JsonValue::Object(JsonObject::from([
                                    ("selector", JsonValue::from(selector.as_str())),
                                    (
                                        "near",
                                        JsonValue::Array(
                                            near.iter()
                                                .map(|path| JsonValue::from(path.as_str()))
                                                .collect(),
                                        ),
                                    ),
                                ]))
                            })
                            .collect(),
                    ),
                ),
                ("recover", JsonValue::from(recover)),
            ]),
        ));
    }
    taking.sort();
    Ok(Selection {
        per_selector,
        taking,
    })
}

/// Reference resolution: a HEAD NAME first, then a record id / hex
/// serial prefix.
pub(super) fn resolve_reference(
    publisher: &Publisher,
    reference: &str,
) -> Result<ResolvedReference, checkpoint_format::CheckpointError> {
    use checkpoint_history::heads::HeadStoreReader;
    let reader = HeadStoreReader::new(
        &publisher.paths().heads_dir,
        &publisher.paths().current_file,
    );
    if reader.exists(reference).map_err(flatten)? {
        let head = reader.read(reference).map_err(flatten)?;
        let id = checkpoint_format::RecordId::from_json_field(
            head.as_object().and_then(|head| head.get("checkpoint_id")),
        )?;
        return Ok(ResolvedReference {
            id,
            kind: "head",
            head: Some(reference.to_string()),
        });
    }
    let id = RecordStoreReader::new(&publisher.paths().records_dir)
        .resolve(reference)
        .map_err(flatten)?;
    Ok(ResolvedReference {
        id,
        kind: "checkpoint",
        head: None,
    })
}

/// `<head>@<record-id>` when a head currently names the resolved record;
/// `None` for raw serial/id takes (they pin no tip).
pub(super) fn head_witness(
    publisher: &Publisher,
    reference: &str,
    resolved_id: &str,
) -> Result<Option<String>, checkpoint_format::CheckpointError> {
    use checkpoint_history::heads::HeadStoreReader;
    let reader = HeadStoreReader::new(
        &publisher.paths().heads_dir,
        &publisher.paths().current_file,
    );
    if !reader.exists(reference).map_err(flatten)? {
        return Ok(None);
    }
    let head = reader.read(reference).map_err(flatten)?;
    let points_here = json_field_str(&head, "checkpoint_id").is_some_and(|id| id == resolved_id);
    if points_here {
        Ok(Some(witness_source(&publisher.paths().root, reference)?))
    } else {
        Ok(None)
    }
}

pub(super) fn state_floors(
    blobs: &checkpoint_cas::BlobReader,
    registry: &checkpoint_history::lanes::LaneRegistryReader,
    record: &checkpoint_format::records::CheckpointRecord,
    target_root: &Path,
    authority: Option<&LiveTreeAuthority>,
) -> Result<Vec<PathBuf>, checkpoint_format::CheckpointError> {
    // A checkpoint WITHOUT a state lane declares no floors; a state lane
    // that exists but cannot be read refuses rather than dropping them.
    match checkpoint_history::lanes::read_manifest_if_present(
        blobs,
        registry,
        record,
        checkpoint_history::lanes::STATE_LANE,
    )
    .map_err(flatten)?
    {
        Some(state_payload) => Ok(floors_inside_root_for(
            target_root,
            &state_floor_rows(&state_payload),
            authority,
        )),
        None => Ok(Vec::new()),
    }
}

fn json_field_str(value: &JsonValue, key: &str) -> Option<String> {
    match value.as_object()?.get(key) {
        Some(JsonValue::Str(s)) => Some(s.clone()),
        _ => None,
    }
}
