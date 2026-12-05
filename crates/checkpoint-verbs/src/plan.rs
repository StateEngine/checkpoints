//! The bridge between the store's lane payloads and the restore planner.
//!
//! Planning goes THROUGH `checkpoint_reconcile::plan_reconcile`:
//! `TreeManifest::from_payload(files_lane)` + a `TreeObservation` built by
//! walking the live root exactly like capture/diff observe it + a
//! `ReconcilePolicy`. The bridge rules pinned by the plan doc:
//!
//! - `entries` are STRICT `ManifestEntry::parse` over the scope-selected
//!   payload rows — NEVER derived from effects, so chmod repair never loses
//!   its full entry list;
//! - `delete_paths` are the plan's `Effect::Delete` paths (structurally
//!   disarmed under any effective scope);
//! - `protected_by_boundary`/`inert_by_boundary` are the like-named
//!   conflicts with the boundary rendered as the pinned string the executor
//!   and renderer already speak (`checkpoint-store`, `state-lane-floor`, or
//!   the protected name itself);
//! - absolute boundary inputs (`store_root_real`, `floor_paths`) stay on
//!   the caller side; the policy receives only root-relative prefixes.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use checkpoint_capture::payload::root_identity;
use checkpoint_capture::walk::{lexical_resolve, Boundary as WalkBoundary, WalkEntryKind};
use checkpoint_capture::IgnoreSet;
use checkpoint_cas::BlobReader;
use checkpoint_format::{error, CheckpointError, ContentHash, JsonObject, JsonValue, RecordId};
use checkpoint_fs::apfs::ApfsNamePolicy;

use checkpoint_history::lanes::{read_manifest, LaneRegistryReader, FILES_LANE};
use checkpoint_history::records::RecordStoreReader;
use checkpoint_history::Error as HistoryError;
use checkpoint_reconcile::manifest::{
    ObservedEntry, SpecialEntry, SpecialKind, TreeManifest, TreeObservation,
};
use checkpoint_reconcile::plan::{plan_reconcile, Boundary, Conflict, Effect};
use checkpoint_reconcile::policy::ReconcilePolicy;

use checkpoint_reconcile::announce::{CapturedPaths, ManifestEntry};
use checkpoint_reconcile::execute::{RestorePlan, RootOverrideEvidence};
use checkpoint_store::Publisher;

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

/// Floors declared inside the restore root, resolved absolute
/// rows with a non-empty
/// string `path`, lexically resolved against `root`, kept only when strictly
/// INSIDE (a floor that IS the root is dropped — the ECMAScript comparison demands
/// `resolve(floor.path) !== resolve(root)`).
pub fn floors_inside_root(root: &Path, floors: &[JsonValue]) -> Vec<PathBuf> {
    floors_inside_root_for(root, floors, None)
}

pub(crate) fn floors_inside_root_for(
    root: &Path,
    floors: &[JsonValue],
    authority: Option<&checkpoint_reconcile::LiveTreeAuthority>,
) -> Vec<PathBuf> {
    let resolved_root = lexical_resolve(root);
    let apfs = authority.and_then(|held| held.apfs_boundary_names().map(|policy| (held, policy)));
    floors
        .iter()
        .filter_map(|floor| {
            let path = floor.as_object()?.get("path")?.as_str()?;
            if path.is_empty() {
                return None;
            }
            let resolved = lexical_resolve(Path::new(path));
            if let Some((held, policy)) = apfs {
                // Keep the declaration until its real path can be resolved.
                // Only discard a declaration of the root itself here.
                let names_root = [resolved_root.as_path(), held.root_real()]
                    .iter()
                    .any(|root| {
                        policy
                            .strip_prefix(root, &resolved)
                            .is_some_and(|rel| rel.as_os_str().is_empty())
                    });
                if names_root && held.assert_root_path(&resolved).is_ok() {
                    return None;
                }
                Some(resolved)
            } else if resolved != resolved_root && resolved.starts_with(&resolved_root) {
                Some(resolved)
            } else {
                None
            }
        })
        .collect()
}

pub(crate) fn state_floor_rows(payload: &JsonValue) -> Vec<JsonValue> {
    payload
        .as_object()
        .and_then(|object| object.get("floors"))
        .and_then(JsonValue::as_array)
        .into_iter()
        .flatten()
        .filter(|row| {
            row.as_object()
                .and_then(|object| object.get("path"))
                .and_then(JsonValue::as_str)
                .is_some_and(|path| !path.is_empty())
        })
        .cloned()
        .collect()
}

/// Open and witness the live tree through the single verbs-level authority
/// refusal policy shared by load and take.
pub(crate) fn open_authority(
    root: &Path,
) -> Result<checkpoint_reconcile::LiveTreeAuthority, CheckpointError> {
    let rooted = checkpoint_fs::PlatformRootedDir::open(root)
        .map_err(|e| error::refusal("verbs/open-failed", e.to_string(), JsonObject::new()))?;
    checkpoint_reconcile::LiveTreeAuthority::from_rooted(rooted, root)
        .map_err(|e| error::refusal("verbs/open-failed", e.to_string(), JsonObject::new()))
}

/// Compatibility path for capture-owned exact/subtree selection policy.
pub use checkpoint_capture::in_selection;

/// Case-folded "did you mean" candidates for an unmatched selector: entries
/// equal to it case-insensitively, or living directly beneath it. At most 5,
/// sorted.
pub fn near_misses(entries_paths: &[String], selector: &str) -> Vec<String> {
    near_misses_for(entries_paths, selector, None)
}

pub(crate) fn near_misses_for(
    entries_paths: &[String],
    selector: &str,
    apfs: Option<ApfsNamePolicy>,
) -> Vec<String> {
    if let Some(policy) = apfs {
        return entries_paths
            .iter()
            .filter(|path| policy.contains(selector, path))
            .take(5)
            .cloned()
            .collect();
    }
    // CASE-FOLD BOTH ARMS and keep MANIFEST order, first 5
    // the Windows answer compares lowercased
    // entry paths against the lowercased selector for equality AND the
    // dir-prefix arm alike.
    let folded = checkpoint_fs::ntfs::fold_for_ntfs(selector);
    let dir_prefix = format!("{folded}/");
    entries_paths
        .iter()
        .filter(|candidate| {
            let lower = checkpoint_fs::ntfs::fold_for_ntfs(candidate);
            lower == folded || lower.starts_with(&dir_prefix)
        })
        .take(5)
        .cloned()
        .collect()
}

/// Every path any checkpoint ever held in the named lane
/// A record without the lane
/// simply held nothing and is skipped; ANY other error means the answer is
/// incomplete, and an incomplete answer to this question is not an answer —
/// [`CapturedPaths::CannotTell`], never a confident empty set.
///
/// A records directory that does not EXIST is neither: the history reader
/// calls that "an empty store", and an empty enumerated set would make every
/// planned delete read as "never captured by any checkpoint" — an escalation
/// the caller can wave through with `--confirm-unusual` — when the truth is
/// that the evidence is gone. It REFUSES (`restore/captured-paths-absent`).
/// (A restore already holds a tip record, so reaching this means the store
/// changed underneath it or is damaged.)
pub fn captured_paths(publisher: &Publisher) -> Result<CapturedPaths, CheckpointError> {
    let paths = publisher.paths();
    if let Err(e) = std::fs::metadata(&paths.records_dir) {
        if e.kind() == std::io::ErrorKind::NotFound {
            return Err(error::refusal(
                "restore/captured-paths-absent",
                "the store's records directory is missing, so whether any path was ever captured cannot be established; refusing rather than treating every delete as never-captured",
                JsonObject::from([(
                    "records_dir",
                    JsonValue::from(paths.records_dir.display().to_string()),
                )]),
            ));
        }
    }
    let blobs = BlobReader::new(paths);
    let registry = LaneRegistryReader::engine_lanes();
    let records = RecordStoreReader::new(&paths.records_dir);
    let mut set = BTreeSet::new();

    let mut run = || -> Result<(), HistoryError> {
        for id in records.list_ids()? {
            let record_id = RecordId::new(id)?;
            let record = records.read(&record_id)?;
            match read_manifest(&blobs, &registry, &record, FILES_LANE) {
                Ok(payload) => {
                    if let Some(entries) = payload
                        .as_object()
                        .and_then(|o| o.get("entries"))
                        .and_then(JsonValue::as_array)
                    {
                        for entry in entries {
                            if let Some(path) = entry
                                .as_object()
                                .and_then(|o| o.get("path"))
                                .and_then(JsonValue::as_str)
                            {
                                set.insert(path.to_string());
                            }
                        }
                    }
                }
                Err(err) => {
                    // HANDLER: a lane genuinely absent from a record is not a
                    // failure — it held nothing. Every other error propagates
                    // to the cannot-tell handler below rather than shrinking
                    // the enumerated path set silently.
                    if err.code_string() == "lane/absent" {
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Ok(())
    };

    Ok(match run() {
        Ok(()) => CapturedPaths::Enumerated(set),
        Err(err) => CapturedPaths::CannotTell {
            reason: history_reason(&err),
        },
    })
}

/// `${error?.code ?? "error"}: ${error?.message ?? String(error)}` — the
/// cannot-tell reason spelling, over the read-side error type.
fn history_reason(err: &HistoryError) -> String {
    match err {
        HistoryError::Checkpoint(e) => format!("{}: {}", e.code, e.message),
        HistoryError::Io(e) => format!("{}: {e}", checkpoint_history::os_code(e)),
    }
}

// ---------------------------------------------------------------------------
// The shared planning composition
// ---------------------------------------------------------------------------

/// A planned restore plus the context the ceremony renders beside it.
#[derive(Clone)]
pub struct PlannedRestore {
    /// The plan the executor consumes. `source_tip` is left `None` —
    /// the caller fills it via `rescue::witness_source`.
    pub plan: RestorePlan,
    /// Scoped strays kept in place, BY NAME (`LeftAlone` conflicts).
    pub left_alone: Vec<String>,
    /// The lexically-resolved root the observation was made against.
    pub target_root: PathBuf,
    /// The files payload's own captured root id, echoed when present.
    pub files_root_id: Option<String>,
    /// The plan's wire projection from the same reconciliation pass.
    pub(crate) wire: JsonObject,
}

impl std::fmt::Debug for PlannedRestore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlannedRestore")
            .field("left_alone", &self.left_alone)
            .field("target_root", &self.target_root)
            .field("files_root_id", &self.files_root_id)
            .field("delete_paths", &self.plan.delete_paths.len())
            .field("entries", &self.plan.entries.len())
            .finish_non_exhaustive()
    }
}

/// Build a [`RestorePlan`] for the files payload onto the live tree at
/// `target_root`, through the shared reconciliation planner.
///
/// - `floor_paths`: state-lane floors, ABSOLUTE, read by the CALLER from the
///   state lane (load/take read that lane themselves);
/// - `store_root_real`: the real-resolved store root when the store lives
///   inside the planned tree, else `None`;
/// - `scope`: caller-supplied selectors (takes precedence over the payload's
///   captured scope), validated by the planner;
/// - `accept_different_root`: consents to a root-identity mismatch once.
///
/// Observation failures refuse typed `verbs/observe-failed` naming the
/// path; a malformed entry refuses the strict parser's own
/// `restore/manifest-entry-invalid`; an override emitted with an unobserved
/// side refuses `verbs/bad-root-override`.
#[allow(clippy::too_many_arguments)]
pub fn build_restore_plan(
    _publisher: &Publisher,
    files_payload: &JsonValue,
    target_root: &Path,
    authority: &checkpoint_reconcile::LiveTreeAuthority,
    store_root_real: Option<&Path>,
    floor_paths: Vec<PathBuf>,
    scope: Option<Vec<String>>,
    accept_different_root: bool,
) -> Result<PlannedRestore, CheckpointError> {
    // AUTHORITY-BOUND PLANNING: the caller acquires its
    // LiveTreeAuthority FIRST and hands the owned handle here — the plan
    // is derived from the SAME witnessed directory execution will own.
    // The publisher pins WHICH store the payload came from.
    // The checkpoint side: decoded, C5-validated, scope-checked upstream.
    let manifest = TreeManifest::from_payload(files_payload)?;

    // The dest side: the live tree observed EXACTLY like diff/tree.rs
    // observes it — boundaries before anything, empty ignore set (the
    // planner classifies strays against the ignore patterns CAPTURED WITH
    // THE MANIFEST), streaming hashes under the capture ceiling.
    let target_path = lexical_resolve(target_root);

    // BOUNDARY NAMESPACE (store alias): execution builds every path
    // from the authority's CANONICAL root (`resolve_for_unlink` joins onto
    // `root_real`). A
    // store or floor named through a symlinked ancestor would compare
    // unequal to where the unlink lands and the boundary would MISS. So the
    // boundary inputs are put in the canonical namespace ONCE, here, before
    // they are observed against, turned into prefixes, or stored in the plan.
    let real_root = authority.root_real().to_path_buf();
    let apfs_names = authority.apfs_names();
    let (store_root_real, floor_paths) =
        realize_restore_boundaries(&target_path, authority, store_root_real, &floor_paths)?;
    let store_root_real = store_root_real.as_deref();
    let observation = observe_tree_through(
        authority,
        &target_path,
        &real_root,
        store_root_real,
        &floor_paths,
    )?;

    // Absolute boundary inputs become ROOT-RELATIVE prefixes; the plan
    // itself never names an absolute path.
    let policy = ReconcilePolicy {
        scope,
        accept_different_root,
        ..restore_boundary_policy(authority, store_root_real, &floor_paths)
    };
    // Below a root that does not fold, a directory still may (`chattr +F`
    // on ext4, f2fs, tmpfs; W24). Asked only for the paths it decides: one
    // that a folded boundary protects and an exact one does not.
    let mut policy = policy;
    if policy.apfs_names.is_none() && !policy.fold_boundaries {
        let candidates = manifest
            .entries()
            .iter()
            .map(|entry| entry.path())
            .chain(observation.entries.iter().map(|entry| entry.path()))
            .filter(|rel| checkpoint_reconcile::boundary_differs_by_case(&policy, rel));
        let mut folding: Vec<String> = Vec::new();
        for rel in candidates {
            if authority.folds_under(rel) {
                let parent = rel.rsplit_once('/').map_or("", |(dir, _)| dir);
                folding.push(parent.to_string());
            }
        }
        folding.sort();
        folding.dedup();
        policy.folding_dirs = folding;
    }
    let rp = plan_reconcile(&manifest, &observation, &policy)?;

    // EFFECTIVE SELECTION: caller scope first, then the
    // scope captured with the manifest — recomputed the same way
    // plan_reconcile does.
    let effective_scope: Option<Vec<String>> = policy
        .scope
        .clone()
        .or_else(|| manifest.scope().map(<[String]>::to_vec));

    // ENTRIES LAW: strict parse of every row of the EFFECTIVE selection of
    // the raw payload — never derived from effects, so chmod repair keeps
    // its full entry list even where bytes matched and no effect row exists.
    let raw_entries = files_payload
        .as_object()
        .and_then(|o| o.get("entries"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            error::refusal(
                "restore/manifest-entry-invalid",
                "files payload carries no entries list",
                JsonObject::new(),
            )
        })?;
    let mut entries = Vec::with_capacity(raw_entries.len());
    for row in raw_entries {
        let selected = match &effective_scope {
            Some(selectors) => row
                .as_object()
                .and_then(|o| o.get("path"))
                .and_then(JsonValue::as_str)
                .is_some_and(|path| {
                    checkpoint_capture::in_selection_for(selectors, path, apfs_names)
                }),
            None => true,
        };
        if selected {
            entries.push(ManifestEntry::parse(row)?);
        }
    }

    // delete_paths := Effect::Delete paths. Under ANY effective scope the
    // delete branch is unreachable by construction (the take test proves
    // it); this projection adds no opinion of its own.
    let delete_paths: Vec<String> = rp
        .effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Delete { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect();

    // Boundary facts, rendered as the strings the executor and the
    // announcement renderer already speak (checkpoint-reconcile::resolve).
    let protected_by_boundary: Vec<(String, String)> = rp
        .conflicts
        .iter()
        .filter_map(|conflict| match conflict {
            Conflict::ProtectedByBoundary { path, boundary } => {
                Some((path.clone(), boundary_string(boundary)))
            }
            _ => None,
        })
        .collect();
    let inert_by_boundary: Vec<(String, String)> = rp
        .conflicts
        .iter()
        .filter_map(|conflict| match conflict {
            Conflict::InertByBoundary { path, boundary } => {
                Some((path.clone(), boundary_string(boundary)))
            }
            _ => None,
        })
        .collect();

    // Scoped strays kept in place, carried beside the plan BY NAME.
    let mut left_alone: Vec<String> = rp
        .conflicts
        .iter()
        .filter_map(|conflict| match conflict {
            Conflict::LeftAlone { path } => Some(path.clone()),
            _ => None,
        })
        .collect();
    left_alone.sort();

    // The different-root fact, TYPED: an override with an unobserved side
    // cannot be bound into consent evidence — refuse instead of guessing.
    let root_override = match &rp.root_override {
        None => None,
        Some(override_) => match (
            &override_.expected_root_id,
            &override_.actual_root_id,
        ) {
            (Some(expected), Some(actual)) => Some(RootOverrideEvidence {
                expected_root_id: expected.clone(),
                actual_root_id: actual.clone(),
            }),
            _ => {
                return Err(error::refusal(
                    "verbs/bad-root-override",
                    "the planner accepted a different root but could not witness both identities; refusing to build an unwitnessable plan",
                    JsonObject::from([
                        (
                            "expected_root_id",
                            nullable_str(override_.expected_root_id.as_deref()),
                        ),
                        (
                            "actual_root_id",
                            nullable_str(override_.actual_root_id.as_deref()),
                        ),
                    ]),
                ))
            }
        },
    };

    let files_root_id = files_payload
        .as_object()
        .and_then(|o| o.get("root_id"))
        .and_then(JsonValue::as_str)
        .map(str::to_string);

    let strings =
        |values: Vec<String>| JsonValue::Array(values.into_iter().map(JsonValue::from).collect());
    let create = rp
        .effects
        .iter()
        .filter(|effect| {
            matches!(
                effect,
                Effect::CreateFile { .. } | Effect::CreateLink { .. }
            )
        })
        .map(|effect| effect.path().to_string())
        .collect();
    let update = rp
        .effects
        .iter()
        .filter(|effect| matches!(effect, Effect::WriteFile { .. }))
        .map(|effect| effect.path().to_string())
        .collect();
    let chmod = rp
        .effects
        .iter()
        .filter(|effect| matches!(effect, Effect::Chmod { .. }))
        .map(|effect| effect.path().to_string())
        .collect();
    let deletes = rp
        .effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Delete { path, kind } => Some(JsonValue::Object(JsonObject::from([
                ("path", JsonValue::from(path.as_str())),
                ("kind", JsonValue::from(kind.as_str())),
            ]))),
            _ => None,
        })
        .collect();
    let protected_by_ignore = rp
        .conflicts
        .iter()
        .filter_map(|conflict| match conflict {
            Conflict::ProtectedByIgnore { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect();
    let boundary_rows = |inert: bool| {
        JsonValue::Array(
            rp.conflicts
                .iter()
                .filter_map(|conflict| match (inert, conflict) {
                    (true, Conflict::InertByBoundary { path, .. }) => {
                        Some(JsonValue::Object(JsonObject::from([
                            ("path", JsonValue::from(path.as_str())),
                            ("reason", JsonValue::from("protected boundary")),
                        ])))
                    }
                    (false, Conflict::ProtectedByBoundary { path, boundary }) => {
                        Some(JsonValue::Object(JsonObject::from([
                            ("path", JsonValue::from(path.as_str())),
                            ("boundary", JsonValue::from(boundary_string(boundary))),
                        ])))
                    }
                    _ => None,
                })
                .collect(),
        )
    };
    let wire_root_override = rp.root_override.as_ref().map_or(JsonValue::Null, |row| {
        JsonValue::Object(JsonObject::from([
            (
                "expected_root_id",
                nullable_str(row.expected_root_id.as_deref()),
            ),
            (
                "actual_root_id",
                nullable_str(row.actual_root_id.as_deref()),
            ),
            ("captured_for", nullable_str(files_root_id.as_deref())),
        ]))
    });
    let wire = JsonObject::from([
        (
            "target_root",
            JsonValue::from(target_path.display().to_string()),
        ),
        ("root_id", nullable_str(rp.root_id.as_deref())),
        ("root_override", wire_root_override),
        (
            "ignore",
            files_payload
                .as_object()
                .and_then(|payload| payload.get("ignore"))
                .cloned()
                .unwrap_or(JsonValue::Null),
        ),
        ("create", strings(create)),
        ("update", strings(update)),
        ("chmod", strings(chmod)),
        ("delete", JsonValue::Array(deletes)),
        ("left_alone", strings(left_alone.clone())),
        ("protected_by_ignore", strings(protected_by_ignore)),
        ("protected_by_boundary", boundary_rows(false)),
        ("inert_by_boundary", boundary_rows(true)),
        (
            "store_root",
            store_root_real
                .map(|path| JsonValue::from(path.display().to_string()))
                .unwrap_or(JsonValue::Null),
        ),
        (
            "floor_paths",
            JsonValue::Array(
                floor_paths
                    .iter()
                    .map(|path| JsonValue::from(path.display().to_string()))
                    .collect(),
            ),
        ),
        (
            "summary",
            JsonValue::Object(JsonObject::from([
                ("creates", JsonValue::Int(rp.summary.creates as i64)),
                ("updates", JsonValue::Int(rp.summary.updates as i64)),
                ("chmods", JsonValue::Int(rp.summary.chmods as i64)),
                ("deletes", JsonValue::Int(rp.summary.deletes as i64)),
                ("left_alone", JsonValue::Int(rp.summary.left_alone as i64)),
                ("protected", JsonValue::Int(rp.summary.protected as i64)),
            ])),
        ),
    ]);

    Ok(PlannedRestore {
        plan: RestorePlan {
            // Caller fills via rescue::witness_source / take ref resolution.
            source_tip: None,
            delete_paths,
            entries,
            store_root_real: store_root_real.map(Path::to_path_buf),
            floor_paths,
            protected_by_boundary,
            inert_by_boundary,
            root_override,
        },
        left_alone,
        target_root: target_path,
        files_root_id,
        wire,
    })
}

/// Observe the live tree through rooted authority, mirroring diff/tree.rs
/// `observe_tree`: links recorded AS LINKS and never followed, files
/// stream-hashed under the role budget with unreadable content named (never
/// treated as unchanged), specials named separately. Any observation failure
/// refuses typed `verbs/observe-failed` naming the path.
/// Observe through a handle the CALLER already owns — never open the root
/// by name again (a name can be swapped between open and walk; a witnessed
/// handle cannot).
fn observe_tree_through(
    authority: &checkpoint_reconcile::LiveTreeAuthority,
    target_path: &Path,
    real_root: &Path,
    store_root_real: Option<&Path>,
    floor_paths: &[PathBuf],
) -> Result<TreeObservation, CheckpointError> {
    let walk = || -> Result<TreeObservation, CheckpointError> {
        // An empty ignore set is a real absence: the walk must SEE ignored
        // paths so the planner can classify them against the patterns
        // captured with the manifest. The walk and every hash go THROUGH
        // the owned authority's read-only doors — the root is never
        // re-opened by name.
        let ignore = IgnoreSet::none();
        let mut boundary = WalkBoundary::new(real_root).with_floor_paths(floor_paths.to_vec());
        if let Some(store) = store_root_real {
            boundary = boundary.with_store_root(store);
        }
        let walked = authority.walk_observed(&boundary, &ignore)?;

        let mut dest = TreeObservation {
            root_id: Some(root_identity(target_path)),
            entries: Vec::with_capacity(walked.entries.len()),
            specials: Vec::with_capacity(walked.skipped.len()),
        };
        for entry in walked.entries {
            match entry.kind {
                WalkEntryKind::Link { target } => dest.entries.push(ObservedEntry::Link {
                    path: entry.path,
                    target,
                }),
                WalkEntryKind::File { size, mode } => {
                    // Stream-hash under the capture ceiling; bytes discarded.
                    let hash = match authority.hash_file_observed(&entry.path) {
                        // Existed at listing time, gone by read time: NOT
                        // PROVEN — the planner fails closed to "write it".
                        Ok(Some(hex)) => ContentHash::new(hex).ok(),
                        Ok(None) => None,
                        Err(_) => None,
                    };
                    dest.entries.push(ObservedEntry::File {
                        path: entry.path,
                        size,
                        hash,
                        mode,
                    });
                }
            }
        }
        for skipped in walked.skipped {
            dest.specials.push(SpecialEntry {
                path: skipped.path,
                kind: SpecialKind::from_capture_label(&skipped.kind),
            });
        }
        Ok(dest)
    };

    walk().map_err(|err| {
        error::refusal(
            "verbs/observe-failed",
            format!(
                "could not observe the live tree at {} ({}: {})",
                target_path.display(),
                err.code,
                err.message
            ),
            JsonObject::from([("path", JsonValue::from(target_path.display().to_string()))]),
        )
    })
}

/// The pinned boundary spellings the executor and announcement renderer
/// already speak (`checkpoint-reconcile::resolve::boundary_for`):
/// `checkpoint-store`, `state-lane-floor`, or the protected name itself.
pub(crate) fn boundary_string(boundary: &Boundary) -> String {
    match boundary {
        Boundary::ProtectedName(name) => name.clone(),
        Boundary::CheckpointStore => "checkpoint-store".to_string(),
        Boundary::StateFloor => "state-lane-floor".to_string(),
    }
}

/// Canonical form of a boundary path: the real path when it exists, else
/// the real path of its deepest existing ancestor plus the missing tail
/// (a store that does not exist yet still sits where its parent really is),
/// else the lexical path unchanged.
fn realize_boundary(path: &Path) -> PathBuf {
    let lexical = lexical_resolve(path);
    if let Ok(real) = std::fs::canonicalize(&lexical) {
        return real;
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = lexical.as_path();
    while let (Some(parent), Some(name)) = (cursor.parent(), cursor.file_name()) {
        tail.push(name.to_os_string());
        if let Ok(mut real) = std::fs::canonicalize(parent) {
            real.extend(tail.iter().rev());
            return real;
        }
        cursor = parent;
    }
    lexical
}

/// A floor is declared INSIDE the lexical target root; re-root it onto the
/// canonical root (the namespace execution compares in). A floor that is not
/// lexically under the target is realized on its own.
fn realize_floor(target_lexical: &Path, real_root: &Path, floor: &Path) -> PathBuf {
    let lexical = lexical_resolve(floor);
    match lexical.strip_prefix(target_lexical) {
        Ok(rel) => real_root.join(rel),
        Err(_) => realize_boundary(&lexical),
    }
}

mod floors;

pub(crate) fn realize_restore_boundaries(
    target_lexical: &Path,
    authority: &checkpoint_reconcile::LiveTreeAuthority,
    store: Option<&Path>,
    floors: &[PathBuf],
) -> Result<(Option<PathBuf>, Vec<PathBuf>), CheckpointError> {
    let floors = if let Some(policy) = authority.apfs_boundary_names() {
        floors::resolve_macos_floors(authority, policy, floors)?
    } else {
        floors
            .iter()
            .map(|floor| realize_floor(target_lexical, authority.root_real(), floor))
            .collect()
    };
    Ok((store.map(realize_boundary), floors))
}

pub(crate) fn restore_boundary_policy(
    authority: &checkpoint_reconcile::LiveTreeAuthority,
    store: Option<&Path>,
    floors: &[PathBuf],
) -> ReconcilePolicy {
    let mut policy = ReconcilePolicy::default().for_live_destination(authority);
    let prefix = |candidate| {
        relative_prefix(
            authority.root_real(),
            candidate,
            authority.apfs_boundary_names(),
        )
    };
    policy.store_prefix = prefix(store);
    policy.floor_prefixes = floors
        .iter()
        .filter_map(|floor| prefix(Some(floor)))
        .collect();
    policy
}

/// Root-relative POSIX prefix of `candidate` inside `root`, lexically;
/// `None` when it lives outside the planned tree. `Some("")` means the
/// candidate IS the root (everything beneath protected — the policy's own
/// reading). Mirrors diff/tree.rs.
fn relative_prefix(
    root: &Path,
    candidate: Option<&Path>,
    apfs: Option<checkpoint_fs::apfs::ApfsBoundaryPolicy>,
) -> Option<String> {
    if let Some(policy) = apfs {
        let candidate = candidate?;
        if policy.strip_prefix(candidate, root).is_some() {
            return Some(String::new());
        }
        return policy
            .strip_prefix(root, candidate)?
            .to_str()
            .map(str::to_string);
    }
    checkpoint_fs::relative_posix_prefix(root, candidate?)
}

fn nullable_str(value: Option<&str>) -> JsonValue {
    match value {
        Some(v) => JsonValue::Str(v.to_string()),
        None => JsonValue::Null,
    }
}

#[cfg(test)]
mod tests;
