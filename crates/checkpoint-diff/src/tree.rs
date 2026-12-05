//! The TREE form of diff — `diff <ref>` against the live working tree
//! (`ckpt diff <ref>`).
//!
//! # One derivation, read backwards
//!
//! This form does NOT walk the tree with its own idea of what counts. It
//! feeds the shared reconciliation planner ([`checkpoint_reconcile`]) —
//! the same decision logic `restore-files` and `take` plan with — and reads
//! the answer backwards (the mapping below):
//!
//! - [`Effect::CreateFile`] / [`Effect::CreateLink`] → row `removed`
//!   (observed:false — no tree descriptor is claimed for a path the plan
//!   would create);
//! - [`Effect::Delete`] → row `added`;
//! - [`Effect::WriteFile`] → row `changed`;
//! - [`Effect::Chmod`] → row `mode-only`;
//! - [`Effect::RewriteLink { prior_target, target }`] → row `changed` IFF
//!   `prior_target != target`; equal targets emit NOTHING. A file
//!   sitting where a link belongs carries `prior_target: ""`, which is
//!   always unequal — so kind flips collapse into ONE changed row for free.
//!
//! Planner conflicts surface as NOTICES (`NotClaimed`, `Unaddressable`),
//! never rows; `ProtectedByIgnore` populates `ignored_at_capture`
//! accounting: a path present here but ignored at capture is counted, not
//! reported as something you added.
//!
//! # Reading is not writing
//!
//! The observation layer is [`checkpoint_capture`]'s walk/stable-read
//! OBSERVATION over the live root through rooted authority: boundaries
//! (store root, floors, `.git`) checked BEFORE the captured ignore set, so
//! ignored_at_capture accounting means exactly what capture meant. Content
//! is streamed only to be hashed — nothing buffers, nothing publishes,
//! nothing writes.
//!
//! A ROOT MISMATCH IS A LOUD NOTICE naming `--accept-different-root`,
//! never a refusal: the refusal belongs to the act,
//! and this verb performs none.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use checkpoint_capture::payload::root_identity;
use checkpoint_capture::walk::{lexical_resolve, walk_tree, Boundary, WalkBudgets, WalkEntryKind};
use checkpoint_format::value::{JsonObject, JsonValue};
use checkpoint_format::{ContentHash, RecordId};
use checkpoint_fs::{ByteBudget, PlatformRootedDir};
use checkpoint_history::error::Error;
use checkpoint_history::lanes::{read_manifest_if_present, STATE_LANE};
use checkpoint_history::store::StoreReader;
use checkpoint_reconcile::manifest::{
    ObservedEntry, SpecialEntry, SpecialKind, TreeManifest, TreeObservation,
};
use checkpoint_reconcile::plan::{plan_reconcile, Conflict, DestinationMatcher, Effect};
use checkpoint_reconcile::policy::ReconcilePolicy;

use crate::budget::ResponseBudget;
use crate::compare::display_label;
use crate::config::{
    validate, Detail, DiffOptions, DIFF_SCHEMA_VERSION, HUNKS_NOT_REQUESTED, HUNKS_UNREADABLE,
    STATUS_ADDED, STATUS_CHANGED, STATUS_MODE_ONLY, STATUS_REMOVED,
};
use crate::content::{manifest_side_bytes, read_files_lane, verdict_envelope, SideBytes};
use crate::model::{
    entry_side, two_way_row, Envelope, ManifestMap, Row, RowBody, SideEntry, SideSource,
};
use crate::response::{fit_to_budget, summarize};
use crate::selection::{in_selection, normalize_selectors, utf16_cmp};
use crate::text_diff::{too_large_diff, MAX_DIFF_FILE_BYTES};

/// Which question was asked.
pub const DIFF_FORM_TREE: &str = "tree";

/// `diff <ref>` against the live working tree at `root`. The root is NEVER
/// inferred here: the caller names the directory
/// this verb then goes and reads.
///
/// Refusals: `diff/bad-detail`, `diff/bad-budget`, `diff/bad-context`,
/// resolve propagation, `diff/no-files-lane`, plus whatever the observation
/// or the planner refuse on (an unreadable directory refuses loudly — a
/// partial manifest would claim authority over a tree it never saw).
pub fn diff_tree(
    store: &StoreReader,
    from: Option<&str>,
    root: &Path,
    options: &DiffOptions,
) -> Result<JsonValue, Error> {
    validate(options)?;
    diff_tree_with_budget(
        store,
        from,
        root,
        options,
        ResponseBudget::integer(options.budget_bytes),
    )
}

pub(crate) fn diff_tree_with_budget(
    store: &StoreReader,
    from: Option<&str>,
    root: &Path,
    options: &DiffOptions,
    budget: ResponseBudget,
) -> Result<JsonValue, Error> {
    let root_path = lexical_resolve(root);

    // RESOLVED ONCE, for the same reason the other forms state it.
    let from_ref = store.resolve(from)?;
    let from_label = display_label(from, &from_ref);
    let from_payload = read_files_lane(store, &from_ref, &from_label)?;

    // ---- THE LIVE TREE, OBSERVED (never written) --------------------------
    let view = observe_tree(store, &from_ref.id, &root_path)?;
    checkpoint_format::seam::pause_point("diff:tree-observed-before-compare");

    // ---- PLANNER INVERSION -------------------------------------------------
    let source_manifest = TreeManifest::from_payload(&from_payload)?;
    let names = checkpoint_fs::name_semantics_at(&root_path);
    let policy = ReconcilePolicy {
        apfs_names: None,
        // NEVER REFUSED FOR A ROOT MISMATCH: this verb
        // writes nothing, so it compares anyway — and SAYS SO below.
        accept_different_root: true,
        store_prefix: relative_prefix(&root_path, &store.paths.root),
        floor_prefixes: relative_prefixes(&root_path, &view.floor_paths.clone()),
        // Nor is a name that collides with another by case a reason to refuse:
        // a Linux-made checkpoint with `Dir/x` and `dir/y` can still be
        // compared (the writing verbs refuse it, `prove` too; docs/HAZARDS.md
        // W8, PR #3 review 3, item 3).
        case_insensitive: false,
        // Nothing is created here, so a name Windows cannot create is only a
        // name to report, never a reason not to compare.
        ntfs_names: false,
        // The boundaries and the case-renamed-directory matcher follow the
        // tree's own filesystem (`.GIT` is project data where it does not
        // open `.git`; HAZARDS W23, W24).
        fold_boundaries: names.folds_boundaries(),
        fold_destination_dirs: names.case_insensitive,
        ..Default::default()
    };
    let plan = plan_reconcile(&source_manifest, &view.dest, &policy)?;
    // The name the tree holds for a manifest path: the path itself, or the
    // same file under a directory spelled differently by case (W17), which
    // the plan has matched to it.
    let matcher = DestinationMatcher::new(&policy, &source_manifest, &view.dest);
    let observed_name = |path: &str| -> String {
        if view.dest.get(path).is_some() {
            return path.to_string();
        }
        matcher
            .counterpart(path)
            .map(|entry| entry.path().to_string())
            .unwrap_or_else(|| path.to_string())
    };

    let mut notices: Vec<JsonObject> = Vec::new();

    if let Some(override_) = &plan.root_override {
        // LOUD, NAMING THE FLAG THE WRITING VERBS WOULD DEMAND
        let mut notice = JsonObject::new();
        notice.set("level", JsonValue::from("loud"));
        notice.set(
            "message",
            JsonValue::from(format!(
                "DIFFERENT ROOT: this checkpoint was captured for another directory ({}...), \
                 and you are comparing it with {} ({}...). Nothing is written by a diff, so it \
                 compares anyway — but `restore-files` and `take` will REFUSE this pair without \
                 --accept-different-root.",
                slice12(override_.expected_root_id.as_deref()),
                root_path.display(),
                slice12(override_.actual_root_id.as_deref()),
            )),
        );
        notices.push(notice);
    }

    // PLANNER CONFLICTS ARE NOTICES, NEVER ROWS. Only the two classes
    // that name something a person might have expected an opinion about;
    // protected/left-alone/ignore classes are accounted, not narrated.
    for conflict in &plan.conflicts {
        let message = match conflict {
            Conflict::NotClaimed { path, kind } => format!(
                "{path}: a special file this checkpoint cannot claim ({}) sits here — reported, never touched",
                kind.as_str()
            ),
            Conflict::Unaddressable { path, reason } => format!(
                "{path}: cannot be safely addressed by a restore ({reason}) — left exactly as found"
            ),
            _ => continue,
        };
        let mut notice = JsonObject::new();
        notice.set("level", JsonValue::from("loud"));
        notice.set("message", JsonValue::from(message));
        notices.push(notice);
    }

    // ---- EFFECTS -> ROWS ----------------------------------------------------
    let manifest = ManifestMap::new(&from_payload);
    let manifest_entry = |path: &str| -> SideEntry {
        let entry = manifest
            .entries
            .get(path)
            .copied()
            .expect("create/update/chmod effects always name manifest paths");
        entry_side(entry)
    };
    let mut rows: Vec<Row> = Vec::new();
    for effect in &plan.effects {
        match effect {
            // What a restore would CREATE is what this tree is MISSING
            // observed:false — no tree facts are
            // claimed for a path that does not exist here.
            Effect::CreateFile { path, .. } | Effect::CreateLink { path, .. } => {
                rows.push(two_way_row(
                    STATUS_REMOVED,
                    path,
                    manifest_entry(path),
                    SideEntry::Absent,
                ))
            }
            Effect::WriteFile { path, .. } => rows.push(two_way_row(
                STATUS_CHANGED,
                path,
                manifest_entry(path),
                tree_side(&view.dest, &view.unreadable, &observed_name(path)),
            )),
            Effect::Chmod { path, .. } => rows.push(two_way_row(
                STATUS_MODE_ONLY,
                path,
                manifest_entry(path),
                tree_side(&view.dest, &view.unreadable, &observed_name(path)),
            )),
            // Mapping: equal targets emit nothing; unequal ones
            // (including "" — a non-link sitting where the link belongs) are
            // one changed row.
            Effect::RewriteLink {
                path,
                prior_target,
                target,
            } => {
                if prior_target != target {
                    rows.push(two_way_row(
                        STATUS_CHANGED,
                        path,
                        manifest_entry(path),
                        tree_side(&view.dest, &view.unreadable, &observed_name(path)),
                    ));
                }
            }
            // What a restore would DELETE is what this tree has ADDED.
            Effect::Delete { path, .. } => rows.push(two_way_row(
                STATUS_ADDED,
                path,
                SideEntry::Absent,
                tree_side(&view.dest, &view.unreadable, path),
            )),
        }
    }

    // EVERY PATH EITHER SIDE HOLDS, so a selector
    // naming none of them can be called a typo rather than answered with a
    // confident "nothing changed". Ignored paths count as known: the
    // checkpoint had no opinion about them, which is itself an answer.
    let mut known = manifest.order.clone();
    let mut ignored_paths: Vec<String> = Vec::new();
    for conflict in &plan.conflicts {
        if let Conflict::ProtectedByIgnore { path, .. } = conflict {
            if !ignored_paths.contains(path) {
                ignored_paths.push(path.clone());
            }
        }
    }
    for effect in &plan.effects {
        if let Effect::Delete { path, .. } = effect {
            if !known.contains(path) {
                known.push(path.clone());
            }
        }
    }
    for path in &ignored_paths {
        if !known.contains(path) {
            known.push(path.clone());
        }
    }

    // ---- THE SHARED TAIL: filter, sort, ceiling, summary, hunks ------------
    let selectors = normalize_selectors(&options.paths);
    let mut matched: Vec<Row> = rows
        .into_iter()
        .filter(|row| selectors.is_empty() || in_selection(&selectors, &row.path))
        .collect();
    matched.sort_by(|a, b| utf16_cmp(&a.path, &b.path));

    for selector in &selectors {
        if selector.is_empty() {
            continue;
        }
        if known
            .iter()
            .any(|candidate| in_selection(std::slice::from_ref(selector), candidate))
        {
            continue;
        }
        let mut notice = JsonObject::new();
        notice.set("level", JsonValue::from("loud"));
        notice.set(
            "message",
            JsonValue::from(format!(
                "{selector} matches nothing on either side — check the path; a diff cannot tell you about a file neither version holds"
            )),
        );
        notices.push(notice);
    }

    // THE COUNTS, taken from the MATCHED rows.
    let mut summary = summarize(&matched, &manifest.order.clone(), &selectors);
    let ignored_in_scope = ignored_paths
        .iter()
        .filter(|candidate| selectors.is_empty() || in_selection(&selectors, candidate))
        .count();
    // Overwritten IN PLACE: key order survives, and unlike a checkpoint pair
    // a live tree HAS an ignored class.
    summary.set(
        "ignored_at_capture",
        JsonValue::Int(ignored_in_scope as i64),
    );

    // THE ROW CEILING, applied before any content is read.
    let total_matched = matched.len();
    let mut rows: Vec<Row> = std::mem::take(&mut matched);
    let rows_dropped = total_matched.saturating_sub(crate::MAX_FILE_ROWS);
    rows.truncate(crate::MAX_FILE_ROWS);
    if rows_dropped > 0 {
        let mut notice = JsonObject::new();
        notice.set("level", JsonValue::from("loud"));
        notice.set(
            "message",
            JsonValue::from(format!(
                "{rows_dropped} more differing file(s) are NOT listed — this answer stops at {} rows. Narrow it with a path after `--`.",
                crate::MAX_FILE_ROWS
            )),
        );
        notices.push(notice);
    }
    summary.set("files_listed", JsonValue::Int(rows.len() as i64));
    summary.set("files_dropped", JsonValue::Int(rows_dropped as i64));

    // HUNKS: blob content via the CAS reader, tree content via rooted
    // streaming reads — the SAME pipeline and states as the checkpoint form.
    if options.detail == Detail::Hunks {
        for row in &mut rows {
            let observed = observed_name(&row.path);
            fill_tree_row_hunks(store, &view.rooted, &view, row, &observed, options)?;
        }
    } else {
        for row in &mut rows {
            for holder in row.holders_mut() {
                holder.hunks = Vec::new();
                holder.hunks_state = Some(HUNKS_NOT_REQUESTED.to_string());
                holder.more_changes = None;
            }
        }
    }

    // Top-level key order is part of the answer's shape.
    let mut payload = JsonObject::new();
    payload.set("schema", JsonValue::Int(DIFF_SCHEMA_VERSION));
    payload.set("form", JsonValue::from(DIFF_FORM_TREE));

    let mut from_descriptor = JsonObject::new();
    from_descriptor.set("kind", JsonValue::from(from_ref.kind.as_str()));
    from_descriptor.set("ref", JsonValue::from(from_label.as_str()));
    from_descriptor.set("id", JsonValue::from(from_ref.id.as_str()));
    from_descriptor.set(
        "head",
        from_ref
            .head
            .as_deref()
            .map(JsonValue::from)
            .unwrap_or(JsonValue::Null),
    );
    from_descriptor.set("defaulted", JsonValue::Bool(from.is_none()));
    payload.set("from", JsonValue::Object(from_descriptor));

    // to:{kind:"tree", root, ref:null, id:null}.
    let mut to_descriptor = JsonObject::new();
    to_descriptor.set("kind", JsonValue::from("tree"));
    to_descriptor.set(
        "root",
        JsonValue::from(root_path.to_string_lossy().to_string()),
    );
    to_descriptor.set("ref", JsonValue::Null);
    to_descriptor.set("id", JsonValue::Null);
    payload.set("to", JsonValue::Object(to_descriptor));

    payload.set("detail_requested", JsonValue::from(options.detail.as_str()));
    payload.set(
        "selectors",
        JsonValue::Array(
            selectors
                .iter()
                .map(|s| JsonValue::from(s.as_str()))
                .collect(),
        ),
    );
    payload.set("summary", JsonValue::Object(summary));
    payload.set(
        "files",
        JsonValue::Array(rows.iter().map(Row::to_json).collect()),
    );
    payload.set(
        "notices",
        JsonValue::Array(
            notices
                .iter()
                .map(|n| JsonValue::Object(n.clone()))
                .collect(),
        ),
    );

    fit_to_budget(payload, &rows, budget)
}

// ---------------------------------------------------------------------------
// Tree observation
// ---------------------------------------------------------------------------

/// The observed live tree plus the per-path facts the walk could not hash.
struct TreeView {
    /// The single rooted authority used for both observation and later hunk
    /// reads. Retaining it prevents a pathname swap from redirecting content.
    rooted: PlatformRootedDir,
    dest: TreeObservation,
    /// rel path → errno spelling where CONTENT could not be read for hashing
    /// (metadata still succeeded, so the entry exists and is classified).
    unreadable: HashMap<String, String>,
    /// Declared state-floor paths (absolute), for boundary + policy use.
    floor_paths: Vec<PathBuf>,
}

/// Observe the live tree through rooted authority: BOUNDARIES before
/// anything else, exactly as capture walks it. The user's ignore set is
/// deliberately NOT applied here: the planner classifies stray paths against
/// the ignore patterns CAPTURED WITH THE MANIFEST (`Conflict::
/// ProtectedByIgnore`) — which is precisely where
/// `ignored_at_capture` accounting comes from. A walk that pre-filtered
/// would make ignored paths invisible and the count a permanent zero.
///
/// OBSERVATION ONLY: content streams straight into the hasher and is
/// discarded — nothing buffers whole files, nothing publishes, nothing
/// writes. A file whose content cannot be read records WHY and moves on:
/// metadata may prove CHANGED, never unchanged (manifest.rs asymmetric law).
fn observe_tree(store: &StoreReader, record_id: &str, root_path: &Path) -> Result<TreeView, Error> {
    let floor_paths = state_floor_paths(store, record_id)?;
    let rooted = PlatformRootedDir::open(root_path)?;
    // An empty ignore set is a real absence here, not silence: the walk must
    // SEE ignored paths so the planner can classify them.
    let ignore = checkpoint_capture::IgnoreSet::none();
    let boundary = Boundary::new(root_path)
        .with_store_root(store.paths.root.clone())
        .with_floor_paths(floor_paths.clone());
    let walked = walk_tree(&rooted, &boundary, &ignore, WalkBudgets::default())?;

    let mut dest = TreeObservation {
        root_id: Some(root_identity(root_path)),
        entries: Vec::with_capacity(walked.entries.len()),
        specials: Vec::with_capacity(walked.skipped.len()),
    };
    let mut unreadable: HashMap<String, String> = HashMap::new();
    // Hash every file in one pass on a bounded pool of threads. The store's
    // historical stat table never skips content reads: matching metadata
    // cannot establish that current bytes still match a saved digest.
    // No stat cache: diff hashes every file anyway (the cache never skips a
    // content read), and a diff writes nothing, the store's cache included.
    let root_id = root_identity(root_path);
    let file_paths: Vec<String> = walked
        .entries
        .iter()
        .filter(|entry| matches!(entry.kind, WalkEntryKind::File { .. }))
        .map(|entry| entry.path.clone())
        .collect();
    let file_stamps: Vec<Option<checkpoint_capture::StatStamp>> = walked
        .entries
        .iter()
        .filter(|entry| matches!(entry.kind, WalkEntryKind::File { .. }))
        .map(|entry| entry.stamp)
        .collect();
    let mut hashed = checkpoint_capture::hash_files_cached_stamped(
        root_path,
        &rooted,
        &file_paths,
        Some(&file_stamps),
        ByteBudget::FILES_CONTENT,
        &root_id,
        None,
    )
    .into_iter();
    for entry in walked.entries {
        match entry.kind {
            // Links are recorded AS LINKS and never followed — their identity
            // is their target; no content read exists for them.
            WalkEntryKind::Link { target } => dest.entries.push(ObservedEntry::Link {
                path: entry.path,
                target,
            }),
            WalkEntryKind::File { size, mode } => {
                // Stream-hash under the capture ceiling; bytes are DISCARDED.
                let hash = match hashed.next().expect("one outcome per walked file") {
                    Ok(Some(hex)) => ContentHash::new(hex).ok(),
                    // Existed at listing time, gone by read time: named, not
                    // treated as unchanged (absent is not unreadable, but both
                    // fail closed to "changed" in the planner).
                    Ok(None) => {
                        unreadable.insert(entry.path.clone(), "ENOENT".to_string());
                        None
                    }
                    Err(error) => {
                        // CheckpointError io codes ARE the errno
                        // spellings ("EACCES", …) — the pinned vocabulary of
                        // checkpoint-format's os_code table.
                        unreadable.insert(entry.path.clone(), error.code.to_string());
                        None
                    }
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
    Ok(TreeView {
        rooted,
        dest,
        unreadable,
        floor_paths,
    })
}

/// Declared state-lane floors. A checkpoint WITHOUT a state lane declares no
/// floors; a state lane that is present but unreadable is an ERROR, not an
/// empty set (a lenient read here once dropped the
/// protections a corrupt lane carried). A readable payload with no usable
/// `floors` array declares none,
/// as before.
fn state_floor_paths(store: &StoreReader, record_id: &str) -> Result<Vec<PathBuf>, Error> {
    let id = RecordId::new(record_id.to_string())?;
    let record = store.records.read(&id)?;
    let Some(payload) =
        read_manifest_if_present(&store.blobs, &store.registry, &record, STATE_LANE)?
    else {
        return Ok(Vec::new());
    };
    let floors = (|| {
        payload
            .as_object()?
            .get("floors")?
            .as_array()?
            .iter()
            .map(|floor| {
                let path = floor.as_object()?.get("path")?.as_str()?;
                Some(PathBuf::from(path))
            })
            .collect::<Option<Vec<PathBuf>>>()
    })();
    Ok(floors.unwrap_or_default())
}

// ---------------------------------------------------------------------------
// Rows' tree sides + hunks
// ---------------------------------------------------------------------------

/// The tree's own facts about one path: NO HASH until
/// the hunks read the content — null there means NOT COMPUTED, a different
/// fact from a manifest entry with no hash, and `source:"tree"` is what tells
/// them apart. Where the content could not even be hashed at observation
/// time the marker is `unreadable:<errno>` instead of a silent null.
fn tree_side(
    dest: &TreeObservation,
    unreadable: &HashMap<String, String>,
    path: &str,
) -> SideEntry {
    // An unreadable observation is a SEPARATE key on an
    // otherwise-null side — never a hash marker ("absent is not unreadable"
    // is this package's oldest law). A present entry's hash stays null until
    // the hunk leg actually reads its bytes.
    let raced_away = unreadable.get(path);
    match (dest.get(path), raced_away) {
        (_, Some(code)) => SideEntry::Present {
            kind: String::new(),
            size: None,
            hash: None,
            mode: None,
            target: None,
            source: SideSource::Tree,
            unreadable: Some(code.clone()),
        },
        (Some(ObservedEntry::File { size, .. }), None) => SideEntry::Present {
            kind: "file".to_string(),
            size: Some(i64::try_from(*size).unwrap_or(i64::MAX)),
            hash: None,
            mode: None, // the tree side carries no mode fact
            target: None,
            source: SideSource::Tree,
            unreadable: None,
        },
        (Some(ObservedEntry::Link { target, .. }), None) => SideEntry::Present {
            kind: "link".to_string(),
            size: None,
            hash: None,
            mode: None,
            target: Some(target.clone()),
            source: SideSource::Tree,
            unreadable: None,
        },
        (None, _) => {
            // The plan saw it; the observation raced it away — that case is
            // the `Some(code)` arm above (absent is not unreadable). Reaching
            // HERE means the planner claimed a path the observation never
            // held, which its own walk already refuses; Absent keeps the
            // compiler total without inventing a fact.
            SideEntry::Absent
        }
    }
}

/// The hunks for one tree-form row (`hunksFor`, tree
/// arms included): every failure to read is its own verdict. The manifest
/// side reads through the CAS; the tree side reads through rooted authority,
/// and its hash is recorded ONLY because the bytes were read anyway
/// (MUTANT:tree-side-hash-never-recorded).
fn fill_tree_row_hunks(
    store: &StoreReader,
    rooted: &PlatformRootedDir,
    view: &TreeView,
    row: &mut Row,
    observed: &str,
    options: &DiffOptions,
) -> Result<(), Error> {
    let path = row.path.clone();
    let RowBody::TwoWay {
        status,
        from,
        holder,
    } = &mut row.body
    else {
        return Ok(()); // tree rows are always two-way
    };
    if status == STATUS_MODE_ONLY {
        holder.set_mode_only();
        return Ok(());
    }

    // The manifest side first, as before: its verdict answers before the
    // tree is looked at. A side over the line-diff ceiling is not read.
    let from_bytes = match manifest_side_bytes(store, from)? {
        SideBytes::Verdict(state, detail) => {
            holder.assign_envelope(verdict_envelope(state, detail));
            return Ok(());
        }
        side => side,
    };

    let mut to_bytes = SideBytes::Bytes(Vec::new());
    if let SideEntry::Present {
        kind,
        size,
        hash,
        target,
        ..
    } = &mut holder.to
    {
        // An unreadable tree fact was recorded at observation time: the read
        // verdict says so WITHOUT attempting a second look
        if let Some(code) = view.unreadable.get(observed) {
            holder.assign_envelope(unreadable_envelope(&format!(
                "{path} could not be read from the tree ({code})"
            )));
            return Ok(());
        }
        let unreadable = |code: &str| {
            unreadable_envelope(&format!("{path} could not be read from the tree ({code})"))
        };
        let over = |bytes: u64| usize::try_from(bytes).map_or(true, |b| b > MAX_DIFF_FILE_BYTES);
        if kind == "link" {
            to_bytes =
                SideBytes::Bytes(format!("{}\n", target.clone().unwrap_or_default()).into_bytes());
        } else {
            if size.is_some_and(|s| u64::try_from(s).is_ok_and(over)) {
                // Over the ceiling when observed: hashed as it streams, so
                // its hash is still reported, but never held whole.
                match rooted.hash_file_streaming(observed, ByteBudget::FILES_CONTENT) {
                    Ok(Some((streamed, hex))) if over(streamed.bytes) => {
                        *hash = Some(hex);
                        to_bytes = SideBytes::TooLarge;
                    }
                    // It shrank since the observation: read it below.
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        holder.assign_envelope(unreadable("ENOENT"));
                        return Ok(());
                    }
                    Err(error) => {
                        holder.assign_envelope(unreadable(error.code));
                        return Ok(());
                    }
                }
            }
            if !matches!(to_bytes, SideBytes::TooLarge) {
                match rooted.read_file_bounded(observed, ByteBudget::FILES_CONTENT) {
                    Ok(Some(bytes)) => {
                        *hash = Some(checkpoint_format::sha256_hex(&bytes));
                        to_bytes = SideBytes::Bytes(bytes);
                    }
                    Ok(None) => {
                        holder.assign_envelope(unreadable("ENOENT"));
                        return Ok(());
                    }
                    Err(error) => {
                        holder.assign_envelope(unreadable(error.code));
                        return Ok(());
                    }
                }
            }
        }
    }

    let (SideBytes::Bytes(from_bytes), SideBytes::Bytes(to_bytes)) = (from_bytes, to_bytes) else {
        holder.assign_envelope(Envelope::from(too_large_diff()));
        return Ok(());
    };
    let diff = crate::text_diff::diff_file_content(
        &from_bytes,
        &to_bytes,
        usize::try_from(options.context.max(0)).unwrap_or(0),
        options.max_rows,
    );
    holder.assign_envelope(Envelope::from(diff));
    Ok(())
}

fn unreadable_envelope(detail: &str) -> Envelope {
    Envelope {
        hunks: Vec::new(),
        state: HUNKS_UNREADABLE,
        more_changes: None,
        detail: Some(detail.to_string()),
        content: None,
        final_newline: None,
    }
}

// ---------------------------------------------------------------------------
// Path plumbing
// ---------------------------------------------------------------------------

/// Root-relative prefix of `candidate` inside `root`, lexically; `None` when
/// it lives outside the planned tree. `Some("")` means the candidate IS the
/// root (everything beneath is protected — the policy's own reading).
fn relative_prefix(root: &Path, candidate: &Path) -> Option<String> {
    checkpoint_fs::relative_posix_prefix(root, candidate)
}

fn relative_prefixes(root: &Path, candidates: &[PathBuf]) -> Vec<String> {
    candidates
        .iter()
        .filter_map(|candidate| relative_prefix(root, candidate))
        .collect()
}

/// `String(x ?? "").slice(0, 12)` — the root-id truncation the notice uses.
fn slice12(value: Option<&str>) -> String {
    value
        .unwrap_or_default()
        .get(..12)
        .unwrap_or("")
        .to_string()
}
