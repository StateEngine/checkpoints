//! Payload envelope assembly: produces a
//! [`JsonValue`] in checkpoint-format's value model plus STRUCTURED notices
//! for the CLI to render.
//!
//! Envelope shape (canonicalization sorts keys):
//! `{root_id, captured_at, ignore:{source,patterns}, scope?, entries,
//! skipped}` where:
//! - `scope` is OMITTED ENTIRELY when the capture was whole-root
//!   so an unscoped manifest is byte-identical to pre-scope manifests;
//! - entries carry `{path, kind:"file", size, hash}` (+ `mode` ONLY when the
//!   platform observed one, `:486-487`) or `{path, kind:"link", target}`;
//! - `mode` NEVER enters any digest and there is NO mtime anywhere;
//! - content flows to the caller's publisher through [`CaptureSink`] in ONE
//!   pass per file — nothing buffers whole captures in memory here.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use checkpoint_format::error::refusal;
use checkpoint_format::{CheckpointError, JsonObject, JsonValue};
use checkpoint_fs::backend::DirHandle;
use checkpoint_fs::RootedDir;
use sha2::Digest;

pub use crate::ignore::in_selection;
use crate::ignore::{read_ignore, IgnoreSet};
use crate::stable_read::{read_buffered_reserved, RaceProbe, MAX_CAPTURE_FILE_BYTES};
use crate::stat_cache::{StatCache, StatCacheOptions};
use crate::utf16_code_unit_cmp;
use crate::walk::{Boundary, WalkBudgets, WalkEntryKind};

/// The publisher seam: content reaches the caller's store in ONE pass.
/// Called exactly once per captured file with that file's COMPLETE bytes,
/// returning the content address (sha256 hex) it published. The sink owns
/// verified deduplication and repair of corrupt content at that address.
pub trait CaptureSink {
    fn blob(&mut self, bytes: &[u8]) -> Result<String, CheckpointError>;

    /// [`Self::blob`] for bytes whose sha256 hex the caller just computed
    /// from exactly `bytes` (the stable read hashes as it streams). A sink
    /// that addresses by sha256 may take `sha256_hex` as the address and
    /// skip hashing again; the default ignores it, so a sink that does not
    /// trust it behaves exactly as before.
    fn blob_prehashed(
        &mut self,
        bytes: &[u8],
        _sha256_hex: &str,
    ) -> Result<String, CheckpointError> {
        self.blob(bytes)
    }

    /// Cheap, non-authoritative question: does the sink already hold a blob
    /// at `hash` of exactly `size` bytes? Retained for API compatibility.
    /// Capture does not use this hint: it neither proves current source
    /// content nor verifies the stored blob. Every file goes through
    /// `blob_prehashed` so the sink can verify deduplication and repair.
    fn has_blob(&mut self, _hash: &str, _size: u64) -> bool {
        false
    }
}

/// A memory-buffering sink for tests and tiny tools: every blob lands in a
/// map keyed by its sha256 hex.
#[derive(Debug, Default)]
pub struct MemorySink {
    pub blobs: BTreeMap<String, Vec<u8>>,
}

impl CaptureSink for MemorySink {
    fn blob(&mut self, bytes: &[u8]) -> Result<String, CheckpointError> {
        let mut hasher = sha2::Sha256::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        let hash: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        self.blobs.insert(hash.clone(), bytes.to_vec());
        Ok(hash)
    }

    fn has_blob(&mut self, hash: &str, size: u64) -> bool {
        self.blobs
            .get(hash)
            .is_some_and(|bytes| bytes.len() as u64 == size)
    }
}

/// The prefix of a current root identity. A legacy identity (the original recipe,
/// [`legacy_root_identity`]) is 32 bare hex characters and never has it, so
/// the two can never be equal and a legacy id is recognisable.
pub const ROOT_ID_PREFIX: &str = "r2-";

/// A stable identity for a root, so restore (and workspace policy
/// inheritance) can refuse a different one.
///
/// `r2-` plus the first 32 hex characters of sha256 over the root's CANONICAL
/// path exactly as the filesystem reports it (`std::fs::canonicalize`:
/// symlinks resolved, case as stored on disk), or over the lexically resolved
/// path when the root cannot be canonicalized (it does not exist yet). The
/// path is NOT case-folded: case-insensitivity is a property of a volume, not
/// of an OS, and folding made `proj` and `PROJ` the same root on a
/// case-sensitive one. The rule is that a false "same root" must be
/// impossible; a false "different root" only costs `--accept-different-root`.
///
/// On a case-insensitive volume the answer depends on what `canonicalize`
/// returns for a case-variant spelling. On Windows it returns the on-disk
/// casing (`GetFinalPathNameByHandle`), so variants agree. On macOS
/// `realpath(3)` is not documented to normalise case, so a variant spelling
/// may get a different identity, which is the safe direction. This has not
/// been run on either platform.
pub fn root_identity(root_path: &Path) -> String {
    let resolved = crate::walk::lexical_resolve(root_path);
    let canonical = std::fs::canonicalize(&resolved).unwrap_or(resolved);
    let mut hasher = sha2::Sha256::new();
    hasher.update(path_bytes(&canonical));
    let digest = hasher.finalize();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("{ROOT_ID_PREFIX}{}", &hex[..32])
}

#[cfg(unix)]
fn path_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes().to_vec()
}

#[cfg(not(unix))]
fn path_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().as_bytes().to_vec()
}

/// The identity older versions wrote: the first 32 hex characters of sha256
/// over the lexically resolved, LOWERCASED path. Kept to recognise old stores, never to compare
/// against: see [`is_legacy_root_identity`].
pub fn legacy_root_identity(root_path: &Path) -> String {
    let resolved = crate::walk::lexical_resolve(root_path);
    let lowered = resolved.to_string_lossy().to_lowercase();
    let mut hasher = sha2::Sha256::new();
    hasher.update(lowered.as_bytes());
    let digest = hasher.finalize();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    hex[..32].to_string()
}

/// Is `id` a case-folded legacy identity? Such an id cannot confirm that a
/// directory is the one a checkpoint was captured from (it equates
/// directories whose names differ only by case), so it is never treated as a
/// match: a restore into it needs `--accept-different-root`, and a project
/// saved under it lends no `.ckptignore` until the next save records a
/// current identity.
pub fn is_legacy_root_identity(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// ISO-8601 UTC with millisecond precision (`2026-08-22T12:34:56.789Z`). Hand-rolled civil-from-days date
/// math keeps the lane dependency-free.
pub fn iso8601_utc(t: SystemTime) -> String {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = dur.as_secs() as i64;
    checkpoint_format::iso_utc_parts(secs, dur.subsec_millis())
}

/// Normalize the caller's scope selectors, refusing rather than narrowing to
/// nothing — the exact `normalizeScopeSelectors` port
/// `None` = whole root. A blank selector stays
/// `""`, which [`in_selection`] reads as "the whole root" (the honest
/// reading of `take <ref> -- .`) — quirk preserved deliberately.
pub fn normalize_scope_selectors(
    scope: Option<Vec<String>>,
) -> Result<Option<Vec<String>>, CheckpointError> {
    let Some(raw) = scope else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Err(refusal(
            "files/empty-scope",
            "a capture scope with no paths would capture nothing; omit the scope to \
             capture the whole root",
            JsonObject::new(),
        ));
    }
    let mut selectors = Vec::with_capacity(raw.len());
    for value in raw {
        let trimmed = value.trim().to_string();
        // Accept what a shell hands over — `./AGENTS.md`, backslash paths —
        // and store the one POSIX spelling selection compares against.
        let mut normalized = trimmed.replace('\\', "/");
        if let Some(stripped) = normalized.strip_prefix("./") {
            normalized = stripped.to_string();
        }
        while normalized.ends_with('/') {
            normalized.pop();
        }
        if normalized.is_empty() && !trimmed.is_empty() {
            return Err(refusal(
                "files/bad-scope",
                "a capture scope path must name something",
                JsonObject::from([("value", JsonValue::from(value))]),
            ));
        }
        if normalized.starts_with('/') || normalized.split('/').any(|c| c == "..") {
            return Err(refusal(
                "files/scope-escapes-root",
                "a capture scope path must be relative and must not climb out of the root",
                JsonObject::from([("value", JsonValue::from(value))]),
            ));
        }
        selectors.push(normalized);
    }
    Ok(Some(selectors))
}

/// One structured row of a notice: WHAT was skipped, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeRow {
    pub path: String,
    pub kind: String,
}

/// A structured notice for the CLI to render. The library returns DATA, not
/// sentences: the
/// count in whatever message the CLI prints and the rows it lists cannot
/// disagree because both come from here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub code: &'static str,
    pub level: &'static str,
    pub total_skipped: usize,
    /// At most 8 rows shown; `total_skipped` carries the real count so the
    /// CLI can say "and N more".
    pub rows: Vec<NoticeRow>,
}

/// The capture's own notices, derived from what the walk could not claim.
/// Empty exactly when nothing was skipped.
pub fn capture_notices(skipped: &[crate::walk::SkippedRow]) -> Vec<Notice> {
    if skipped.is_empty() {
        return Vec::new();
    }
    Vec::new()
        .into_iter()
        .chain(Some(Notice {
            code: "files/special-files-skipped",
            level: "loud",
            total_skipped: skipped.len(),
            rows: skipped
                .iter()
                .take(8)
                .map(|row| NoticeRow {
                    path: row.path.clone(),
                    kind: row.kind.clone(),
                })
                .collect(),
        }))
        .collect()
}

/// The notice for mount points the walk did not enter: one row per mount,
/// kind `separate-filesystem`. Empty exactly when there were none. A mount's
/// contents belong to whoever mounted it, so they are named, not saved, and
/// never silently dropped.
pub fn mount_notices(mounts: &[String]) -> Vec<Notice> {
    if mounts.is_empty() {
        return Vec::new();
    }
    vec![Notice {
        code: "files/mount-point-skipped",
        level: "loud",
        total_skipped: mounts.len(),
        rows: mounts
            .iter()
            .take(8)
            .map(|path| NoticeRow {
                path: path.clone(),
                kind: "separate-filesystem".to_string(),
            })
            .collect(),
    }]
}

/// Everything a capture needs besides the rooted authority itself.
pub struct CaptureRequest {
    /// Another tool's store location, if one exists near/inside the root
    /// (boundary name `"checkpoint-store"`).
    pub store_root: Option<std::path::PathBuf>,
    /// Declared state-lane floor paths inside the root (boundary name
    /// `"state-lane-floor"`). DECLARED, never discovered.
    pub floor_paths: Vec<std::path::PathBuf>,
    /// An explicit ignore set; `None` reads `.ckptignore` at the root.
    pub ignore: Option<IgnoreSet>,
    /// Caller scope selectors; `None` = whole root (payload omits `scope`).
    pub scope_selectors: Option<Vec<String>>,
    /// Override for `root_id`; computed from the resolved path when absent.
    pub root_id: Option<String>,
    /// Per-file ceiling; production never lowers the shipped law.
    pub max_file_bytes: u64,
    /// Explicit walk budgets.
    pub budgets: WalkBudgets,
    /// Override for `captured_at`; wall clock when absent.
    pub captured_at: Option<String>,
}

impl Default for CaptureRequest {
    fn default() -> Self {
        CaptureRequest {
            store_root: None,
            floor_paths: Vec::new(),
            ignore: None,
            scope_selectors: None,
            root_id: None,
            max_file_bytes: MAX_CAPTURE_FILE_BYTES,
            budgets: WalkBudgets::default(),
            captured_at: None,
        }
    }
}

/// The capture result: the FILES payload envelope plus structured notices.
#[derive(Debug, Clone)]
pub struct CaptureOutcome {
    pub payload: JsonValue,
    pub notices: Vec<Notice>,
}

/// Capture a tree into a FILES payload. Every recorded file passed the
/// stability protocol ([`crate::stable_read::read_buffered`]); every blob went to `sink`
/// exactly once; the envelope is assembled as data for the STORE lane to publish.
///
/// Out-of-scope is NOT `skipped`: the walk runs
/// whole (so boundaries stay enforced and budgets bounded), then selection
/// narrows what gets READ.
pub fn capture_files<D, S, P>(
    root_path: &Path,
    root: &RootedDir<D>,
    request: CaptureRequest,
    sink: &mut S,
    probe: &P,
) -> Result<CaptureOutcome, CheckpointError>
where
    D: DirHandle + Sync,
    S: CaptureSink,
    P: RaceProbe + Sync,
{
    capture_files_cached(root_path, root, request, sink, probe, None)
}

/// Capture a rescue using the destination's restore comparison when supplied.
pub fn capture_files_for_restore<D, S, P>(
    root_path: &Path,
    root: &RootedDir<D>,
    request: CaptureRequest,
    sink: &mut S,
    probe: &P,
    apfs: Option<checkpoint_fs::apfs::ApfsBoundaryPolicy>,
) -> Result<CaptureOutcome, CheckpointError>
where
    D: DirHandle + Sync,
    S: CaptureSink,
    P: RaceProbe + Sync,
{
    capture_files_inner(root_path, root, request, sink, probe, None, apfs)
}

/// Actual read-ahead buffer capacity, including completed results and the
/// consumer's file until publication finishes. The oldest file alone may
/// add up to the configured per-file limit to guarantee progress on growth.
const READ_AHEAD_BYTES: u64 = 128 * 1024 * 1024;

/// Worker threads for the read-and-hash pipeline: the machine's
/// parallelism, capped (more threads only add contention on the one
/// consumer and on the filesystem).
fn pipeline_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 16)
}

/// [`capture_files`] with optional stat-cache recording. Every selected file
/// goes through the stable-read protocol on a bounded pool of OS threads:
/// unchanged metadata cannot prove unchanged bytes (including dirty mmap
/// pages). The sink receives the current bytes and digest for verified dedup.
/// The cache is rewritten best-effort when its recorded rows change.
pub fn capture_files_cached<D, S, P>(
    root_path: &Path,
    root: &RootedDir<D>,
    request: CaptureRequest,
    sink: &mut S,
    probe: &P,
    cache: Option<&StatCacheOptions>,
) -> Result<CaptureOutcome, CheckpointError>
where
    D: DirHandle + Sync,
    S: CaptureSink,
    P: RaceProbe + Sync,
{
    capture_files_inner(root_path, root, request, sink, probe, cache, None)
}

fn capture_files_inner<D, S, P>(
    root_path: &Path,
    root: &RootedDir<D>,
    request: CaptureRequest,
    sink: &mut S,
    probe: &P,
    cache: Option<&StatCacheOptions>,
    apfs: Option<checkpoint_fs::apfs::ApfsBoundaryPolicy>,
) -> Result<CaptureOutcome, CheckpointError>
where
    D: DirHandle + Sync,
    S: CaptureSink,
    P: RaceProbe + Sync,
{
    // NOT the machine's current ignore set — the one in force at capture.
    let ignore = match &request.ignore {
        Some(explicit) => explicit.clone(),
        None => read_ignore(root)?,
    };
    let boundary = match &request.store_root {
        Some(store_root) => Boundary::new(root_path)
            .with_store_root(store_root.clone())
            .with_floor_paths(request.floor_paths.clone()),
        None => Boundary::new(root_path).with_floor_paths(request.floor_paths.clone()),
    };

    let walked_all =
        crate::walk::restore_walk(root, &boundary, &ignore, request.budgets, false, apfs)?;
    // The tree has been listed and no file has been read: the window in which
    // a restore that began now would rewrite files under the capture (the
    // restore guard is what keeps it out; see docs/HAZARDS.md R8).
    checkpoint_format::seam::pause_point("save:walked-before-read");
    let selectors = normalize_scope_selectors(request.scope_selectors)?;
    // Out-of-scope paths are filtered BEFORE reading;
    // the scope itself is the record and goes into the manifest below.
    let selected: Vec<&crate::walk::WalkedEntry> = match &selectors {
        None => walked_all.entries.iter().collect(),
        Some(selectors) => walked_all
            .entries
            .iter()
            .filter(|entry| {
                crate::ignore::in_selection_for(
                    selectors,
                    &entry.path,
                    apfs.map(|policy| policy.names),
                )
            })
            .collect(),
    };

    // Cached metadata is historical evidence only. Every selected file is
    // read; the old table only avoids rewriting identical cache rows.
    let cache_identity = root_identity(root_path);
    let old_cache = cache.map(|options| StatCache::load(options, &cache_identity));
    let file_entries: Vec<&str> = selected
        .iter()
        .filter(|entry| matches!(entry.kind, WalkEntryKind::File { .. }))
        .map(|entry| entry.path.as_str())
        .collect();
    let max_bytes = request.max_file_bytes;
    let mut next_cache = cache.map(|options| StatCache::empty(options.racy_margin));
    let mut cache_dirty = false;
    // One slot per selected file, in file_entries order: (hash, size).
    let mut resolved: Vec<Option<(String, u64)>> = vec![None; file_entries.len()];
    // Walk-time sizes only steer admission. Actual allocation is separately
    // reserved from the fresh handle observation; stale estimates cannot
    // authorize any extra buffer capacity.
    let walk_sizes: Vec<u64> = selected
        .iter()
        .filter_map(|entry| match &entry.kind {
            WalkEntryKind::File { size, .. } => Some((*size).min(max_bytes)),
            WalkEntryKind::Link { .. } => None,
        })
        .collect();
    let file_indices: Vec<usize> = (0..file_entries.len()).collect();
    // Workers read + hash ahead of this thread, which feeds the sink in
    // walk order; bytes read ahead are bounded (see `pipeline`).
    let threads = if file_entries.len() < 2 {
        1
    } else {
        pipeline_threads()
    };
    crate::pipeline::run_buffered(
        &file_indices,
        threads,
        READ_AHEAD_BYTES,
        max_bytes,
        |&index| walk_sizes[index],
        |&index, reservation| match read_buffered_reserved(
            root,
            file_entries[index],
            max_bytes,
            probe,
            reservation,
        ) {
            Ok(Some(buffered)) => Some(Ok(buffered)),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        },
        |index, result| -> Result<(), CheckpointError> {
            // The first failure in walk order wins, deterministically.
            let buffered = result?;
            // THE SIZE RECORDED IS THE LENGTH ACTUALLY HASHED, not the walk-time belief.
            let size = buffered.bytes.len() as u64;
            // The sink owns verified deduplication and corrupt-object repair.
            // A presence/size hint cannot replace this call. Capture already
            // hashed these exact bytes, so pass that digest to the sink.
            let hash = sink.blob_prehashed(&buffered.bytes, &buffered.hash)?;
            if let (Some(next), Some(learned)) = (next_cache.as_mut(), buffered.learned) {
                // The cache value is our own streamed digest; it is only
                // recorded when the sink's address agrees with it.
                if hash == buffered.hash {
                    cache_dirty |=
                        next.remember_verified(file_entries[index], learned, old_cache.as_ref());
                }
            }
            resolved[index] = Some((hash, size));
            Ok(())
        },
    )?;

    let mut entry_rows: Vec<(String, JsonObject)> = Vec::new();
    let mut file_index = 0;
    for entry in selected {
        match &entry.kind {
            WalkEntryKind::Link { target } => {
                entry_rows.push((
                    entry.path.clone(),
                    JsonObject::from([
                        ("path", JsonValue::from(entry.path.clone())),
                        ("kind", JsonValue::from("link")),
                        ("target", JsonValue::from(target.clone())),
                    ]),
                ));
            }
            WalkEntryKind::File { mode, .. } => {
                let (hash, size) = resolved[file_index]
                    .take()
                    .expect("every selected file was resolved or the capture returned");
                file_index += 1;
                let mut row = JsonObject::from([
                    ("path", JsonValue::from(entry.path.clone())),
                    ("kind", JsonValue::from("file")),
                    (
                        "size",
                        JsonValue::from(i64::try_from(size).unwrap_or(i64::MAX)),
                    ),
                    ("hash", JsonValue::from(hash)),
                ]);
                // `mode` is included ONLY when the platform observed one —
                // an entry either carries a claim or carries none
                // NEVER folded into the hash;
                // NO mtime anywhere. The mode comes from the WALK's lstat,
                // never from the cache.
                if let Some(mode) = mode {
                    row.set("mode", JsonValue::from(*mode as i64));
                }
                entry_rows.push((entry.path.clone(), row));
            }
        }
    }
    if let (Some(options), Some(next), Some(old)) = (cache, &next_cache, &old_cache) {
        if cache_dirty || next.len() != old.len() {
            let _ = next.store(options, &cache_identity);
        }
    }
    entry_rows.sort_by(|a, b| utf16_code_unit_cmp(&a.0, &b.0));
    let entries: Vec<JsonValue> = entry_rows
        .into_iter()
        .map(|(_, row)| JsonValue::Object(row))
        .collect();

    let mut skipped_sorted = walked_all.skipped;
    skipped_sorted.sort_by(|a, b| utf16_code_unit_cmp(&a.path, &b.path));
    // RECORDED IN THE MANIFEST, sorted so two captures of the same tree
    // produce the same bytes.
    let skipped: Vec<JsonValue> = skipped_sorted
        .iter()
        .map(|row| {
            JsonValue::Object(JsonObject::from([
                ("path", JsonValue::from(row.path.clone())),
                ("kind", JsonValue::from(row.kind.clone())),
            ]))
        })
        .collect();

    let root_id = match &request.root_id {
        Some(id) => id.clone(),
        None => root_identity(root_path),
    };
    let captured_at = match &request.captured_at {
        Some(ts) => ts.clone(),
        None => iso8601_utc(SystemTime::now()),
    };

    let mut payload = JsonObject::new();
    payload.set("root_id", JsonValue::from(root_id));
    payload.set("captured_at", JsonValue::from(captured_at));
    let mut ignore_object = JsonObject::new();
    ignore_object.set(
        "source",
        match ignore.source() {
            Some(source) => JsonValue::from(source),
            None => JsonValue::Null,
        },
    );
    ignore_object.set(
        "patterns",
        JsonValue::Array(
            ignore
                .patterns()
                .iter()
                .map(|p| JsonValue::from(p.clone()))
                .collect(),
        ),
    );
    payload.set("ignore", JsonValue::Object(ignore_object));
    // OMITTED ENTIRELY WHEN THE CAPTURE WAS WHOLE-ROOT: `scope`
    // present always means a real narrowing, never a default to read past.
    if let Some(selectors) = &selectors {
        let mut scope_object = JsonObject::new();
        scope_object.set(
            "selectors",
            JsonValue::Array(
                selectors
                    .iter()
                    .map(|s| JsonValue::from(s.clone()))
                    .collect(),
            ),
        );
        payload.set("scope", JsonValue::Object(scope_object));
    }
    payload.set("entries", JsonValue::Array(entries));
    payload.set("skipped", JsonValue::Array(skipped));

    let mut notices = capture_notices(&skipped_sorted);
    notices.extend(mount_notices(&walked_all.mounts));
    if let Some(why) = &walked_all.mount_table_unreadable {
        notices.push(Notice {
            code: "files/mount-table-unreadable",
            level: "loud",
            total_skipped: 0,
            rows: vec![NoticeRow {
                path: ".".to_string(),
                kind: format!(
                    "the mount table could not be read ({why}); bind mounts of this filesystem \
                     may not be detected, other mounts are still skipped"
                ),
            }],
        });
    }
    Ok(CaptureOutcome {
        payload: JsonValue::Object(payload),
        notices,
    })
}
