//! Phase 5 — the WRITE PASS: resolve-before-touch, links written as links,
//! content through staged-write + rename, modes never silently collapsed.
//!
//! THE ONE EFFECT ENGINE: the constructive applications below —
//! link creation/replacement, content publication (bounded read → digest
//! revalidation → staged atomic rename-over with pre-rename fchmod), and
//! mode repairs — go through `checkpoint_reconcile::engine::apply_effect`,
//! live site minted by this run's authority — the EXACT implementation
//! prove's scratch rehearsal runs. Everything else
//! here is live-only policy per the shared-core responsibility map
//! containment
//! resolution before each write, verify-first measurement, mode-verdict
//! classification, refusal-code wrapping by failure origin, and the crash
//! seam at its pinned position after each publishing effect.

use crate::engine::{BlobSource as EngineBlobSource, MaterializeEffect};
use checkpoint_cas::BlobReader;
use checkpoint_format::error::refusal;
use checkpoint_format::{CheckpointError, ContentHash, JsonObject, JsonValue};
use checkpoint_fs::{Existing, ExistingGuard};

use super::{apfs::EffectPaths, crash_point, refuse, Site};
use crate::announce::ManifestEntry;
use crate::describe::{measure_content, RestoreIntent, RestorePhase};

// THE ONE CONSOLIDATED CONSTANT (engine.rs:53-56): the live pass derives
// its mode observability from the same definition prove's engine uses — no
// second cfg spelling left anywhere on the constructive path.
use crate::engine::MODE_OBSERVABLE;

/// The blob port for effects that provably never read bytes (link
/// publishes, mode sets). A file effect can NEVER reach this port: the
/// `restore/no-blobs` refusal fires first on the file path, preserving the
/// pinned position of that check. If a future bug routed a file here, the
/// typed refusal below fails loudly instead of inventing bytes.
struct NoBlobsAtThisSite;

impl EngineBlobSource for &NoBlobsAtThisSite {
    fn read_blob(&self, _hash: &ContentHash) -> Result<Vec<u8>, CheckpointError> {
        Err(refusal(
            "restore/no-blobs",
            "restoring content needs a blob store",
            JsonObject::new(),
        ))
    }
}

/// THE CAS PORT (review F2: no certification flags exist — the engine
/// validates EVERY publication unconditionally; this port's own internal
/// re-hash simply makes the engine's second pass a cheap no-op in practice
/// while keeping cas/* refusal spellings byte-exact on its failures).
struct CasBlobs<'a>(&'a BlobReader);

impl EngineBlobSource for &CasBlobs<'_> {
    fn read_blob(&self, hash: &ContentHash) -> Result<Vec<u8>, CheckpointError> {
        self.0.read_bytes(hash)
    }
}

/// The write pass's five outcome buckets.
pub(crate) struct WritePassOutcome {
    pub(crate) written: Vec<String>,
    pub(crate) verified: Vec<String>,
    pub(crate) mode_repaired: Vec<String>,
    /// THREE MODE NUMBERS, NOT ONE: a path the platform
    /// could not ask about is NEVER reported as verified.
    pub(crate) mode_unclaimed: Vec<String>,
    pub(crate) mode_unenforceable: Vec<String>,
}

pub(crate) fn phase_write_pass(
    site: &Site<'_>,
    intent: &mut RestoreIntent,
    blobs: Option<&BlobReader>,
) -> Result<WritePassOutcome, CheckpointError> {
    // ---- 3. WRITE PASS
    site.authority.revalidate_binding().map_err(|e| {
        refuse(
            "restore/root-identity-changed",
            e.to_string(),
            JsonObject::new(),
        )
    })?;
    intent.phase = RestorePhase::Writing;
    crate::describe::record_intent_at(site.control, intent)?;
    crash_point("restore:deletes-done-writes-pending");

    let mut written = Vec::new();
    let mut verified = Vec::new();
    let mut mode_repaired = Vec::new();
    let mut mode_unclaimed = Vec::new();
    let mut mode_unenforceable = Vec::new();
    let paths = site.effect_paths();

    let entries = &site.plan.entries;
    let mut cursor = 0;
    while cursor < entries.len() {
        let entry = &entries[cursor];
        let rel = entry.path();
        if site.skipped_writes.contains(rel) {
            cursor += 1;
            continue;
        }
        cursor += 1;

        if let ManifestEntry::Link { target, .. } = entry {
            // LINKS ARE BARRIERS: they run alone, in manifest order, between
            // runs of file writes.
            let destination = paths.path(rel, true)?;
            guard_write(site, &paths, destination)?;
            // THE ENGINE: create_symlink unlinks-for-replace AS THE THING IT
            // IS; a DIRECTORY in the way is a typed refusal, never a removal.
            let effect = MaterializeEffect::PublishLink {
                path: destination.to_string(),
                target: target.clone(),
            };
            paths.apply_write(rel, &effect, |before_effect| {
                let replace_guard = replace_guard(site, destination)?;
                site.authority
                    .publish_effect(
                        &&NoBlobsAtThisSite,
                        &effect,
                        Some(&replace_guard as ExistingGuard<'_>),
                        before_effect,
                    )
                    .map_err(|failure| {
                        if let Some(half_done) = half_done_refusal(site, &failure.error) {
                            return half_done;
                        }
                        match failure.origin {
                            _ if failure.error.code == "restore/changed-after-rescue" => {
                                failure.error
                            }
                            crate::engine::Origin::LinkCreate => refusal(
                                "restore/link-unwritable",
                                failure.error.to_string(),
                                JsonObject::new(),
                            ),
                            _ => failure.error,
                        }
                    })
                    .map(|_| ())
            })?;
            written.push(rel.to_string());
            crash_point("restore:mid-write");
            continue;
        }

        // A FILE RUN: this entry plus every following file entry up to the
        // next link. Skipped entries inside the run are passed over exactly
        // as above.
        let mut run: Vec<&ManifestEntry> = vec![entry];
        while let Some(next) = entries.get(cursor) {
            if matches!(next, ManifestEntry::Link { .. }) {
                break;
            }
            cursor += 1;
            if !site.skipped_writes.contains(next.path()) {
                run.push(next);
            }
        }

        // Concurrency is only sound when no run member's path is a proper
        // ancestor of another's: then each file's write touches a disjoint
        // set of names, and the only shared state is directories that
        // `ensure_dir_all` creates race-safely. A hostile manifest that
        // names `a` and `a/b` keeps the strictly sequential semantics.
        // APFS preflight already checked all writable paths together, with
        // both APFS keys and the live bindings.
        let threads = if site.apfs.is_some() || run_is_disjoint(&run) {
            crate::engine::default_write_threads()
        } else {
            1
        };
        let results = crate::engine::run_pool(&run, threads, |entry| {
            let result = write_one_file(site, &paths, blobs, entry);
            let failed = result.is_err();
            (result, failed)
        });
        // Fold in MANIFEST ORDER; the first error (the lowest-indexed one,
        // exactly the sequential stop point) is the pass's error.
        for (entry, result) in run.iter().zip(results) {
            let Some(result) = result else { break };
            let rel = entry.path().to_string();
            match result? {
                FileOutcome::Written => written.push(rel),
                FileOutcome::Skipped => {}
                FileOutcome::Verified { mode } => {
                    match mode {
                        ModeBucket::Repaired => mode_repaired.push(rel.clone()),
                        ModeBucket::Unclaimed => mode_unclaimed.push(rel.clone()),
                        ModeBucket::Unenforceable => mode_unenforceable.push(rel.clone()),
                        ModeBucket::Match => {}
                    }
                    verified.push(rel);
                }
            }
        }
    }
    Ok(WritePassOutcome {
        written,
        verified,
        mode_repaired,
        mode_unclaimed,
        mode_unenforceable,
    })
}

/// Which mode bucket a verified-in-place file landed in.
enum ModeBucket {
    Match,
    Repaired,
    Unclaimed,
    Unenforceable,
}

/// What the write pass did for one file entry.
enum FileOutcome {
    /// Content was published (counts as `written`).
    Written,
    /// The bytes already agreed; `mode` is the mode verdict's bucket.
    Verified { mode: ModeBucket },
    /// Not a file entry: nothing to do (kept total, like the old `continue`).
    Skipped,
}

/// The FILESYSTEM'S OWN ANSWER, one write away from the syscall: judge where
/// this write may land, creating missing parents through the owned handle
/// after the ancestor checks. Every refusal keeps its pinned code.
fn guard_write(site: &Site<'_>, paths: &EffectPaths<'_>, rel: &str) -> Result<(), CheckpointError> {
    match crate::write::resolve_for_write(
        site.authority,
        rel,
        site.plan.store_root_real.as_deref(),
        &site.plan.floor_paths,
        &|parent| paths.ensure_parents(parent),
    )
    .map_err(|e| {
        refusal(
            "restore/write-resolve-failed",
            e.to_string(),
            JsonObject::new(),
        )
    })? {
        crate::write::WriteResolution::Escaped { .. } => Err(refuse(
            "restore/write-link-escape",
            format!("refusing to write {rel}: it resolves outside the restore root"),
            JsonObject::new(),
        )),
        crate::write::WriteResolution::Protected { boundary, .. } => Err(refuse(
            "restore/write-boundary-escape",
            format!(
                "refusing to write {rel}: it resolves inside a protected boundary ({boundary})"
            ),
            JsonObject::new(),
        )),
        crate::write::WriteResolution::Refused { error } => Err(error),
        // Ok / NeedsCreate (post-consent creation already ran)
        _ => Ok(()),
    }
}

/// The filesystem layer stopped a replacement half way: the old file or link
/// was removed (after the last look had matched it to the rescue) and the new
/// one is not at its name. Say, in the restore's own words, what is where and
/// how to finish. `None` for any other error.
fn half_done_refusal(site: &Site<'_>, error: &CheckpointError) -> Option<CheckpointError> {
    if error.code != "fs/replaced-half-done" {
        return None;
    }
    let path = error
        .detail
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or("the file");
    let newcomer = match error.detail.get("newcomer").and_then(|v| v.as_str()) {
        Some("not-the-checked-content") => {
            " That other file is not what the rescue holds; the new rescue that the command \
             below takes first includes it, so nothing in it is lost either."
        }
        Some("same-as-checked") => " That other file has the content of the file that was removed.",
        _ => "",
    };
    let waiting_staged = error.detail.get("staged").and_then(|v| v.as_str());
    let staged_note = match waiting_staged {
        Some(staged) => format!(
            " The staged file {staged} is not part of any checkpoint: when you run the command \
             below it is counted among the files that are not in the checkpoint, and is rescued \
             before anything is deleted."
        ),
        None => String::new(),
    };
    let message = format!(
        "{} The old content was checked against the rescue taken before this restore began and \
         matched it before it was removed, so its exact bytes are in that rescue (the head named \
         at the end of this message).{newcomer}{staged_note} {} finishes the job: it takes a \
         new rescue of the tree as it is now and writes {path} again.",
        error.message.trim_end(),
        site.resolve_with,
    );
    let mut refused = refusal("restore/replaced-half-done", message, error.detail.clone());
    refused
        .detail
        .set("resolve_with", JsonValue::from(site.resolve_with.as_str()));
    Some(refused)
}

/// The last look at what a write replaces: the file or link at `rel` must be
/// what the rescue holds (`rescue_check.rs`). There is no unguarded replace:
/// a run without the rescue's table refuses (the old resume renamed over the
/// name, H133).
fn replace_guard<'s>(
    site: &'s Site<'_>,
    rel: &'s str,
) -> Result<impl Fn(Existing<'_>) -> Result<(), CheckpointError> + 's, CheckpointError> {
    let rescued = site.rescued.ok_or_else(no_rescue_table)?;
    Ok(move |existing: Existing<'_>| {
        super::rescue_check::check(rescued, rel, existing, "replace", &site.resolve_with)
    })
}

/// The refusal of a delete or replace asked for with no rescue table: never
/// reached by `execute_restore`, which takes the rescue first; restated so no
/// path acts unchecked.
pub(super) fn no_rescue_table() -> CheckpointError {
    refusal(
        "restore/no-rescue-table",
        "refusing to delete or replace a file without knowing what the rescue holds",
        JsonObject::new(),
    )
}

/// Whether a run of file entries may be written concurrently: no path equals
/// or sits beneath another's (compared case-folded, so a case-insensitive
/// filesystem cannot turn two names into one racing file).
fn run_is_disjoint(run: &[&ManifestEntry]) -> bool {
    // The same fold the planner refuses collisions with (NTFS's, per code
    // point), so the two checks cannot disagree about which names are one.
    let key =
        |rel: &str| checkpoint_fs::ntfs::fold_for_ntfs(rel.replace('\\', "/").trim_matches('/'));
    let mut seen = std::collections::HashSet::with_capacity(run.len());
    for entry in run {
        if !seen.insert(key(entry.path())) {
            return false;
        }
    }
    run.iter().all(|entry| {
        let full = key(entry.path());
        full.match_indices('/')
            .all(|(at, _)| !seen.contains(&full[..at]))
    })
}

/// One file entry, start to finish: guard, verify-first, then (only if the
/// bytes disagree) publish through THE ENGINE. Self-contained so the pass
/// can run disjoint entries on several threads; the crash seam fires right
/// after each publishing effect, as it always has (an armed seam forces the
/// pool inline, so the seam still sees one effect at a time).
fn write_one_file(
    site: &Site<'_>,
    paths: &EffectPaths<'_>,
    blobs: Option<&BlobReader>,
    entry: &ManifestEntry,
) -> Result<FileOutcome, CheckpointError> {
    let rel = paths.path(entry.path(), true)?;
    guard_write(site, paths, rel)?;
    let ManifestEntry::File {
        digest, size, mode, ..
    } = entry
    else {
        // A manifest LINK is rewritten as a link by the caller and never
        // reaches here (typed, not unreachable!).
        return Ok(FileOutcome::Skipped);
    };

    // INDEPENDENT of any plan: verify by digest at this site too. Not after a
    // failed durability barrier: the bytes may read correctly from the page
    // cache while the disk holds something else (H132), so every file is
    // written again.
    if !site.rewrite_files && matches!(measure_content(site.rooted, rel, digest), Ok(true)) {
        // THE BYTES AGREE AND THE FILE MAY STILL BE WRONG (mode).
        let meta = site.rooted.metadata(rel).map_err(|e| {
            refusal(
                "restore/mode-observe-failed",
                e.to_string(),
                JsonObject::new(),
            )
        })?;
        // THREE MODE NUMBERS, NOT ONE: repaired / never-recorded /
        // platform-cannot-ask. Unenforceable must NEVER read as verified —
        // the question was not answered either way.
        let bucket = match mode_verdict(*mode, meta) {
            ModeVerdict::Differs => {
                // THE ENGINE carries the repair too (same chmod law scratch
                // uses); an absent target lands in the same repaired bucket
                // as today's silent Ok(None).
                let effect = MaterializeEffect::SetMode {
                    path: rel.to_string(),
                    mode: mode.unwrap_or(0o644),
                };
                paths.apply_write(entry.path(), &effect, |before_effect| {
                    site.authority
                        .publish_effect(&&NoBlobsAtThisSite, &effect, None, before_effect)
                        .map(|_| ())
                        .map_err(|failure| {
                            refuse(
                                "restore/chmod-failed",
                                failure.error.to_string(),
                                JsonObject::new(),
                            )
                        })
                })?;
                ModeBucket::Repaired
            }
            ModeVerdict::NoClaim => ModeBucket::Unclaimed,
            ModeVerdict::Unenforceable => ModeBucket::Unenforceable,
            ModeVerdict::Match => ModeBucket::Match,
        };
        return Ok(FileOutcome::Verified { mode: bucket });
    }

    let Some(blob_reader) = blobs else {
        return Err(refuse(
            "restore/no-blobs",
            "restoring content needs a blob store",
            JsonObject::new(),
        ));
    };
    // THE ENGINE publishes: bounded validated read (CAS-certified port),
    // staged-write + rename THROUGH AUTHORITY that never follows a final-
    // component link; a directory in the way is a typed refusal.
    let effect = MaterializeEffect::PublishFile {
        path: rel.to_string(),
        hash: Some(digest.clone()),
        claimed_size: Some(*size),
        claimed_mode: *mode,
    };
    paths.apply_write(entry.path(), &effect, |before_effect| {
        let replace_guard = replace_guard(site, rel)?;
        site.authority
            .publish_effect(
                &&CasBlobs(blob_reader),
                &effect,
                Some(&replace_guard as ExistingGuard<'_>),
                before_effect,
            )
            .map_err(|failure| {
                if let Some(half_done) = half_done_refusal(site, &failure.error) {
                    return half_done;
                }
                match failure.origin {
                    // Blob-read refusals propagate verbatim (cas/* codes).
                    crate::engine::Origin::BlobRead => failure.error,
                    // The rescue check stopped the replace before it touched the
                    // file: its own refusal, not a write failure.
                    _ if failure.error.code == "restore/changed-after-rescue" => failure.error,
                    _ => refusal(
                        "restore/write-failed",
                        failure.error.to_string(),
                        JsonObject::new(),
                    ),
                }
            })
            .map(|_| ())
    })?;
    crash_point("restore:mid-write");
    Ok(FileOutcome::Written)
}

enum ModeVerdict {
    Match,
    Differs,
    NoClaim,
    Unenforceable,
}

/// `modeVerdict`: three meanings, never collapsed —
/// repaired / never-recorded / platform-cannot-ask.
fn mode_verdict(
    entry_mode: Option<u32>,
    meta: Option<checkpoint_fs::backend::EntryMeta>,
) -> ModeVerdict {
    if !MODE_OBSERVABLE {
        return ModeVerdict::Unenforceable;
    }
    if entry_mode.is_none() {
        return ModeVerdict::NoClaim;
    }
    match meta {
        Some(meta) => {
            // EntryMeta carries mode as Option<u32> (None on platforms or
            // filesystems that cannot observe it).
            let observed = meta.mode.unwrap_or(0);
            let claimed = entry_mode.unwrap_or(0);
            if (observed & 0o7777) == (claimed & 0o7777) {
                ModeVerdict::Match
            } else {
                ModeVerdict::Differs
            }
        }
        // Cannot observe the mode here: the question was not answered
        // either way — never folded into Match or Differs.
        None => ModeVerdict::Unenforceable,
    }
}

#[cfg(test)]
mod tests {
    use super::run_is_disjoint;
    use crate::announce::ManifestEntry;

    fn files(paths: &[&str]) -> Vec<ManifestEntry> {
        paths
            .iter()
            .map(|p| ManifestEntry::File {
                path: (*p).to_string(),
                digest: "0".repeat(64),
                size: 0,
                mode: None,
            })
            .collect()
    }

    fn disjoint(paths: &[&str]) -> bool {
        let entries = files(paths);
        let run: Vec<&ManifestEntry> = entries.iter().collect();
        run_is_disjoint(&run)
    }

    #[test]
    fn siblings_and_cousins_may_run_concurrently() {
        assert!(disjoint(&["a/x", "a/y", "b/x", "a/b/x"]));
    }

    #[test]
    fn an_ancestor_path_or_a_duplicate_forces_sequential() {
        assert!(!disjoint(&["a", "a/b"]));
        assert!(!disjoint(&["a/b/c", "a/b"]));
        assert!(!disjoint(&["a/x", "a/x"]));
    }

    #[test]
    fn case_variants_count_as_one_name() {
        assert!(!disjoint(&["README", "readme"]));
        assert!(!disjoint(&["Dir", "dir/file"]));
    }

    /// PR #3 review 2, item 6. The executor decides on its own whether a run
    /// may use several threads, below the planner that already refuses such a
    /// manifest on NTFS (W8): the check must use NTFS's fold, not
    /// `str::to_lowercase`, which turns a word-final capital sigma into
    /// the final small one and so keeps `ΑΣ` and `ασ` apart. Two threads
    /// writing what NTFS treats as one file is the race this guards.
    #[test]
    fn the_run_check_uses_the_ntfs_fold_not_to_lowercase() {
        assert!(!disjoint(&["\u{391}\u{3a3}", "\u{3b1}\u{3c3}"]));
        assert!(!disjoint(&["\u{391}\u{3a3}", "\u{3b1}\u{3c3}/x"]));
        assert!(!disjoint(&["\u{3b1}\u{3c3}", "\u{391}\u{3a3}/x"]));
        assert!(!disjoint(&["d/\u{391}\u{3a3}", "d/\u{3b1}\u{3c3}"]));
        // Different names are still disjoint.
        assert!(disjoint(&["\u{391}\u{3a3}", "\u{391}\u{3a4}"]));
    }
}
