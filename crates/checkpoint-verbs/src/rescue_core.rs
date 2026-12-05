//! The §2a RESCUE: an automatic checkpoint
//! ON A RESCUE HEAD, minted the same way `overwrite` mints
//! `pre-<basis>-<MMDD>` (for a restore the basis names the verb).
//!
//! WHY A HEAD AND NOT A REF: a durable reference a user cannot DISCOVER is
//! a backup they will not reach for at the moment they need it. The rescue
//! is found by the same gesture as every other checkpoint — heads — rather
//! than by knowing to look for a string somebody wrote down.
//!
//! IT FORKS RATHER THAN CHECKPOINTING ONTO THE CURRENT HEAD. Advancing the
//! line the user is standing on, as a side effect of asking to restore
//! files, is a surprise — and a safety net that moves main is not a safety
//! net.
//!
//! THE RESCUE INHERITS THE BOUNDARY TOO (storeRoot + floorPaths): it
//! captures the CURRENT tree, so without them the safety net would pull
//! the store into itself at the exact moment the store is most
//! load-bearing.

use checkpoint_capture::{payload::capture_files_for_restore, CaptureRequest, CaptureSink};
use checkpoint_format::error::refusal as fmt_refusal;
use checkpoint_format::CheckpointError;
use checkpoint_fs::apfs::ApfsBoundaryPolicy;
use checkpoint_fs::PlatformRootedDir;
use checkpoint_store::{fork, rescue_head_name, CheckpointArgs, ForkArgs, Publisher};
use std::path::{Path, PathBuf};

// THE RESCUE CONTRACT (trait + reference) lives in checkpoint-reconcile —
// the crate that executes against it — and is re-exported here beside the
// store-backed implementation.
pub use checkpoint_reconcile::{RescueDigests, RescueRef, RescueSink};

struct FilesPublishingSink<'a, 'b> {
    batch: &'a mut checkpoint_store::publish::PublishBatch<'b>,
}

impl CaptureSink for FilesPublishingSink<'_, '_> {
    fn blob(&mut self, bytes: &[u8]) -> Result<String, CheckpointError> {
        Ok(self.batch.publish_bytes("files", bytes)?.hash.into_string())
    }
}

/// THE STORE RESCUE: capture the
/// live tree through the SAME capture lane checkpoints use, fork a rescue
/// head off the CURRENT tip (main never moves), land the capture there.
pub struct StoreRescue {
    pub store_root: PathBuf,
    /// `basis` names WHY (`restore`); the MMDD stamp plus `-2..-999`
    /// collision suffixes come from the shared `rescue_head_name` law — two
    /// implementations of "mint a rescue head" are how they drift.
    pub basis: String,
    pub floor_paths: Vec<PathBuf>,
    /// Explicit ignore set; None reads `.ckptignore` at the root.
    pub ignore: Option<checkpoint_capture::ignore::IgnoreSet>,
}

impl checkpoint_reconcile::RescueSink for StoreRescue {
    fn capture(&self, root: &Path) -> Result<RescueRef, CheckpointError> {
        self.capture_with_required_paths(root, &[])
    }

    fn capture_with_required_paths(
        &self,
        root: &Path,
        required: &[&str],
    ) -> Result<RescueRef, CheckpointError> {
        let publisher = Publisher::open(&self.store_root)?;
        // The rescue captures the CURRENT tree with its own rooted handle.
        let rooted = PlatformRootedDir::open(root)?;
        #[cfg(target_os = "macos")]
        let apfs = Some(ApfsBoundaryPolicy::for_destination(
            rooted.apfs_name_policy(),
            rooted.name_semantics(),
        ));
        #[cfg(not(target_os = "macos"))]
        let apfs: Option<ApfsBoundaryPolicy> = None;
        let ignore = if required.is_empty() {
            self.ignore.clone()
        } else {
            let ignore = match &self.ignore {
                Some(ignore) => ignore.clone(),
                None => checkpoint_capture::ignore::read_ignore(&rooted)?,
            };
            Some(ignore.with_required_paths(required))
        };
        let request = CaptureRequest {
            // The walk compares paths by prefix, and `root` arrives canonical
            // (on Windows with a `\?` prefix): the store boundary must be spelled
            // the same way or a store inside the root is not recognised and the
            // rescue captures the store itself (and every file in it, locked or
            // not).
            store_root: Some(
                std::fs::canonicalize(&self.store_root).unwrap_or_else(|_| self.store_root.clone()),
            ),
            floor_paths: self.floor_paths.clone(),
            ignore,
            ..CaptureRequest::default()
        };
        // One durability batch: every captured blob is durable at its address
        // before `with_batch` returns, i.e. before the rescue head names them.
        let outcome = publisher.with_batch(|batch| {
            capture_files_for_restore(
                root,
                &rooted,
                request,
                &mut FilesPublishingSink { batch },
                &(),
                apfs,
            )
        })?;

        // What the capture read, per path: the restore compares each file it
        // deletes or replaces with this (docs/HAZARDS.md S2-1).
        let digests = Some(RescueDigests::from_payload(&outcome.payload));

        // The rescue is a copy of what the restore may delete or overwrite,
        // taken with the same scope the restore works in. A capture that holds
        // no entry AND skipped nothing (no unreadable file, no mount point, no
        // special file) proves there is none, and no head is made to hold
        // nothing. Anything the capture could not see keeps the rescue.
        if checkpoint_reconcile::capture_holds_nothing(&outcome) {
            return Ok(RescueRef {
                ref_: checkpoint_reconcile::NOTHING_TO_RESCUE.to_string(),
                head: None,
                id: None,
                digests: Some(RescueDigests::empty()),
            });
        }

        let now_ms = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or_default()
        };
        // Mint the rescue head name under the REAL store lock (naming law).
        let name = checkpoint_store::with_lock(&self.store_root, "restore-rescue", |_lock| {
            let heads = checkpoint_store::HeadStore::new(&publisher).with_now_epoch_ms(now_ms);
            rescue_head_name(&heads, &self.basis, now_ms)
        })?;

        // Fork at the CURRENT tip so the rescue starts where the user is;
        // set_current stays false because main never moves.
        let heads_reader = checkpoint_history::heads::HeadStoreReader::new(
            &publisher.paths().heads_dir,
            &publisher.paths().current_file,
        );
        let current_name = {
            match heads_reader.current().map_err(|e| {
                fmt_refusal(
                    "restore/rescue-head-read-failed",
                    e.to_string(),
                    checkpoint_format::JsonObject::new(),
                )
            })? {
                checkpoint_history::heads::CurrentHead::Name(n) => n.as_str().map(str::to_string),
                _ => None,
            }
        };
        let at_record = match &current_name {
            // Fork targets are AT-RECORD ids only: take
            // the current tip's checkpoint_id straight out of its HEAD FILE.
            Some(name) => {
                let head_value = heads_reader.read(name).map_err(|e| {
                    fmt_refusal(
                        "restore/rescue-head-read-failed",
                        e.to_string(),
                        checkpoint_format::JsonObject::new(),
                    )
                })?;
                head_value
                    .as_object()
                    .and_then(|o| {
                        o.get("checkpoint_id")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                    })
                    .ok_or_else(|| {
                        fmt_refusal(
                            "restore/rescue-head-shape",
                            format!("head {name:?} carries no checkpoint_id"),
                            checkpoint_format::JsonObject::new(),
                        )
                    })?
            }
            None => {
                return Err(fmt_refusal(
                    "restore/rescue-no-current-head",
                    "cannot fork a rescue head: the store has no current tip",
                    checkpoint_format::JsonObject::new(),
                ))
            }
        };
        fork(
            &publisher,
            now_ms,
            &ForkArgs {
                at_record: &at_record,
                new_name: Some(&name),
                set_current: false,
                confirm: true,
                rescue: true,
            },
        )?;
        // OWNERSHIP LAW: project_id/root_id are the
        // store's CONFIGURED identity, not descriptive labels — the rescue
        // record must carry the same ownership as every other checkpoint.
        let config_text =
            std::fs::read_to_string(self.store_root.join(checkpoint_format::config::STORE_FILE))
                .map_err(|e| {
                    fmt_refusal(
                        "restore/rescue-store-config",
                        e.to_string(),
                        checkpoint_format::JsonObject::new(),
                    )
                })?;
        let config =
            checkpoint_format::decode_config(&config_text, &self.store_root.to_string_lossy())?;
        let rescued = checkpoint_store::checkpoint(
            &publisher,
            config.project_id().unwrap_or(""),
            config.root_id().unwrap_or(""),
            now_ms,
            &CheckpointArgs {
                lanes: vec![("files".to_string(), outcome.payload)],
                producer_app: "checkpoint-restore",
                producer_version: env!("CARGO_PKG_VERSION"),
                ts: &checkpoint_store::init::iso_ms_utc(now_ms() as i64),
                parent: None,
                head: Some(&name),
                promote: false,
                // Captured before the lock: the lock-time recheck republishes
                // anything a collection swept meanwhile.
                source_tree: Some(root),
                message: None,
            },
        )?;
        let serial = rescued.record.short_serial().unwrap_or_default();
        Ok(RescueRef {
            ref_: format!("{name}@{serial}"),
            head: Some(name),
            id: Some(rescued.record.id().as_str().to_string()),
            digests,
        })
    }
}

/// THE SOURCE WITNESS: the checkpoint tip restored
/// FROM, read from the store's own head files — never caller-supplied
/// data. Composition resolves the mutable head name to its immutable
/// record id through this reader when building a plan; execution re-reads
/// it immediately before acceptance.
pub fn resolve_head_record_id(
    store_root: &Path,
    head_name: &str,
) -> Result<String, CheckpointError> {
    let layout = checkpoint_format::layout(store_root);
    let heads_reader =
        checkpoint_history::heads::HeadStoreReader::new(&layout.heads_dir, &layout.current_file);
    let value = heads_reader.read(head_name).map_err(|e| {
        fmt_refusal(
            "restore/source-head-read-failed",
            e.to_string(),
            checkpoint_format::JsonObject::new(),
        )
    })?;
    value
        .as_object()
        .and_then(|o| o.get("checkpoint_id"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| {
            fmt_refusal(
                "restore/source-head-shape",
                format!("head {head_name:?} carries no checkpoint_id"),
                checkpoint_format::JsonObject::new(),
            )
        })
}

/// Build the witnessed `<head-name>@<record-id>` source-tip value for a
/// named head (composition convenience when constructing RestorePlan).
pub fn witness_source(store_root: &Path, head_name: &str) -> Result<String, CheckpointError> {
    Ok(format!(
        "{head_name}@{}",
        resolve_head_record_id(store_root, head_name)?
    ))
}
