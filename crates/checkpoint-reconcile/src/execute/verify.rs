//! Phase 6b — VERIFY BEFORE FINALIZING (runs for a restore that supersedes an
//! interrupted one, `--continue` and `--abort`).
//!
//! The record of an interrupted restore is what keeps `save` and every other
//! restore from running over a half-switched tree. It must not be released on
//! the strength of "no step returned an error": it is released when the tree
//! is looked at again, through the same handle, and found to be what the plan
//! said it would be. A file that is not (a program re-wrote it, a write the
//! volume reported and did not keep) leaves the record in place, at the phase
//! it reached, and `--continue`/`--abort` can be run again.

use checkpoint_format::{CheckpointError, JsonObject, JsonValue};

use super::{refuse, Site};
use crate::announce::ManifestEntry;
use crate::apfs::ObservedPaths;
use crate::describe::{measure_content, MeasurementFailure};

fn unverified(path: &str, what: &str) -> CheckpointError {
    refuse(
        "restore/outcome-unverified",
        format!(
            "the restore wrote everything it meant to, but looking at {path} afterwards it {what}; \
             the interrupted-restore record is kept so that `--continue` or `--abort` can be run \
             again"
        ),
        JsonObject::from([("path", JsonValue::from(path))]),
    )
}

/// Look at every path the plan says it deleted or wrote and confirm the tree
/// now agrees. Paths a boundary kept out of the plan's reach are skipped, as
/// the write pass skips them.
pub(crate) fn verify_outcome(site: &Site<'_>) -> Result<(), CheckpointError> {
    site.authority.revalidate_binding().map_err(|e| {
        refuse(
            "restore/root-identity-changed",
            e.to_string(),
            JsonObject::new(),
        )
    })?;
    let is_writable = |path: &str| {
        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
        VERIFICATION_BOUNDARY_LOOKUPS.with(|lookups| lookups.set(lookups.get() + 1));
        !site.skipped_writes.contains(path)
    };
    let recreated_dirs = site
        .authority
        .apfs_names()
        .filter(|_| !site.plan.delete_paths.is_empty())
        .map(|apfs| {
            let writes = site
                .plan
                .entries
                .iter()
                .map(ManifestEntry::path)
                .filter(|path| is_writable(path));
            ObservedPaths::new(apfs, writes)
        });
    for path in &site.plan.delete_paths {
        match site.rooted.metadata(path) {
            Ok(None) => {}
            Ok(Some(meta))
                if meta.kind == checkpoint_fs::EntryKind::Dir
                    && recreated_dirs.as_ref().is_some_and(|dirs| {
                        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
                        VERIFICATION_DIRECTORY_LOOKUPS
                            .with(|lookups| lookups.set(lookups.get() + 1));
                        dirs.contains_directory(path)
                    }) => {}
            Ok(Some(_)) => return Err(unverified(path, "is still there")),
            Err(e) => {
                return Err(unverified(
                    path,
                    &format!("could not be looked at ({})", e.code),
                ))
            }
        }
    }
    for entry in &site.plan.entries {
        let rel = entry.path();
        if !is_writable(rel) {
            continue;
        }
        match entry {
            ManifestEntry::File { digest, .. } => match measure_content(site.rooted, rel, digest) {
                Ok(true) => {}
                Ok(false) => return Err(unverified(rel, "does not hold the bytes it should")),
                Err(MeasurementFailure::Vanished) => return Err(unverified(rel, "is missing")),
                Err(_) => return Err(unverified(rel, "could not be read back")),
            },
            ManifestEntry::Link { target, .. } => match site.rooted.symlink_target(rel) {
                Ok(Some(now)) if now == *target => {}
                // The Windows backend creates links but cannot read a target
                // back (W10). That is no evidence the link is wrong: calling
                // it wrong kept the record of a restore that had finished,
                // and the next `--continue` refused on the link it had left.
                // What this platform can see is checked: a link is there.
                Err(e) if e.code == "fs/link-unsupported" => match site.rooted.metadata(rel) {
                    Ok(Some(meta)) if meta.kind == checkpoint_fs::EntryKind::Symlink => {}
                    Ok(None) => return Err(unverified(rel, "is missing")),
                    _ => return Err(unverified(rel, "is not the link it should be")),
                },
                _ => return Err(unverified(rel, "is not the link it should be")),
            },
        }
    }
    Ok(())
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
thread_local! {
    pub(super) static VERIFICATION_BOUNDARY_LOOKUPS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    pub(super) static VERIFICATION_DIRECTORY_LOOKUPS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}
