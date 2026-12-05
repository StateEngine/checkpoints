//! Phase 4 — the DELETE PASS: re-checked one unlink away, not at plan time.

use checkpoint_format::{CheckpointError, JsonObject, JsonValue};

use super::{crash_point, refuse, rescue_check, Site};
use crate::describe::{RestoreIntent, RestorePhase};

/// The delete pass's outcome buckets.
pub(crate) struct DeletePassOutcome {
    pub(crate) deleted: Vec<String>,
    pub(crate) skipped: Vec<String>,
}

pub(crate) fn phase_delete_pass(
    site: &Site<'_>,
    intent: &mut RestoreIntent,
    rescue_ref: &str,
) -> Result<DeletePassOutcome, CheckpointError> {
    // ---- 2. DELETE PASS: re-checked one unlink away, not at plan time.
    site.authority.revalidate_binding().map_err(|e| {
        refuse(
            "restore/root-identity-changed",
            e.to_string(),
            JsonObject::new(),
        )
    })?;
    intent.phase = RestorePhase::Deleting;
    crate::describe::record_intent_at(site.control, intent)?;
    let mut deleted = Vec::new();
    let mut skipped = Vec::new();
    let paths = site.effect_paths();
    for path in &site.plan.delete_paths {
        use crate::resolve::UnlinkResolution;
        let destination = paths.path(path, false)?;
        match crate::resolve::resolve_for_unlink(
            site.authority,
            destination,
            site.plan.store_root_real.as_deref(),
            &site.plan.floor_paths,
        ) {
            UnlinkResolution::Protected { boundary, .. } => {
                return Err(refuse(
                    "restore/boundary-escape",
                    format!(
                        "refusing to unlink {path}: it now resolves inside a protected boundary ({boundary})"
                    ),
                    JsonObject::from([
                        ("path", JsonValue::from(path.as_str())),
                        ("rescue_ref", JsonValue::from(rescue_ref)),
                    ]),
                ))
            }
            UnlinkResolution::Escaped { .. } => {
                return Err(refuse(
                    "restore/link-escape",
                    format!("refusing to unlink {path}: it resolves outside the restore root"),
                    JsonObject::from([("rescue_ref", JsonValue::from(rescue_ref))]),
                ))
            }
            UnlinkResolution::Directory { .. } => {
                return Err(refuse(
                    "restore/unexpected-directory",
                    format!(
                        "refusing to unlink {path}: it is a directory and this executor never removes trees recursively"
                    ),
                    JsonObject::new(),
                ))
            }
            UnlinkResolution::CannotTell { error } => return Err(error),
            UnlinkResolution::Gone => {
                skipped.push(path.clone());
                continue;
            }
            // A LINK IS UNLINKED AS A LINK: the name goes, never the thing
            // at the other end.
            // (Through the no-cross-mount unlink: a mount that appeared after
            // the plan, a same-filesystem bind mount included, would make
            // this path resolve into somebody else's data.)
            UnlinkResolution::Ok { .. } => {
                checkpoint_format::seam::pause_point("restore:resolved-before-unlink");
                let destination = paths.path(path, false)?;
                // THE LAST LOOK, on the open file the unlink acts on: a path
                // that is not what was rescued (edited, replaced, or created
                // after the rescue) is left exactly as it is.
                // There is no unchecked delete: without the rescue's table
                // the run stops here (H133).
                let rescued = site.rescued.ok_or_else(super::write_pass::no_rescue_table)?;
                let removed = site.rooted.remove_entry_no_xdev_guarded(destination, &|existing| {
                    rescue_check::check(rescued, destination, existing, "delete", &site.resolve_with)
                });
                removed.map_err(|e| {
                    if e.code == "restore/changed-after-rescue" {
                        e
                    } else {
                        refuse("restore/unlink-failed", e.to_string(), JsonObject::new())
                    }
                })?;
                paths.record_removal(destination);
            }
        }
        deleted.push(path.clone());
        crash_point("restore:mid-delete");
    }
    Ok(DeletePassOutcome { deleted, skipped })
}
