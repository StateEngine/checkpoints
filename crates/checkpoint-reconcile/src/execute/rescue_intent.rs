//! Phases 2 and 3 — the RESCUE and the DURABLE INTENT. Nothing below this
//! line may run before the rescue exists, and the intent is written BEFORE
//! anything is unlinked.

use checkpoint_format::{CheckpointError, JsonObject};

use super::admission::{VerifiedFresh, WitnessedRescue};
use super::{now_iso, refuse, RestoreContext, Site};
use crate::announce::Announcement;
use crate::describe::{Lineage, RescueNote, RestoreIntent, RestorePhase};
use crate::RescueSink;

/// Phase 2 — RESCUE FIRST. Nothing below this line may run before it. Every
/// run takes its own: a run that carried an earlier process's rescue could
/// not say what is in it, and deleted files edited since with nothing
/// holding them (docs/HAZARDS.md H133).
pub(crate) fn phase_rescue<S: RescueSink>(
    site: &Site<'_>,
    rescue: Option<&S>,
) -> Result<WitnessedRescue, CheckpointError> {
    // Preflight already refused a rescue-less destructive run; restated
    // for the type system (never unreachable! in a safety path).
    let Some(rescue) = rescue else {
        return Err(refuse(
            "restore/no-rescue",
            "a destructive restore requires a rescue sink; the pre-restore tree is captured before anything is unlinked and that is not optional",
            JsonObject::new(),
        ));
    };
    // RE-WITNESS THE ROOT before handing its NAME to the rescue: the
    // safety net must capture the SAME directory the handle pins.
    site.authority.revalidate_binding().map_err(|e| {
        refuse(
            "restore/root-identity-changed",
            e.to_string(),
            JsonObject::new(),
        )
    })?;
    let r = match site.apfs {
        Some(bindings) => rescue
            .capture_with_required_paths(&site.root_real, &bindings.required_rescue_paths())?,
        None => rescue.capture(&site.root_real)?,
    };
    let (rescue_ref, rescue_head, rescue_id) = (r.ref_, r.head, r.id);
    if rescue_ref.is_empty() {
        return Err(refuse(
            "restore/rescue-failed",
            "the rescue capture produced no reference; refusing to delete anything without one",
            JsonObject::new(),
        ));
    }
    // A directory that held nothing has nothing a restore could lose, and
    // every path in it is "created after the rescue".
    let digests = match r.digests {
        Some(digests) => digests,
        None if rescue_ref == crate::NOTHING_TO_RESCUE => crate::RescueDigests::empty(),
        // The sink took a copy but cannot say what is in it. The restore
        // would have to delete and replace on trust: it does not start.
        None => {
            return Err(refuse(
                "restore/rescue-unverifiable",
                format!(
                    "the rescue ({rescue_ref}) cannot say what it holds, so the restore cannot check that \
                     a file is in it before deleting or replacing the file. Nothing was changed"
                ),
                JsonObject::new(),
            ));
        }
    };
    Ok(WitnessedRescue {
        ref_: rescue_ref,
        head: rescue_head,
        id: rescue_id,
        digests,
    })
}

/// Phase 3 — durable evidence, minted bound to this run's own confirmation
/// receipt.
pub(crate) fn mint_intent(
    verified: &VerifiedFresh<'_>,
    site: &Site<'_>,
    witnessed: &WitnessedRescue,
    announcement: &Announcement,
    assessment: &crate::announce::Assessment,
    ctx: &RestoreContext,
) -> Result<RestoreIntent, CheckpointError> {
    let root_id = site.authority.identity_summary();
    let intent = {
        {
            let token = verified.token;
            // WHERE THIS RESTORE CAME FROM. A first run records what it is for
            // and the rescue it just took. A run that SUPERSEDES an interrupted
            // record keeps that record's origin: its target, its ORIGINAL
            // rescue (the one `--abort` goes back to, however many passes
            // follow) and every rescue taken since, and adds the rescue this
            // pass just took.
            let (rescue_ref, rescue_head, lineage) = match &ctx.supersede {
                Some(prior) => {
                    let Some(mut lineage) = prior.lineage.clone() else {
                        return Err(refuse(
                            "restore/no-lineage",
                            "the interrupted record does not say what the restore was for, so it cannot be superseded",
                            JsonObject::new(),
                        ));
                    };
                    lineage.attempt += 1;
                    if witnessed.ref_ != crate::NOTHING_TO_RESCUE {
                        lineage.later_rescues.push(RescueNote {
                            rescue_ref: witnessed.ref_.clone(),
                            rescue_head: witnessed.head.clone(),
                            rescue_id: witnessed.id.clone(),
                        });
                    }
                    (
                        prior.rescue_ref.clone(),
                        prior.rescue_head.clone(),
                        Some(lineage),
                    )
                }
                None => (
                    witnessed.ref_.to_string(),
                    witnessed.head.clone(),
                    ctx.target.clone().map(|target| Lineage {
                        target,
                        rescue_id: witnessed.id.clone(),
                        later_rescues: Vec::new(),
                        attempt: 1,
                        durability_unconfirmed: false,
                    }),
                ),
            };
            RestoreIntent {
                phase: RestorePhase::Rescued,
                root: site.root_real.to_string_lossy().to_string(),
                root_id: root_id.clone(),
                rescue_ref,
                rescue_head,
                announced: crate::describe::AnnouncedTotals {
                    count: announcement.count(),
                    total_bytes: announcement.total_bytes(),
                    overwrite_count: announcement.overwrite_count(),
                    overwrite_bytes: announcement.overwrite_bytes(),
                },
                confirmed_unusual: token.confirmed_unusual,
                unusual_reasons: assessment.reasons.iter().map(|(c, _)| c.clone()).collect(),
                planned_deletes: site.plan.delete_paths.clone(),
                planned_writes: site
                    .plan
                    .entries
                    .iter()
                    .map(|e| e.path().to_string())
                    .collect(),
                plan_digest: Some(token.plan_digest.clone()),
                started_at: now_iso(),
                finished_at: None,
                lineage,
            }
        }
    };
    Ok(intent)
}
