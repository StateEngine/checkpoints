//! Handle-relative delete/write observation and classification.
//!
//! EVIDENCE LAW: describe APIs take the AUTHORITY
//! plus RELATIVE plan/manifest entries and perform their own handle-
//! relative observations. Callers cannot hand us pre-measured facts.

use std::{collections::HashSet, path::PathBuf};

use crate::announce::{
    Announcement, BlockedWrite, ClassifiedWrite, DeleteRow, ManifestEntry, OverwriteRow,
    RefusalKind, RefusedWrite, WriteClass,
};
use crate::resolve::{resolve_for_unlink, UnlinkResolution};

use super::measurement::{measure_content, MeasurementFailure};

/// Walk RELATIVE plan paths into a measured announcement. Each path is
/// resolved immediately-before-description through the owned handle. Non-ok
/// rows are TYPED FIELDS on the announcement — gone/escaped/protected/
/// directory each render in their own voice; nothing hides in a generic
/// blocked tuple vector. Orphan staging is filtered
/// from the RESOLVED targets exactly as the oracle does.
pub fn describe_delete_set(
    authority: &crate::LiveTreeAuthority,
    root: &str,
    rel_paths: &[String],
    store_root_real: Option<&std::path::Path>,
    floor_paths: &[PathBuf],
) -> Announcement {
    let mut announcement = Announcement {
        root: root.to_string(),
        ..Announcement::default()
    };
    for path in rel_paths {
        match resolve_for_unlink(authority, path, store_root_real, floor_paths) {
            UnlinkResolution::Ok {
                size,
                is_link,
                resolved,
                ..
            } => {
                if crate::announce::is_orphan_staging(path) {
                    announcement.orphan_staging.push(path.clone());
                }
                announcement.deletes.push(DeleteRow {
                    path: path.clone(),
                    resolved,
                    size,
                    is_link,
                });
            }
            UnlinkResolution::Gone => announcement.gone_deletes.push(path.clone()),
            UnlinkResolution::Escaped { resolved } => {
                announcement.escaped_deletes.push((path.clone(), resolved))
            }
            UnlinkResolution::Protected { resolved, boundary } => announcement
                .boundary_escaped_deletes
                .push((path.clone(), boundary, resolved)),
            UnlinkResolution::Directory { .. } => {
                announcement.directory_collisions.push(path.clone())
            }
            // NO SILENT DROPS: an unmeasurable target is a
            // named typed row; the ceremony never loses a delete target.
            UnlinkResolution::CannotTell { error } => {
                announcement.cannot_tell_deletes.push((path.clone(), error))
            }
        }
    }
    announcement
}

/// Write-side description output: every manifest entry classified
/// INDEPENDENTLY: one unreadable/raced/vanished
/// target can never abort the description of the others.
#[derive(Debug, Clone, Default)]
pub struct WriteDescription {
    pub overwrites: Vec<OverwriteRow>,
    pub classified: Vec<ClassifiedWrite>,
    pub creates: Vec<String>,
    pub relinks: Vec<String>,
    pub verified_count: usize,
    pub blocked_writes: Vec<BlockedWrite>,
    pub write_refused: Vec<RefusedWrite>,
    /// Plan-known boundary facts carried through verbatim.
    pub protected_by_boundary: Vec<(String, String)>,
    pub inert_by_boundary: Vec<(String, String)>,
}

impl WriteDescription {
    /// COMPOSITION LAW: fields existing independently
    /// is not evidence the user sees them — this transfers every write-side
    /// measurement into the announcement the renderer speaks.
    pub fn apply_to(&self, announcement: &mut Announcement) {
        announcement.creates = self.creates.clone();
        announcement.relinks = self.relinks.clone();
        announcement.verified_count = self.verified_count;
        announcement
            .overwrites
            .extend(self.overwrites.iter().cloned());
        announcement
            .blocked_writes
            .extend(self.blocked_writes.iter().cloned());
        announcement
            .write_refused
            .extend(self.write_refused.iter().cloned());
        announcement.protected_by_boundary = self.protected_by_boundary.clone();
        announcement.inert_by_boundary = self.inert_by_boundary.clone();
    }
}

pub(crate) fn skipped_write_paths<'a>(
    protected: &'a [(String, String)],
    inert: &'a [(String, String)],
) -> HashSet<&'a str> {
    inert
        .iter()
        .chain(protected)
        .map(|(path, _)| path.as_str())
        .collect()
}

/// Classify each manifest entry against the REAL destination through the
/// owned handle. KEYED ON THE MANIFEST KIND:
/// manifest link -> Relink unconditionally; destination link under a file
/// entry -> Divergent overwrite of that link; Verified requires digest AND
/// size match; everything else divergent with bytes_at_risk = REAL length.
pub fn describe_write_set(
    authority: &crate::LiveTreeAuthority,
    entries: &[ManifestEntry],
    store_root_real: Option<&std::path::Path>,
    floor_paths: &[PathBuf],
    plan_protected_by_boundary: &[(String, String)],
    plan_inert_by_boundary: &[(String, String)],
) -> std::io::Result<WriteDescription> {
    use checkpoint_fs::backend::EntryKind;
    let rooted = authority.rooted();
    let root_real = authority.root_real();
    // BOUNDARY CONTEXT: plan-known rows are PLAN FACTS,
    // carried verbatim and rendered as their own skipped lines; runtime
    // boundary hits below become structural write refusals. A manifest
    // entry behind a boundary is never classified as a write.
    let mut out = WriteDescription {
        protected_by_boundary: plan_protected_by_boundary.to_vec(),
        inert_by_boundary: plan_inert_by_boundary.to_vec(),
        ..WriteDescription::default()
    };

    let skipped = skipped_write_paths(plan_protected_by_boundary, plan_inert_by_boundary);
    for entry in entries {
        if skipped.contains(entry.path()) {
            continue;
        }
        let path = entry.path().to_string();
        let display = root_real.join(path.replace('/', std::path::MAIN_SEPARATOR_STR));
        if let Some(boundary) = crate::resolve::write_boundary_for(
            &display,
            root_real,
            store_root_real,
            floor_paths,
            authority.name_semantics(),
            authority.apfs_boundary_names(),
            &|rel| authority.folds_under(rel),
        ) {
            out.write_refused.push(RefusedWrite {
                path: path.clone(),
                kind: RefusalKind::Boundary {
                    boundary,
                    resolved: display,
                },
            });
            continue;
        }
        match rooted.metadata(&path) {
            // Nothing on disk. A create destroys nothing and is SAID so.
            Ok(None) => {
                out.creates.push(path.clone());
                out.classified.push(ClassifiedWrite {
                    path: path.clone(),
                    class: WriteClass::FreshCreate,
                    bytes_at_risk: 0,
                    new_size: match entry {
                        ManifestEntry::File { size, .. } => Some(*size),
                        ManifestEntry::Link { .. } => None,
                    },
                    is_link: entry.is_link(),
                });
            }
            // The atomic-write law refuses rather than removing a tree.
            Ok(Some(meta)) if meta.kind == EntryKind::Dir => {
                out.blocked_writes.push(BlockedWrite {
                    path: path.clone(),
                    resolved: display,
                });
            }
            Ok(Some(meta)) => {
                // THE EXECUTOR REWRITES EVERY LINK UNCONDITIONALLY, so the
                // MANIFEST kind decides relink — never the destination's
                // current shape.
                if let ManifestEntry::Link { target, .. } = entry {
                    out.relinks.push(path.clone());
                    out.classified.push(ClassifiedWrite {
                        path: path.clone(),
                        class: WriteClass::Relink,
                        bytes_at_risk: 0,
                        new_size: None,
                        is_link: true,
                    });
                    let _ = target; // target compared at execution
                    continue;
                }
                let digest = match entry {
                    ManifestEntry::File { digest, size, .. } => (digest, *size),
                    ManifestEntry::Link { .. } => unreachable!(),
                };
                let dest_is_link = meta.kind == EntryKind::Symlink;
                // UNKNOWN IS NEVER "SAME" for CONTENT: an unreadable or
                // over-budget REGULAR file classifies DIVERGENT — it will
                // be written — and the failure is NAMED in its own row.
                // STRUCTURAL loss refuses instead (see measure_content).
                let measurement = if dest_is_link {
                    Ok(false)
                } else {
                    measure_content(rooted, &path, digest.0)
                };
                match measurement {
                    Ok(matches) if matches && meta.len == digest.1 && !dest_is_link => {
                        out.verified_count += 1;
                        out.classified.push(ClassifiedWrite {
                            path: path.clone(),
                            class: WriteClass::Verified,
                            bytes_at_risk: meta.len,
                            new_size: Some(digest.1),
                            is_link: false,
                        });
                    }
                    Ok(_) => {
                        // A link standing where a file belongs loses the
                        // link (its lstat length), never its target's bytes.
                        out.overwrites.push(OverwriteRow {
                            path: path.clone(),
                            bytes_at_risk: meta.len,
                            new_size: Some(digest.1),
                            is_link: dest_is_link,
                        });
                        out.classified.push(ClassifiedWrite {
                            path: path.clone(),
                            class: WriteClass::Divergent,
                            bytes_at_risk: meta.len,
                            new_size: Some(digest.1),
                            is_link: dest_is_link,
                        });
                    }
                    Err(MeasurementFailure::Content(err)) => {
                        out.overwrites.push(OverwriteRow {
                            path: path.clone(),
                            bytes_at_risk: meta.len,
                            new_size: Some(digest.1),
                            is_link: false,
                        });
                        out.classified.push(ClassifiedWrite {
                            path: path.clone(),
                            class: WriteClass::Divergent,
                            bytes_at_risk: meta.len,
                            new_size: Some(digest.1),
                            is_link: false,
                        });
                        out.write_refused.push(RefusedWrite {
                            path: path.clone(),
                            kind: RefusalKind::ContentUnmeasurableButWritable(err),
                        });
                    }
                    // RACE LAW: a structural loss between
                    // lstat and open REFUSES — no overwrite row, no promise
                    // that it "will be written".
                    Err(MeasurementFailure::Structural(err)) => {
                        out.write_refused.push(RefusedWrite {
                            path: path.clone(),
                            kind: RefusalKind::StructuralRefusal(err),
                        });
                    }
                    // VANISHED: confirmed gone by
                    // re-observation. Nothing is at risk and nothing will
                    // be overwritten — the entry is a plain create, exactly
                    // the verdict state "gone" branch.
                    Err(MeasurementFailure::Vanished) => {
                        out.creates.push(path.clone());
                        out.classified.push(ClassifiedWrite {
                            path: path.clone(),
                            class: WriteClass::FreshCreate,
                            bytes_at_risk: 0,
                            new_size: Some(digest.1),
                            is_link: false,
                        });
                    }
                }
            }
            Err(e) => {
                // STRUCTURAL REFUSAL: handle-walk refusals
                // mean rooted execution will NOT write here — symlinked
                // parent, invalid path, forbidden identity, type mismatch.
                // Never an overwrite, never "treated as CHANGED".
                out.write_refused.push(RefusedWrite {
                    path: path.clone(),
                    kind: RefusalKind::StructuralRefusal(e),
                });
            }
        }
    }
    Ok(out)
}
