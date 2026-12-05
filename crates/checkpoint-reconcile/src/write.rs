//! The write twin of the unlink resolution: decide,
//! IMMEDIATELY BEFORE WRITING, where this write may land.
//!
//! Laws:
//! - ONE syscall answers both hot-path questions (where the parent really
//!   is, whether it exists). ENOENT is the ordinary CREATE; an unreadable
//!   parent is not an absent one and propagates.
//! - THE ANCESTOR CHECK IS NOT DECORATION: `mkdir -p` through a link
//!   pointing at a not-yet-existing directory CREATES that directory
//!   outside the root before any downstream guard runs. So when creation
//!   is needed, the deepest EXISTING ancestor is resolved and judged FIRST
//!   (containment AND boundary); every directory mkdir then creates sits
//!   beneath a place already proven inside.
//! - mkdir runs ONLY when the parent is absent — otherwise the checks below
//!   judge the same place this would; two guards wearing one name.
//! - The landing place is re-resolved BY THE FILESYSTEM after the create,
//!   never spelled by a join. Containment + boundary are asked of THAT.
//! - The caller writes without following a link at the final component
//!   (staged-write + rename law lives with the executor).

use checkpoint_format::{CheckpointError, JsonObject, JsonValue};

use std::path::{Path, PathBuf};

use super::resolve::{is_inside_dir, write_boundary_for};

type CreateParents<'a> = &'a dyn Fn(&str) -> Result<(), CheckpointError>;

/// Why a write at `rel_path` may not proceed, or how it may. `at` names the
/// guard that spoke (`ancestor` vs `parent`) because the fix differs.
#[derive(Debug, Clone, PartialEq)]
pub enum WriteResolution {
    /// The deepest existing ancestor escaped or sat behind a boundary.
    Escaped { resolved: PathBuf, at: &'static str },
    /// Inside the root but behind a boundary (store root / floor / .git).
    Protected {
        resolved: PathBuf,
        boundary: String,
        at: &'static str,
    },
    /// The owned handle's component walk refused (symlink descent,
    /// type mismatch). Per R-G4-1 this SUPERSEDES escaped/protected
    /// classification: the TYPED checkpoint error is preserved verbatim —
    /// machine-readable code + detail, never a formatted string, and never
    /// a raw errno.
    Refused {
        error: checkpoint_format::CheckpointError,
    },
    /// Observation verdict when the parent is ABSENT: nothing created, the
    /// ceremony may proceed. Parent creation belongs to the crate-private
    /// mutating twin (`resolve_for_write`), which reaches the executor's
    /// ensure_dir_all through its post-consent arm — never through any
    /// public surface.
    NeedsCreate { resolved: PathBuf },
    Ok {
        resolved: PathBuf,
        parent_real: PathBuf,
    },
}

fn component_boundary(
    resolved: &Path,
    authority: &crate::LiveTreeAuthority,
    store_root_real: Option<&Path>,
    floor_paths: &[PathBuf],
) -> Option<String> {
    write_boundary_for(
        resolved,
        authority.root_real(),
        store_root_real,
        floor_paths,
        authority.name_semantics(),
        authority.apfs_boundary_names(),
        &|rel| authority.folds_under(rel),
    )
}

/// OBSERVE-ONLY resolution (ceremony/dry-run): identical judgement to
/// `resolve_for_write` but NEVER creates parents — a dry-run cannot have
/// mkdir side effects before consent.
pub fn observe_for_write(
    authority: &crate::LiveTreeAuthority,
    rel_path: &str,
    store_root_real: Option<&Path>,
    floor_paths: &[PathBuf],
) -> std::io::Result<WriteResolution> {
    // OBSERVE-ONLY, NO CONVERSION: resolve_inner's
    // absent-parent branch already returns NeedsCreate; an existing-parent
    // observation is a real Ok and must stay one. Converting every Ok to
    // NeedsCreate misreported ordinary writes as creations.
    resolve_inner(authority, rel_path, store_root_real, floor_paths, None)
}

/// POST-CONSENT parent creation through the owned handle. Re-witnesses every
/// component on descent; any swap since observation is a TYPED refusal here.
/// CRATE-PRIVATE: this MUTATES through the rooted handle, so it
/// is reachable only from this crate's own executor phases — never downstream.
/// Observe THEN create (post-consent executor convenience): the full
/// judgement with creation permitted. CRATE-PRIVATE: the
/// mutating twin of [`observe_for_write`]; creation is an effect and stays
/// behind `execute_restore`.
pub(crate) fn resolve_for_write(
    authority: &crate::LiveTreeAuthority,
    rel_path: &str,
    store_root_real: Option<&Path>,
    floor_paths: &[PathBuf],
    create_parents: CreateParents<'_>,
) -> std::io::Result<WriteResolution> {
    let r = resolve_inner(
        authority,
        rel_path,
        store_root_real,
        floor_paths,
        Some(create_parents),
    )?;
    match r {
        WriteResolution::NeedsCreate { resolved } => Ok(WriteResolution::Ok {
            parent_real: resolved
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| resolved.clone()),
            resolved,
        }),
        other => Ok(other),
    }
}

/// The single judgement. The creator is only available after consent.
fn resolve_inner(
    authority: &crate::LiveTreeAuthority,
    rel_path: &str,
    store_root_real: Option<&Path>,
    floor_paths: &[PathBuf],
    create_parents: Option<CreateParents<'_>>,
) -> std::io::Result<WriteResolution> {
    let root_real = authority.root_real();
    let rooted = authority.rooted();
    let norm = rel_path.replace('\\', "/");
    let full_rel = norm.trim_matches('/');
    let parent_rel = match full_rel.rfind('/') {
        Some(i) => full_rel[..i].to_string(),
        None => String::new(),
    };
    // HANDLE-RELATIVE ONLY (R-G4-1): every existence question and every
    // creation goes through the owned rooted handle, whose component walk
    // witnesses identity as it descends. Any walk refusal becomes a typed
    // Refused verdict — raw errnos cannot escape.
    let refused = |e: checkpoint_format::CheckpointError| WriteResolution::Refused { error: e };

    let parent_exists = if parent_rel.is_empty() {
        true
    } else {
        match rooted.metadata(&parent_rel) {
            // R-G4-1: an existing parent that is NOT a real directory (a
            // symlink, file, or special) is a TYPED refusal — the handle
            // never reveals where a link lands, so refusing is stronger
            // than classifying.
            Ok(Some(meta)) if meta.kind == checkpoint_fs::backend::EntryKind::Dir => true,
            Ok(Some(meta)) => {
                return Ok(WriteResolution::Refused {
                    error: checkpoint_format::error::refusal(
                        "fs/type-mismatch",
                        format!(
                            "parent component {parent_rel:?} is {:?}, not a directory",
                            meta.kind
                        ),
                        JsonObject::from([("path", JsonValue::from(parent_rel.as_str()))]),
                    ),
                })
            }
            Ok(None) => false,
            Err(e) => return Ok(refused(e)),
        }
    };

    if !parent_exists {
        let mut ancestor = parent_rel.clone();
        loop {
            let exists = if ancestor.is_empty() {
                true
            } else {
                match rooted.metadata(&ancestor) {
                    Ok(Some(_)) => true,
                    Ok(None) => false,
                    Err(e) => return Ok(refused(e)),
                }
            };
            if exists || !ancestor.contains('/') {
                break;
            }
            ancestor = ancestor[..ancestor.rfind('/').unwrap()].to_string();
        }

        let ancestor_abs = root_real.join(ancestor.replace('/', std::path::MAIN_SEPARATOR_STR));
        if !is_inside_dir(root_real, &ancestor_abs) {
            return Ok(WriteResolution::Escaped {
                resolved: ancestor_abs,
                at: "ancestor",
            });
        }
        if let Some(boundary) =
            component_boundary(&ancestor_abs, authority, store_root_real, floor_paths)
        {
            return Ok(WriteResolution::Protected {
                resolved: ancestor_abs,
                boundary,
                at: "ancestor",
            });
        }

        let Some(create_parents) = create_parents else {
            // OBSERVE-ONLY: report NeedsCreate, touch nothing.
            return Ok(WriteResolution::NeedsCreate {
                resolved: root_real.join(full_rel.replace('/', std::path::MAIN_SEPARATOR_STR)),
            });
        };
        // Creation THROUGH THE HANDLE: its ensure_dir_all re-witnesses each
        // component as it descends, closing the validate-then-create window
        // a parent swap would open.
        if let Err(e) = create_parents(&parent_rel) {
            // A swap DURING creation surfaces here as a TYPED refusal,
            // never an io::Error escape.
            return Ok(WriteResolution::Refused { error: e });
        }
    }

    let resolved = root_real.join(full_rel.replace('/', std::path::MAIN_SEPARATOR_STR));
    if !is_inside_dir(root_real, &resolved) {
        return Ok(WriteResolution::Escaped {
            resolved,
            at: "parent",
        });
    }
    if let Some(boundary) = component_boundary(&resolved, authority, store_root_real, floor_paths) {
        return Ok(WriteResolution::Protected {
            resolved,
            boundary,
            at: "parent",
        });
    }
    Ok(WriteResolution::Ok {
        parent_real: root_real.join(if parent_rel.is_empty() {
            String::new()
        } else {
            parent_rel.replace('/', std::path::MAIN_SEPARATOR_STR)
        }),
        resolved,
    })
}
