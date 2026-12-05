//! Resolve-before-touch laws (the unlink resolution and its write twin).
//!
//! The subtlety these exist for: checking the target is not enough. A
//! PARENT swapped for a link moves the target out of the root without
//! touching its own name. So the parent chain resolves with realpath —
//! following links deliberately, because we ask "where does this path
//! REALLY land" — and the final component is appended WITHOUT resolution,
//! so a link AT the target is unlinked as a link, never followed.
//!
//! Containment AND protected-boundary are asked of the RESOLVED path; both
//! sit inside the root in ordinary layouts, so either alone was a real
//! escape.

use checkpoint_format::JsonValue;

use std::path::{Component, Path, PathBuf};

/// Protected directory segments: ANY path segment matching one of
/// these names is a boundary, wherever it sits under the root.
pub const PROTECTED_DIR_NAMES: &[&str] = &checkpoint_format::layout::VCS_METADATA_NAMES;

/// Why an unlink at `rel_path` may not proceed, or how it may.
#[derive(Debug, Clone, PartialEq)]
pub enum UnlinkResolution {
    /// Parent chain already gone — the entry is gone with it. Not an error:
    /// a resumed restore re-walks its own delete list.
    Gone,
    /// The RESOLVED landing place left the root.
    Escaped { resolved: PathBuf },
    /// Inside the root but behind a boundary (checkpoint store root, state
    /// floor, or a protected directory name).
    Protected { resolved: PathBuf, boundary: String },
    /// The plan never lists directories; reaching here means the tree
    /// changed shape underneath us. Refuse rather than invent recursion.
    Directory { resolved: PathBuf },
    /// Observation itself failed THROUGH THE HANDLE (unreadable chain,
    /// raced removal mid-walk): the ceremony must NAME what it could not
    /// measure — never silently drop the target.
    CannotTell {
        error: checkpoint_format::CheckpointError,
    },
    /// Clear to unlink. Size comes from THIS lstat and nowhere else — the
    /// ceremony's byte totals are measurable only from the real filesystem,
    /// structurally impossible to fake from plan rows.
    Ok {
        resolved: PathBuf,
        is_link: bool,
        size: u64,
    },
}

pub(crate) fn boundary_for(
    resolved: &Path,
    root_real: &Path,
    store_root_real: Option<&Path>,
    floor_paths: &[PathBuf],
    names: checkpoint_fs::NameSemantics,
    apfs: Option<checkpoint_fs::apfs::ApfsBoundaryPolicy>,
    folds_under: &dyn Fn(&str) -> bool,
) -> Option<String> {
    // Where the destination opens (or may open) one name for another,
    // boundaries compare under NTFS's case fold (docs/HAZARDS.md W23, W24),
    // the same rule as the planner's BoundaryPolicy; elsewhere exactly, since
    // `.GIT` there is project data. Below a root that does not fold, a
    // directory still may (`chattr +F`): for a path only a folded boundary
    // protects, `folds_under` asks the directories above it. Containment
    // (`is_inside_dir`) never folds: a fold there would call more places
    // inside, the unsafe direction.
    let rel = resolved.strip_prefix(root_real).unwrap_or(resolved);
    let joined: String = rel
        .components()
        .filter_map(|segment| match segment {
            Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    let judge = |fold: bool| -> Option<String> {
        let inside = |dir: &Path| {
            if let Some(policy) = apfs {
                policy.strip_prefix(dir, resolved).is_some()
            } else if fold {
                is_inside_dir_any_case(dir, resolved)
            } else {
                is_inside_dir(dir, resolved)
            }
        };
        if store_root_real.is_some_and(inside) {
            return Some("checkpoint-store".to_string());
        }
        if floor_paths.iter().any(|floor| inside(floor)) {
            return Some("state-lane-floor".to_string());
        }
        let protected = if let Some(policy) = apfs {
            policy.protected_metadata_name(&joined)
        } else if fold {
            checkpoint_fs::ntfs::protected_metadata_name_any_case(&joined)
        } else {
            checkpoint_format::layout::protected_metadata_name(&joined)
        };
        protected.map(str::to_string)
    };
    if apfs.is_some() {
        return judge(false);
    }
    if names.folds_boundaries() {
        return judge(true);
    }
    match judge(false) {
        Some(exact) => Some(exact),
        None => judge(true).filter(|_| folds_under(&joined)),
    }
}

/// [`boundary_for`] for a path about to be WRITTEN. A name being created
/// comes from the manifest, and where Win32 rules apply or might
/// (`NameSemantics::refuses_aliases`: Windows; FAT, exFAT, SMB, NTFS or an
/// unrecognised filesystem on Linux) an 8.3 alias in it reaches whatever the
/// volume named it for (`GIT~1` is `.git`), and a trailing dot or space is
/// stripped (`.git.` is `.git`; W23, W24). The planner refuses these before
/// anything changes, on the same condition; this is the executor's own copy
/// of that rule. Deletes and husks use [`boundary_for`]: their names come
/// from a directory listing, which spells the long name.
pub(crate) fn write_boundary_for(
    resolved: &Path,
    root_real: &Path,
    store_root_real: Option<&Path>,
    floor_paths: &[PathBuf],
    names: checkpoint_fs::NameSemantics,
    apfs: Option<checkpoint_fs::apfs::ApfsBoundaryPolicy>,
    folds_under: &dyn Fn(&str) -> bool,
) -> Option<String> {
    if let Some(boundary) = boundary_for(
        resolved,
        root_real,
        store_root_real,
        floor_paths,
        names,
        apfs,
        folds_under,
    ) {
        return Some(boundary);
    }
    if !names.refuses_aliases() {
        return None;
    }
    let rel = resolved.strip_prefix(root_real).unwrap_or(resolved);
    rel.components().find_map(|segment| match segment {
        Component::Normal(name) => {
            let name = name.to_string_lossy();
            if checkpoint_fs::ntfs::may_be_short_name(&name) {
                Some("possible-8.3-short-name".to_string())
            } else if checkpoint_fs::ntfs::may_be_alias(&name)
                || (names.ntfs_names && checkpoint_fs::ntfs::unwritable_reason(&name).is_some())
            {
                Some("name-the-destination-rewrites".to_string())
            } else {
                None
            }
        }
        _ => None,
    })
}

/// [`is_inside_dir`] with each component compared under the NTFS fold. For
/// boundaries only.
fn is_inside_dir_any_case(dir: &Path, candidate: &Path) -> bool {
    checkpoint_fs::ntfs::strip_boundary_prefix_any_case(dir, candidate).is_some()
}

/// `isInsideDir`: true when candidate IS the dir or sits beneath it.
pub fn is_inside_dir(dir: &Path, candidate: &Path) -> bool {
    candidate.strip_prefix(dir).is_ok()
}

/// Decide, IMMEDIATELY BEFORE UNLINKING, whether this path may be unlinked.
/// `authority` proves which live tree we act on; `rel_path` is `/`-separated
/// relative to its REAL root; `store_root_real`/`floor_paths` must arrive
/// ALREADY RESOLVED by the same realpath the targets use (a store reached
/// through a link compares unequal to where the unlink lands).
///
/// HANDLE-RELATIVE OBSERVATION: every existence
/// and type question is asked of the OWNED rooted handle's component walk —
/// never ambient std::fs on the root's NAME. A renamed/replaced root after
/// authority acquisition cannot leak a different tree into the measurement,
/// because the handle holds the witnessed inode, not a path.
/// OBSERVATION-ONLY: pure metadata reads through the owned
/// handle — no mkdir/unlink/chmod exists on this path.
pub fn resolve_for_unlink(
    authority: &crate::LiveTreeAuthority,
    rel_path: &str,
    store_root_real: Option<&Path>,
    floor_paths: &[PathBuf],
) -> UnlinkResolution {
    use checkpoint_fs::backend::EntryKind;
    let root_real = authority.root_real();
    let rooted = authority.rooted();
    let norm = rel_path.replace('\\', "/");
    let full_rel = norm.trim_matches('/');
    // Display path for refusal rows (the handle itself never needs it).
    let display = |rel: &str| root_real.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
    let cannot_tell =
        |e: checkpoint_format::CheckpointError| UnlinkResolution::CannotTell { error: e };

    let parts: Vec<&str> = full_rel.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return cannot_tell(checkpoint_format::error::refusal(
            "restore/invalid-delete-path",
            "delete path resolves to the restore root itself",
            checkpoint_format::JsonObject::from([("path", JsonValue::from(rel_path))]),
        ));
    }

    // PARENT CHAIN through the handle, component by component: absence at
    // any depth means Gone; anything that is not a real directory means the
    // target cannot exist as described (Gone-with-parent); a walk REFUSAL
    // (symlink descent etc.) is CannotTell carrying the typed error.
    for i in 1..parts.len() {
        let prefix = parts[..i].join("/");
        match rooted.metadata(&prefix) {
            Ok(Some(meta)) if meta.kind == EntryKind::Dir => {}
            // R-G4-1: a symlinked ancestor means the target may live
            // OUTSIDE the root and the handle will not reveal where it
            // lands. Refusing beats classifying — and beats the LIE of
            // "gone", which would let an outside file vanish from the
            // ceremony entirely.
            Ok(Some(meta)) if meta.kind == EntryKind::Symlink => {
                return cannot_tell(checkpoint_format::error::refusal(
                    "fs/type-mismatch",
                    format!("ancestor component {prefix:?} is a symlink; the owned handle will not reveal where it lands"),
                    checkpoint_format::JsonObject::from([(
                        "path",
                        JsonValue::from(prefix.as_str()),
                    )]),
                ));
            }
            // RULE: a REGULAR
            // FILE or special where an ancestor directory should be makes
            // every deeper child PROVABLY absent under this name — the
            // realpath(parent) answers ENOTDIR ("no such directory
            // here"), which is absence, not "cannot inspect". Nothing can
            // hide outside the root behind a plain file. Gone is deliberate.
            Ok(Some(_)) => return UnlinkResolution::Gone,
            Ok(None) => return UnlinkResolution::Gone,
            Err(e) => return cannot_tell(e),
        }
    }

    // Boundaries are asked BEFORE existence: a gone file behind a
    // boundary is still a boundary fact.
    let resolved = display(full_rel);
    if let Some(boundary) = boundary_for(
        &resolved,
        root_real,
        store_root_real,
        floor_paths,
        authority.name_semantics(),
        authority.apfs_boundary_names(),
        &|rel| authority.folds_under(rel),
    ) {
        return UnlinkResolution::Protected { resolved, boundary };
    }

    // FINAL component WITHOUT resolution: the handle's metadata lstats the
    // leaf — a link is a thing, never its target.
    match rooted.metadata(full_rel) {
        Ok(None) => UnlinkResolution::Gone,
        Ok(Some(meta)) => {
            if meta.kind == EntryKind::Dir {
                return UnlinkResolution::Directory { resolved };
            }
            // Containment is guaranteed by the walk itself.
            UnlinkResolution::Ok {
                is_link: meta.kind == EntryKind::Symlink,
                size: meta.len,
                resolved,
            }
        }
        Err(e) => cannot_tell(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use checkpoint_fs::NameSemantics;

    const POSIX: NameSemantics = NameSemantics {
        case_insensitive: false,
        ntfs_names: false,
        uncertain: false,
        may_fold_case: false,
    };
    const NTFS: NameSemantics = NameSemantics {
        case_insensitive: true,
        ntfs_names: true,
        uncertain: false,
        may_fold_case: false,
    };
    const CASEFOLD: NameSemantics = NameSemantics {
        case_insensitive: true,
        ntfs_names: false,
        uncertain: false,
        may_fold_case: false,
    };
    const UNKNOWN: NameSemantics = NameSemantics {
        case_insensitive: false,
        ntfs_names: false,
        uncertain: true,
        may_fold_case: false,
    };
    fn never(_: &str) -> bool {
        false
    }

    /// HAZARDS W23: the executor's own boundary check (the one every delete,
    /// write and husk asks immediately before acting) compared names byte
    /// for byte, so on a case-insensitive destination `.GIT` and
    /// `.Checkpoints` were not boundaries. On a case-sensitive one they are
    /// project data and must stay writable.
    #[test]
    fn the_executor_boundary_folds_case_exactly_where_the_destination_does() {
        let root = Path::new("/p");
        let store = PathBuf::from("/p/.checkpoints");
        let floors = vec![PathBuf::from("/p/node_modules/.state")];
        let ask = |rel: &str, names| {
            boundary_for(
                &root.join(rel),
                root,
                Some(&store),
                &floors,
                names,
                None,
                &never,
            )
        };
        for (rel, want) in [
            (".GIT/hooks/post-checkout", ".git"),
            ("a/.Jj/x", ".jj"),
            (".Checkpoint-Workspace", ".checkpoint-workspace"),
            (".Checkpoints/heads/x.json", "checkpoint-store"),
            ("Node_Modules/.STATE/s", "state-lane-floor"),
        ] {
            assert_eq!(ask(rel, NTFS).as_deref(), Some(want), "{rel}");
            assert_eq!(ask(rel, POSIX), None, "{rel} is project data on POSIX");
        }
        for names in [NTFS, POSIX] {
            assert_eq!(ask(".git/hooks/x", names).as_deref(), Some(".git"));
            assert_eq!(
                ask(".checkpoints/heads/x", names).as_deref(),
                Some("checkpoint-store")
            );
            assert_eq!(ask(".checkpointsx/y", names), None);
            assert_eq!(ask("src/main.rs", names), None);
        }
        // Containment itself never folds.
        assert!(!is_inside_dir(&store, &root.join(".Checkpoints/x")));
    }

    #[test]
    fn a_write_through_an_alias_is_a_boundary_where_the_destination_has_them() {
        let root = Path::new("/p");
        let write = |rel: &str, names| {
            write_boundary_for(&root.join(rel), root, None, &[], names, None, &never)
        };
        assert_eq!(
            write("GIT~1/hooks/x", NTFS).as_deref(),
            Some("possible-8.3-short-name")
        );
        assert_eq!(
            write(".git./hooks/x", NTFS).as_deref(),
            Some("name-the-destination-rewrites")
        );
        assert_eq!(write("GIT~1/hooks/x", POSIX), None);
        assert_eq!(write(".git./hooks/x", POSIX), None);
        // A delete names the long name a listing gave it: never refused here.
        assert_eq!(
            boundary_for(&root.join("PROGRA~1"), root, None, &[], NTFS, None, &never),
            None
        );
    }

    /// W24 review: an unrecognised filesystem folds the boundaries and
    /// refuses aliases; a casefold directory folds without Win32 alias rules
    /// (review item 3: the 8.3 gate is Win32 rules, not case folding).
    #[test]
    fn uncertain_and_casefold_destinations_are_judged_apart() {
        let root = Path::new("/p");
        let at = |rel: &str, names| {
            write_boundary_for(&root.join(rel), root, None, &[], names, None, &never)
        };
        assert_eq!(at(".GIT/config", UNKNOWN).as_deref(), Some(".git"));
        assert_eq!(
            at("GIT~1/config", UNKNOWN).as_deref(),
            Some("possible-8.3-short-name")
        );
        assert_eq!(at(".GIT/config", CASEFOLD).as_deref(), Some(".git"));
        assert_eq!(at("doc~1.txt", CASEFOLD), None);
        assert_eq!(at("doc~1.txt", POSIX), None);
    }

    /// W24 review: below a POSIX root a directory that folds (asked through
    /// `folds_under`) makes a case variant a boundary there and only there.
    #[test]
    fn a_folding_directory_below_the_root_is_asked_for_case_variants_only() {
        let root = Path::new("/p");
        let asked = std::cell::RefCell::new(Vec::new());
        let folds_under = |rel: &str| {
            asked.borrow_mut().push(rel.to_string());
            rel.starts_with("steam/")
        };
        let ask =
            |rel: &str| boundary_for(&root.join(rel), root, None, &[], POSIX, None, &folds_under);
        assert_eq!(ask("steam/.GIT/hooks/x").as_deref(), Some(".git"));
        assert_eq!(ask("other/.GIT/hooks/x"), None);
        assert_eq!(ask("steam/.git/hooks/x").as_deref(), Some(".git"));
        assert_eq!(ask("steam/src/main.rs"), None);
        assert_eq!(
            *asked.borrow(),
            vec!["steam/.GIT/hooks/x", "other/.GIT/hooks/x"],
            "asked only where a folded boundary differs from the exact one"
        );
    }
}
