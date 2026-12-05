//! Resolve declared macOS floors before applying destination name policy.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};

use checkpoint_format::{error::refusal, CheckpointError, JsonObject, JsonValue};
use checkpoint_fs::{apfs::ApfsBoundaryPolicy, PlatformRootedDir};
use checkpoint_reconcile::LiveTreeAuthority;

use super::lexical_resolve;

pub(super) fn resolve_macos_floors(
    authority: &LiveTreeAuthority,
    policy: ApfsBoundaryPolicy,
    floors: &[PathBuf],
) -> Result<Vec<PathBuf>, CheckpointError> {
    let root = authority.root_real();
    if !floors.is_empty() {
        authority.assert_root_path(root)?;
    }
    let mut protected = Vec::new();
    for floor in floors {
        let floor = lexical_resolve(floor);
        let prefix = existing_prefix(&floor)?;
        let missing = floor.strip_prefix(&prefix).expect("floor ancestor");
        let existing = fs::canonicalize(&prefix).map_err(|e| unproven(&floor, e))?;
        let mut links = Vec::new();
        trace_links(&prefix, &mut PathBuf::new(), &mut links).map_err(|e| unproven(&floor, e))?;
        let mut relative_paths = Vec::new();
        for link in links {
            let parent = link.parent().expect("a symlink has a parent");
            if let Some(relative) = existing_relative(authority, policy, &floor, parent)? {
                let name = link.file_name().expect("a symlink has a name");
                relative_paths.push(relative.join(name));
            }
        }
        relative_paths.extend(relative_floor(
            authority, policy, &floor, &existing, missing,
        )?);
        for relative in relative_paths {
            if relative.to_str().is_none() {
                return Err(unproven(&floor, "the resolved floor is not UTF-8"));
            }
            if relative.as_os_str().is_empty() {
                protected.push(root.to_path_buf());
            } else {
                protected.push(root.join(relative));
            }
        }
    }
    Ok(protected)
}

/// Record each link at the resolved parent where an unlink would land.
/// Walk relative targets from that parent so their `..` components apply
/// after any links they cross. Native canonicalization checks the endpoint.
fn trace_links(path: &Path, resolved: &mut PathBuf, links: &mut Vec<PathBuf>) -> io::Result<()> {
    const MAX_LINKS: usize = 40;
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                resolved.push(name);
                if fs::symlink_metadata(&*resolved)?.is_symlink() {
                    if links.len() >= MAX_LINKS {
                        return Err(io::Error::other(
                            "state-lane floor crosses more than 40 symlinks",
                        ));
                    }
                    let target = fs::read_link(&*resolved)?;
                    links.push(resolved.clone());
                    resolved.pop();
                    trace_links(&target, resolved, links)?;
                }
            }
            Component::RootDir | Component::Prefix(_) => resolved.push(component.as_os_str()),
        }
    }
    Ok(())
}

/// The canonical existing prefix might be reached through a symlink that
/// only looks like the root under folding. Prove the physical relationship
/// first. Only an absent suffix may be projected using name comparison alone.
fn relative_floor(
    authority: &LiveTreeAuthority,
    policy: ApfsBoundaryPolicy,
    floor: &Path,
    existing: &Path,
    missing: &Path,
) -> Result<Option<PathBuf>, CheckpointError> {
    let root = authority.root_real();
    if let Some(relative) = existing_relative(authority, policy, floor, existing)? {
        return Ok(Some(if missing.as_os_str().is_empty() {
            relative.to_path_buf()
        } else {
            relative.join(missing)
        }));
    }

    // A floor above the root protects the entire tree. For a missing tail,
    // apply policy to what remains after the shared existing ancestor.
    let Some(root_tail) = policy.strip_prefix(existing, root) else {
        return Ok(None);
    };
    let ancestor = root.ancestors().nth(root_tail.components().count());
    let ancestor = ancestor.expect("stripping a prefix leaves its suffix");
    if existing != ancestor {
        if !is_directory(existing, floor)? {
            return Ok(None);
        }
        let open = |path| PlatformRootedDir::open(path).map_err(|e| unproven(floor, e));
        if open(existing)?.identity() != open(ancestor)?.identity() {
            return Ok(None);
        }
    }
    if let Some(relative) = policy.strip_prefix(root_tail, missing) {
        return Ok(Some(relative.to_path_buf()));
    }
    Ok(policy
        .strip_prefix(missing, root_tail)
        .map(|_| PathBuf::new()))
}

fn existing_relative<'a>(
    authority: &LiveTreeAuthority,
    policy: ApfsBoundaryPolicy,
    floor: &Path,
    existing: &'a Path,
) -> Result<Option<&'a Path>, CheckpointError> {
    let root = authority.root_real();
    let Some(relative) = policy.strip_prefix(root, existing) else {
        return Ok(None);
    };
    let prefix = existing.ancestors().nth(relative.components().count());
    let prefix = prefix.expect("stripping a prefix leaves its suffix");
    if prefix == root {
        return Ok(Some(relative));
    }
    if !is_directory(prefix, floor)? {
        return Ok(None);
    }
    match authority.assert_root_path(prefix) {
        Ok(()) => Ok(Some(relative)),
        Err(e) if e.code == "fs/root-identity-changed" => Ok(None),
        Err(e) => Err(unproven(floor, e)),
    }
}

/// Find the longest existing prefix. The leaf probe handles the usual case
/// in one lookup. For a missing suffix, stop at the first absent component.
/// A dangling symlink remains in the prefix, so canonicalization refuses it.
fn existing_prefix(floor: &Path) -> Result<PathBuf, CheckpointError> {
    let absent = |kind| matches!(kind, ErrorKind::NotFound | ErrorKind::NotADirectory);
    match fs::symlink_metadata(floor) {
        Ok(_) => return Ok(floor.to_path_buf()),
        Err(e) if absent(e.kind()) => {}
        Err(e) => return Err(unproven(floor, e)),
    }
    let mut prefix = PathBuf::new();
    for component in floor.components() {
        prefix.push(component.as_os_str());
        match fs::symlink_metadata(&prefix) {
            Ok(_) => {}
            Err(e) if absent(e.kind()) => {
                if !prefix.pop() {
                    return Err(unproven(floor, e));
                }
                break;
            }
            Err(e) => return Err(unproven(floor, e)),
        }
    }
    Ok(prefix)
}

fn is_directory(path: &Path, floor: &Path) -> Result<bool, CheckpointError> {
    fs::metadata(path)
        .map(|metadata| metadata.is_dir())
        .map_err(|e| unproven(floor, e))
}

fn unproven(floor: &Path, reason: impl std::fmt::Display) -> CheckpointError {
    refusal(
        "verbs/floor-unproven",
        format!(
            "could not resolve state-lane floor {} ({reason})",
            floor.display()
        ),
        JsonObject::from([("path", JsonValue::from(floor.display().to_string()))]),
    )
}
