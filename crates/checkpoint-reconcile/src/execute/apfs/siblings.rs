//! Per-pass APFS directory snapshots. Keep a snapshot only while the
//! current directory handle reports the same identity and change times.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

use checkpoint_format::CheckpointError;
use checkpoint_fs::apfs::ApfsNamePolicy;
use checkpoint_fs::backend::StatFacts;
use checkpoint_fs::{EntryKind, PlatformDir, PlatformRootedDir};

use crate::apfs::{join, unproven, Names};

use super::{index_directory, LIST_BUDGET};

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
pub(super) struct Siblings {
    directories: Mutex<BTreeMap<String, Arc<Mutex<Option<Snapshot>>>>>,
    // A missing parent can require mkdirs at several levels. Keep that
    // single operation apart from publications in any of those directories.
    pub(super) mkdirs: RwLock<()>,
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    scans: Arc<AtomicUsize>,
}

struct Snapshot {
    stamp: StatFacts,
    names: Names,
}

pub(super) struct LockedDirectory<'a> {
    path: &'a str,
    snapshot: &'a mut Option<Snapshot>,
}

fn open_parent(root: &PlatformRootedDir, parent: &str) -> Result<PlatformDir, CheckpointError> {
    // Reopen through the held root so a rebound parent cannot reuse an
    // old snapshot. Stat and list the same directory handle.
    let mut dir = root.walk_root()?;
    let mut prefix = String::new();
    for part in parent.split('/').filter(|_| !parent.is_empty()) {
        prefix = join(&prefix, part);
        dir = root
            .walk_open_dir(&dir, part, &prefix)?
            .ok_or_else(|| unproven(&prefix))?;
    }
    Ok(dir)
}

fn stamp(
    root: &PlatformRootedDir,
    dir: &PlatformDir,
    parent: &str,
) -> Result<Option<StatFacts>, CheckpointError> {
    let meta = root
        .walk_metadata(dir, ".", parent)?
        .filter(|meta| meta.kind == EntryKind::Dir)
        .ok_or_else(|| unproven(parent))?;
    Ok(meta.facts.filter(|facts| {
        facts.device.is_some() && facts.inode.is_some() && facts.ctime_ns.is_some()
    }))
}

fn is_listed(
    names: &Names,
    policy: ApfsNamePolicy,
    parent: &str,
    name: &str,
) -> Result<bool, CheckpointError> {
    match names.find(policy, name) {
        Ok(None) => Ok(false),
        Ok(Some(listed)) if listed == name => Ok(true),
        _ => Err(unproven(&join(parent, name))),
    }
}

impl Siblings {
    pub(super) fn with_directory<T>(
        &self,
        parent: &str,
        work: impl FnOnce(&mut LockedDirectory<'_>) -> Result<T, CheckpointError>,
    ) -> Result<T, CheckpointError> {
        let directory = {
            let mut directories = self.directories.lock().map_err(|_| unproven(parent))?;
            directories
                .get(parent)
                .cloned()
                .unwrap_or_else(|| directories.entry(parent.to_string()).or_default().clone())
        };
        let mut snapshot = directory.lock().map_err(|_| unproven(parent))?;
        work(&mut LockedDirectory {
            path: parent,
            snapshot: &mut snapshot,
        })
    }

    pub(super) fn is_listed(
        &self,
        root: &PlatformRootedDir,
        policy: ApfsNamePolicy,
        parent: &str,
        name: &str,
        held: Option<&mut LockedDirectory<'_>>,
    ) -> Result<bool, CheckpointError> {
        let check = |directory: &mut LockedDirectory<'_>| {
            let dir = open_parent(root, parent)?;
            self.is_listed_at(directory, root, &dir, policy, name, None)
        };
        if let Some(held) = held.filter(|dir| dir.path == parent) {
            return check(held);
        }
        self.with_directory(parent, check)
    }

    pub(super) fn is_listed_at(
        &self,
        locked: &mut LockedDirectory<'_>,
        root: &PlatformRootedDir,
        dir: &PlatformDir,
        policy: ApfsNamePolicy,
        name: &str,
        staging: Option<&str>,
    ) -> Result<bool, CheckpointError> {
        let parent = locked.path;
        let before = stamp(root, dir, parent)?;
        if let Some(snapshot) = &*locked.snapshot {
            if Some(snapshot.stamp) == before {
                return is_listed(&snapshot.names, policy, parent, name);
            }
        }
        *locked.snapshot = None;
        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
        self.scans.fetch_add(1, Ordering::Relaxed);
        let mut listing = root.walk_list(dir, parent, LIST_BUDGET)?;
        if let Some(staging) = staging {
            listing.retain(|entry| entry.name != staging);
        }
        let names = index_directory(listing, policy);
        let result = is_listed(&names, policy, parent, name);
        // A concurrent mutation can split a listing. Use an unstable
        // listing for this check only.
        if let Some(before) = before {
            if stamp(root, dir, parent)? == Some(before) {
                *locked.snapshot = Some(Snapshot {
                    stamp: before,
                    names,
                });
            }
        }
        result
    }

    pub(super) fn ensure_dir_all(
        &self,
        root: &PlatformRootedDir,
        policy: ApfsNamePolicy,
        rel: &str,
    ) -> Result<(), CheckpointError> {
        let _mkdirs = self.mkdirs.write().map_err(|_| unproven(rel))?;
        root.ensure_dir_all_with(
            rel,
            |dir, path| {
                let (name, parents) = path.split_last().expect("mkdir has a child name");
                self.with_directory(&parents.join("/"), |locked| {
                    self.is_listed_at(locked, root, dir, policy, name, None)
                        .map(drop)
                })
            },
            |dir, path| {
                let (name, parents) = path.split_last().expect("mkdir has a child name");
                let _ = self.with_directory(&parents.join("/"), |locked| {
                    locked.record_stamp(stamp(root, dir, locked.path), |names| {
                        names.insert(policy, name);
                    });
                    Ok(())
                });
            },
        )
    }

    pub(super) fn forget_subtree(&self, path: &str) {
        if let Ok(mut directories) = self.directories.lock() {
            directories.remove(path);
            let prefix = format!("{path}/");
            let descendants: Vec<_> = directories
                .range(prefix.clone()..)
                .take_while(|(rel, _)| rel.starts_with(&prefix))
                .map(|(rel, _)| rel.clone())
                .collect();
            for rel in descendants {
                directories.remove(&rel);
            }
        }
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    pub(super) fn with_scan_counter(mut self, scans: Arc<AtomicUsize>) -> Self {
        self.scans = scans;
        self
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    pub(super) fn scans(&self) -> usize {
        self.scans.load(Ordering::Relaxed)
    }
}

impl LockedDirectory<'_> {
    pub(super) fn staging_created(&mut self, root: &PlatformRootedDir, dir: &PlatformDir) {
        // Adopt the stamp of our exclusive create while keeping the
        // temporary name out of the index.
        self.record_stamp(stamp(root, dir, self.path), |_| {});
    }

    pub(super) fn record_effect(
        &mut self,
        root: &PlatformRootedDir,
        edit: impl FnOnce(&mut Names),
    ) {
        if self.snapshot.is_none() {
            return;
        }
        let after = open_parent(root, self.path).and_then(|dir| stamp(root, &dir, self.path));
        self.record_stamp(after, edit);
    }

    fn record_stamp(
        &mut self,
        after: Result<Option<StatFacts>, CheckpointError>,
        edit: impl FnOnce(&mut Names),
    ) {
        let Some(mut snapshot) = self.snapshot.take() else {
            return;
        };
        if let Ok(Some(after)) = after {
            if (after.device, after.inode, after.birth_ns)
                == (
                    snapshot.stamp.device,
                    snapshot.stamp.inode,
                    snapshot.stamp.birth_ns,
                )
            {
                edit(&mut snapshot.names);
                snapshot.stamp = after;
                *self.snapshot = Some(snapshot);
            }
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn forgetting_a_husk_drops_only_its_subtree() {
        let siblings = Siblings::default();
        for path in ["", "docs", "docs/child", "docs/child/nested", "docs-old"] {
            siblings.with_directory(path, |_| Ok(())).unwrap();
        }
        siblings.forget_subtree("docs");
        let directories = siblings.directories.lock().unwrap();
        let paths: Vec<_> = directories.keys().map(String::as_str).collect();
        assert_eq!(paths, ["", "docs-old"]);
    }
}
