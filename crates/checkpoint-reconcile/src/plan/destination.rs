use checkpoint_format::CheckpointError;

use crate::manifest::{ObservedEntry, TreeManifest, TreeObservation};
use crate::policy::ReconcilePolicy;

/// Matching of a destination entry to a manifest entry whose DIRECTORY part is
/// spelled differently by case only (see
/// [`ReconcilePolicy::fold_destination_dirs`]). The key is the directory part
/// under NTFS's fold plus the last component exactly. A key is used only when
/// exactly one manifest entry and exactly one destination entry carry it.
pub struct DestinationMatcher<'a> {
    apfs: Option<crate::apfs::ObservedPaths>,
    observed: Option<std::collections::HashMap<&'a str, &'a ObservedEntry>>,
    enabled: bool,
    manifest_keys: std::collections::HashMap<String, usize>,
    dest: std::collections::HashMap<String, (usize, &'a ObservedEntry)>,
}

impl<'a> DestinationMatcher<'a> {
    /// A matcher for `source` against `dest` under `policy` (only
    /// [`ReconcilePolicy::fold_destination_dirs`] is read).
    pub fn new(policy: &ReconcilePolicy, source: &TreeManifest, dest: &'a TreeObservation) -> Self {
        let apfs = policy.apfs_names.map(|apfs| {
            crate::apfs::ObservedPaths::new(
                apfs,
                dest.entries
                    .iter()
                    .map(ObservedEntry::path)
                    .chain(dest.specials.iter().map(|entry| entry.path.as_str())),
            )
        });
        let enabled = apfs.is_none() && policy.fold_destination_dirs;
        let mut out = DestinationMatcher {
            observed: apfs.as_ref().map(|_| dest.index()),
            apfs,
            enabled,
            manifest_keys: std::collections::HashMap::new(),
            dest: std::collections::HashMap::new(),
        };
        if !enabled {
            return out;
        }
        for entry in source.entries() {
            *out.manifest_keys
                .entry(Self::key(entry.path()))
                .or_insert(0) += 1;
        }
        for entry in &dest.entries {
            out.dest
                .entry(Self::key(entry.path()))
                .and_modify(|slot| slot.0 += 1)
                .or_insert((1, entry));
        }
        out
    }

    fn key(path: &str) -> String {
        match path.rfind('/') {
            Some(at) => format!(
                "{}/{}",
                checkpoint_fs::ntfs::fold_for_ntfs(&path[..at]),
                &path[at + 1..]
            ),
            None => path.to_string(),
        }
    }

    /// The destination entry that stands for the manifest path `path` with
    /// its directories spelled differently, if exactly one does.
    pub fn counterpart(&self, path: &str) -> Option<&'a ObservedEntry> {
        self.counterpart_checked(path).ok().flatten()
    }

    pub(super) fn counterpart_checked(
        &self,
        path: &str,
    ) -> Result<Option<&'a ObservedEntry>, CheckpointError> {
        if let Some((apfs, observed)) = self.apfs.as_ref().zip(self.observed.as_ref()) {
            return Ok(apfs
                .find(path)?
                .and_then(|name| observed.get(name.as_str()).copied()));
        }
        if !self.enabled {
            return Ok(None);
        }
        let key = Self::key(path);
        if self.manifest_keys.get(&key) != Some(&1) {
            return Ok(None);
        }
        Ok(match self.dest.get(&key) {
            Some((1, entry)) => Some(entry),
            _ => None,
        })
    }

    /// Whether the destination path `rel` is the unambiguous counterpart of
    /// some manifest entry (so it is neither a stray nor a delete).
    pub(super) fn is_counterpart_of_a_manifest_entry(&self, rel: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let key = Self::key(rel);
        self.manifest_keys.get(&key) == Some(&1) && matches!(self.dest.get(&key), Some((1, _)))
    }
}
