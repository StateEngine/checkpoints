//! Planner unit scenarios — one test per decision class of the planner,
//! exercised against the pure planner.

use checkpoint_format::ContentHash;
use checkpoint_reconcile::{
    plan_reconcile, ManifestEntry, ObservedEntry, ReconcilePlan, ReconcilePolicy, TreeManifest,
    TreeObservation,
};

pub(super) fn hash(ch: char) -> String {
    ch.to_string().repeat(64)
}

pub(super) fn mfile(path: &str, h: char, size: u64, mode: Option<u32>) -> ManifestEntry {
    ManifestEntry::File {
        path: path.to_string(),
        hash: Some(hash(h)),
        size: Some(size),
        mode,
    }
}

pub(super) fn mlink(path: &str, target: &str) -> ManifestEntry {
    ManifestEntry::Link {
        path: path.to_string(),
        target: target.to_string(),
    }
}

pub(super) fn ofile(path: &str, size: u64, h: Option<char>, mode: Option<u32>) -> ObservedEntry {
    ObservedEntry::File {
        path: path.to_string(),
        size,
        hash: h.map(|c| ContentHash::new(hash(c)).unwrap()),
        mode,
    }
}

pub(super) fn olink(path: &str, target: &str) -> ObservedEntry {
    ObservedEntry::Link {
        path: path.to_string(),
        target: target.to_string(),
    }
}

pub(super) fn manifest(entries: Vec<ManifestEntry>) -> TreeManifest {
    TreeManifest::new(None, vec![], None, entries).unwrap()
}

pub(super) fn observation(entries: Vec<ObservedEntry>) -> TreeObservation {
    TreeObservation {
        root_id: None,
        entries,
        specials: vec![],
    }
}

/// The planner is pure, so these units pin it under the POSIX policy (a case
/// sensitive destination whose modes are observable, whose boundaries compare
/// exactly and which has no short-name aliases), whatever platform runs them.
/// Every name rule is spelled out: the platform default differs on Windows
/// (`ReconcilePolicy::default`: case-insensitive, folded boundaries, aliases
/// refused, modes unobservable) and is pinned by the Windows test below.
pub(super) fn posix_policy() -> ReconcilePolicy {
    ReconcilePolicy {
        apfs_names: None,
        case_insensitive: false,
        fold_destination_dirs: false,
        ntfs_names: false,
        fold_boundaries: false,
        refuse_aliases: false,
        mode_observable: true,
        ..ReconcilePolicy::default()
    }
}

pub(super) fn plan(source: &TreeManifest, dest: &TreeObservation) -> ReconcilePlan {
    plan_reconcile(source, dest, &posix_policy()).unwrap()
}

pub(super) fn insensitive() -> ReconcilePolicy {
    ReconcilePolicy {
        case_insensitive: true,
        ..posix_policy()
    }
}
