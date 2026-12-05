//! Prospective emptied-directory derivation.

use std::collections::BTreeSet;

use checkpoint_fs::apfs::{ApfsNameKey, ApfsNamePolicy};

use crate::announce::{Announcement, ManifestEntry};

/// Emptied dirs (deepest-first) and kept dirs with remaining-child counts.
pub type EmptiedReport = (Vec<String>, Vec<(String, usize)>);

/// Transfer the prospective husk derivation into the spoken announcement.
pub fn apply_emptied_report(report: &EmptiedReport, announcement: &mut Announcement) {
    announcement.emptied_dirs = report.0.clone();
    announcement.kept_dirs = report.1.clone();
}

fn path_key(policy: ApfsNamePolicy, path: &str) -> Vec<ApfsNameKey> {
    path.split('/')
        .map(|part| policy.comparison_key(part))
        .collect()
}

fn key_prefix_matches(prefix: &[ApfsNameKey], path: &[ApfsNameKey]) -> bool {
    path.get(..prefix.len())
        .is_some_and(|head| prefix.iter().zip(head).all(|(a, b)| a.collides_with(b)))
}

/// Faithful to `describeEmptiedDirectories`:
/// candidates are all proper ancestors of all doomed paths collected up
/// front, then evaluated deepest-first. A directory holding any manifest
/// entry survives because the write pass repopulates it. Every question is
/// asked through the owned handle; an unreadable or refused directory is
/// never removed.
pub fn derive_emptied_directories(
    authority: &crate::LiveTreeAuthority,
    doomed: &[String],
    manifest_entries: &[ManifestEntry],
) -> std::io::Result<EmptiedReport> {
    use checkpoint_fs::backend::EntryKind;
    let rooted = authority.rooted();

    // Every PROPER ancestor of a doomed path, deepest first.
    let mut candidates: Vec<String> = Vec::new();
    for target in doomed {
        let mut dir = target.rsplit_once('/').map(|(p, _)| p.to_string());
        while let Some(d) = dir {
            dir = d.rsplit_once('/').map(|(p, _)| p.to_string());
            if !candidates.contains(&d) {
                candidates.push(d);
            }
        }
    }
    candidates.sort_by(|a, b| {
        b.split('/')
            .count()
            .cmp(&a.split('/').count())
            .then(a.cmp(b))
    });

    let keys = authority
        .apfs_names()
        .filter(|_| !candidates.is_empty())
        .map(|policy| {
            let doomed_keys = doomed
                .iter()
                .map(|path| path_key(policy, path))
                .collect::<Vec<_>>();
            let manifest_keys = manifest_entries
                .iter()
                .map(|entry| path_key(policy, entry.path()))
                .collect::<Vec<_>>();
            (policy, doomed_keys, manifest_keys)
        });

    let mut emptied: BTreeSet<String> = BTreeSet::new();
    let mut kept: Vec<(String, usize)> = Vec::new();
    for dir in candidates {
        let survives = if let Some((policy, _, manifest_keys)) = &keys {
            let key = path_key(*policy, &dir);
            manifest_keys
                .iter()
                .any(|path| key_prefix_matches(&key, path))
        } else {
            let prefix = format!("{dir}/");
            manifest_entries
                .iter()
                .any(|entry| entry.path().starts_with(&prefix))
        };
        if survives {
            continue;
        }
        // Fail-safe-by-design: absent/unreadable/refused ->
        // NOT removed, per directory. One bad husk never aborts the report.
        let children = match rooted.read_dir(&dir) {
            Ok(Some(c)) => c,
            Ok(None) | Err(_) => continue,
        };
        let left_behind = children
            .iter()
            .filter(|c| {
                let rel = format!("{dir}/{}", c.name.to_string_lossy());
                if c.kind == EntryKind::Dir {
                    !emptied.contains(&rel)
                } else {
                    if let Some((policy, doomed_keys, _)) = &keys {
                        let child = path_key(*policy, &rel);
                        !doomed_keys.iter().any(|path| {
                            path.len() == child.len() && key_prefix_matches(path, &child)
                        })
                    } else {
                        !doomed.contains(&rel)
                    }
                }
            })
            .count();
        if left_behind == 0 {
            emptied.insert(dir);
        } else if !kept.iter().any(|(p, _)| p == &dir) {
            kept.push((dir, left_behind));
        }
    }
    // Deepest-first output order (the order removal must run in).
    let mut emptied: Vec<String> = emptied.into_iter().collect();
    emptied.sort_by(|a, b| {
        b.split('/')
            .count()
            .cmp(&a.split('/').count())
            .then(a.cmp(b))
    });
    Ok((emptied, kept))
}
