//! Property tests for the pure planner, with a hand-rolled xorshift64
//! generator (proptest is not an approved dependency — DESIGN-NOTES.md).

use checkpoint_format::ContentHash;
use checkpoint_reconcile::{
    plan_reconcile, Conflict, Effect, ManifestEntry, ObservedEntry, ReconcilePlan, ReconcilePolicy,
    TreeManifest, TreeObservation,
};

/// xorshift64* — deterministic, portable, no dependencies.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const NAMES: &[&str] = &[
    "a", "b", "src", "docs", "x.rs", "README", "build", "out.log", ".git", "config",
];

fn hash_for(byte: u8) -> String {
    format!("{:02x}", byte).repeat(32)
}

/// One random path of 1–3 segments from a tiny name pool (small pool, so
/// collisions between source and dest are frequent).
fn random_path(rng: &mut Rng) -> String {
    let depth = 1 + rng.below(3);
    (0..depth)
        .map(|_| NAMES[rng.below(NAMES.len() as u64) as usize])
        .collect::<Vec<_>>()
        .join("/")
}

struct Case {
    source: TreeManifest,
    dest: TreeObservation,
    policy: ReconcilePolicy,
}

fn random_case(seed: u64) -> Case {
    let mut rng = Rng::new(seed);
    let mut source_paths: Vec<String> = Vec::new();
    let mut entries: Vec<ManifestEntry> = Vec::new();
    for _ in 0..rng.below(24) {
        let path = random_path(&mut rng);
        // Skip duplicates and protected/unvalidatable paths: TreeManifest
        // construction is entitled to refuse those, and capture never mints
        // them.
        if source_paths.contains(&path)
            || path.split('/').any(|s| s == ".git")
            || checkpoint_fs::validate_rel_path(&path).is_err()
        {
            continue;
        }
        source_paths.push(path.clone());
        if rng.below(4) == 0 {
            entries.push(ManifestEntry::Link {
                path,
                target: format!("target-{}", rng.below(4)),
            });
        } else {
            entries.push(ManifestEntry::File {
                path,
                hash: Some(hash_for(rng.below(4) as u8)),
                size: Some(rng.below(8)),
                mode: if rng.below(2) == 0 {
                    Some(if rng.below(2) == 0 { 0o644 } else { 0o755 })
                } else {
                    None
                },
            });
        }
    }
    let source = TreeManifest::new(None, vec![], None, entries).unwrap();

    let mut dest_entries: Vec<ObservedEntry> = Vec::new();
    let mut dest_paths: Vec<String> = Vec::new();
    for _ in 0..rng.below(24) {
        let path = random_path(&mut rng);
        if dest_paths.contains(&path) {
            continue;
        }
        dest_paths.push(path.clone());
        if rng.below(4) == 0 {
            dest_entries.push(ObservedEntry::Link {
                path,
                target: format!("target-{}", rng.below(4)),
            });
        } else {
            dest_entries.push(ObservedEntry::File {
                path,
                size: rng.below(8),
                hash: Some(ContentHash::new(hash_for(rng.below(4) as u8)).unwrap()),
                mode: Some(if rng.below(2) == 0 { 0o644 } else { 0o755 }),
            });
        }
    }
    let dest = TreeObservation {
        root_id: None,
        entries: dest_entries,
        specials: vec![],
    };

    let policy = ReconcilePolicy {
        apfs_names: None,
        scope: if rng.below(4) == 0 {
            Some(vec!["src".to_string()])
        } else {
            None
        },
        case_insensitive: false,
        fold_destination_dirs: false,
        ntfs_names: false,
        mode_observable: true,
        ..ReconcilePolicy::default()
    };
    Case {
        source,
        dest,
        policy,
    }
}

fn utf16(path: &str) -> Vec<u16> {
    path.encode_utf16().collect()
}

fn assert_sorted_unique_effects(plan: &ReconcilePlan) {
    let paths: Vec<&str> = plan.effects.iter().map(Effect::path).collect();
    for pair in paths.windows(2) {
        assert!(
            utf16(pair[0]) < utf16(pair[1]),
            "effects not strictly sorted: {:?} then {:?}",
            pair[0],
            pair[1]
        );
    }
}

fn assert_conflicts_sorted(plan: &ReconcilePlan) {
    let keyed: Vec<(Vec<u16>, u8)> = plan
        .conflicts
        .iter()
        .map(|c| {
            let rank = match c {
                Conflict::InertByBoundary { .. } => 0,
                Conflict::ProtectedByBoundary { .. } => 1,
                Conflict::ProtectedByIgnore { .. } => 2,
                Conflict::LeftAlone { .. } => 3,
                Conflict::NotClaimed { .. } => 4,
                Conflict::Unaddressable { .. } => 5,
            };
            (utf16(c.path()), rank)
        })
        .collect();
    for pair in keyed.windows(2) {
        assert!(pair[0] <= pair[1], "conflicts not sorted");
    }
}

#[test]
fn planner_properties_hold_across_500_seeds() {
    for seed in 0..500u64 {
        let case = random_case(seed);

        // Determinism: the same inputs produce the identical plan.
        let first = plan_reconcile(&case.source, &case.dest, &case.policy).unwrap();
        let second = plan_reconcile(&case.source, &case.dest, &case.policy).unwrap();
        assert_eq!(first, second, "seed {seed}: not deterministic");

        assert_sorted_unique_effects(&first);
        assert_conflicts_sorted(&first);

        // Partition: every manifest path appears AT MOST ONCE across effects
        // and conflicts. Zero rows is legal for exactly one case: an
        // observed file whose bytes AND mode agree with the claim.
        for entry in case.source.entries() {
            let in_effects = first
                .effects
                .iter()
                .filter(|e| e.path() == entry.path())
                .count();
            let in_conflicts = first
                .conflicts
                .iter()
                .filter(|c| c.path() == entry.path())
                .count();
            assert!(
                in_effects + in_conflicts <= 1,
                "seed {seed}: manifest path {} planned twice",
                entry.path()
            );
            if in_effects + in_conflicts == 0 {
                let silently_matched = match (entry, case.dest.get(entry.path())) {
                    (
                        ManifestEntry::File {
                            hash: Some(hash),
                            size: Some(size),
                            mode,
                            ..
                        },
                        Some(ObservedEntry::File {
                            size: obs_size,
                            hash: Some(obs_hash),
                            mode: obs_mode,
                            ..
                        }),
                    ) => {
                        *size == *obs_size
                            && obs_hash.as_str() == hash
                            && (mode.is_none() || mode == obs_mode)
                    }
                    _ => false,
                };
                assert!(
                    silently_matched,
                    "seed {seed}: manifest path {} silently unmatched",
                    entry.path()
                );
            }
        }

        // A scoped plan never deletes.
        if case.policy.scope.is_some() {
            assert!(
                !first
                    .effects
                    .iter()
                    .any(|e| matches!(e, Effect::Delete { .. })),
                "seed {seed}: scoped plan deletes"
            );
        }

        // The summary agrees with the lists, with the documented field meanings.
        let count =
            |pred: fn(&Effect) -> bool| first.effects.iter().filter(|e| pred(e)).count() as u64;
        assert_eq!(
            first.summary.creates,
            count(|e| { matches!(e, Effect::CreateFile { .. } | Effect::CreateLink { .. }) }),
            "seed {seed}"
        );
        assert_eq!(
            first.summary.updates,
            count(|e| { matches!(e, Effect::WriteFile { .. }) }),
            "seed {seed}"
        );
        assert_eq!(
            first.summary.chmods,
            count(|e| { matches!(e, Effect::Chmod { .. }) }),
            "seed {seed}"
        );
        assert_eq!(
            first.summary.deletes,
            count(|e| { matches!(e, Effect::Delete { .. }) }),
            "seed {seed}"
        );
        assert_eq!(
            first.summary.left_alone,
            first
                .conflicts
                .iter()
                .filter(|c| matches!(c, Conflict::LeftAlone { .. }))
                .count() as u64,
            "seed {seed}"
        );
        assert_eq!(
            first.summary.protected,
            first
                .conflicts
                .iter()
                .filter(|c| matches!(c, Conflict::ProtectedByIgnore { .. }))
                .count() as u64,
            "seed {seed}"
        );
    }
}

#[test]
fn an_identity_observation_plans_only_link_rewrites() {
    // Dest is exactly the manifest: no file effects, no chmods (modes
    // agree), links still rewrite unconditionally.
    let mut entries = Vec::new();
    let mut observed = Vec::new();
    for i in 0..50u8 {
        let path = format!("dir-{}/file-{}", i % 5, i);
        entries.push(ManifestEntry::File {
            path: path.clone(),
            hash: Some(hash_for(i)),
            size: Some(u64::from(i)),
            mode: Some(0o644),
        });
        observed.push(ObservedEntry::File {
            path,
            size: u64::from(i),
            hash: Some(ContentHash::new(hash_for(i)).unwrap()),
            mode: Some(0o644),
        });
        let link = format!("dir-{}/link-{}", i % 5, i);
        entries.push(ManifestEntry::Link {
            path: link.clone(),
            target: "t".to_string(),
        });
        observed.push(ObservedEntry::Link {
            path: link,
            target: "t".to_string(),
        });
    }
    let source = TreeManifest::new(None, vec![], None, entries).unwrap();
    let dest = TreeObservation {
        root_id: None,
        entries: observed,
        specials: vec![],
    };
    let plan = plan_reconcile(&source, &dest, &ReconcilePolicy::default()).unwrap();
    assert!(
        plan.effects
            .iter()
            .all(|e| matches!(e, Effect::RewriteLink { .. })),
        "identity observation should plan nothing but link rewrites"
    );
    assert_eq!(plan.effects.len(), 50);
    assert!(plan.conflicts.is_empty());
}

#[test]
fn a_10k_entry_plan_is_fast_and_deterministic() {
    let mut entries = Vec::new();
    let mut observed = Vec::new();
    for i in 0..10_000u32 {
        let path = format!("tree/{:04}/{:04}", i % 100, i);
        entries.push(ManifestEntry::File {
            path: path.clone(),
            hash: Some(hash_for((i % 251) as u8)),
            size: Some(u64::from(i % 97)),
            mode: Some(0o644),
        });
        if i % 3 != 0 {
            // Two thirds present, half of those changed.
            let (size, h, mode) = if i % 2 == 0 {
                (u64::from(i % 97), (i % 251) as u8, 0o644)
            } else {
                (u64::from(i % 97) + 1, (i % 251) as u8, 0o644)
            };
            observed.push(ObservedEntry::File {
                path,
                size,
                hash: Some(ContentHash::new(hash_for(h)).unwrap()),
                mode: Some(mode),
            });
        }
    }
    let source = TreeManifest::new(None, vec![], None, entries).unwrap();
    let dest = TreeObservation {
        root_id: None,
        entries: observed,
        specials: vec![],
    };
    let first = plan_reconcile(&source, &dest, &ReconcilePolicy::default()).unwrap();
    let second = plan_reconcile(&source, &dest, &ReconcilePolicy::default()).unwrap();
    assert_eq!(first, second);
    assert_sorted_unique_effects(&first);
    assert!(first.summary.creates > 0);
    assert!(first.summary.updates > 0);
}
