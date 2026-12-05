use super::support::{
    hash, insensitive, manifest, mfile, mlink, observation, ofile, olink, plan, posix_policy,
};
#[cfg(windows)]
use checkpoint_reconcile::Boundary;
use checkpoint_reconcile::{
    plan_reconcile, Conflict, Effect, ManifestEntry, ObservedKind, ReconcilePlan, ReconcilePolicy,
    TreeManifest, TreeObservation,
};

#[test]
fn case_insensitive_destinations_refuse_folded_collisions() {
    let source = manifest(vec![
        mfile("README", 'a', 3, None),
        mfile("readme", 'b', 3, None),
    ]);
    let policy = ReconcilePolicy {
        case_insensitive: true,
        ..posix_policy()
    };
    let err = plan_reconcile(&source, &observation(vec![]), &policy).unwrap_err();
    assert_eq!(err.code, "files/case-collision");
    // Case-sensitive destinations plan both creates.
    let plan = plan(&source, &observation(vec![]));
    assert_eq!(plan.summary.creates, 2);
}

#[test]
fn apfs_fallback_checks_names_only_for_entries_that_can_be_written() {
    let source = manifest(vec![
        mfile("safe.txt", 'a', 3, None),
        mfile(".git/Config", 'b', 3, None),
        mfile(".GIT/config", 'c', 3, None),
    ]);
    let destination = observation(vec![]);
    let policy =
        posix_policy().for_destination(checkpoint_fs::NameSemantics::of_linux_magic(0x2011_BAB0));
    assert_eq!(
        plan_reconcile(&source, &destination, &policy)
            .unwrap_err()
            .code,
        "files/case-collision"
    );

    let policy = ReconcilePolicy {
        apfs_names: Some(checkpoint_fs::apfs::ApfsNamePolicy::CONSERVATIVE),
        ..policy
    };
    let source = manifest(
        source
            .entries()
            .iter()
            .cloned()
            .chain([
                mfile(".git/bad?.txt", 'd', 3, None),
                mfile(".git/GIT~1", 'e', 3, None),
            ])
            .collect(),
    );
    let plan = plan_reconcile(&source, &destination, &policy).unwrap();
    assert!(matches!(
        plan.effects.as_slice(),
        [Effect::CreateFile { path, .. }] if path == "safe.txt"
    ));
    assert_eq!(plan.conflicts.len(), 4);
}

#[test]
fn the_case_collision_refusal_names_the_same_pairs_in_any_manifest_order() {
    let policy = ReconcilePolicy {
        case_insensitive: true,
        ..posix_policy()
    };
    let spellings = ["README.md", "readme.md", "ReadMe.md"];
    let mut seen = Vec::new();
    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
        let source = manifest(
            order
                .iter()
                .map(|&i| mfile(spellings[i], 'a', 3, None))
                .collect(),
        );
        let err = plan_reconcile(&source, &observation(vec![]), &policy).unwrap_err();
        assert_eq!(err.code, "files/case-collision");
        seen.push(
            err.detail
                .get("collisions")
                .map(|c| checkpoint_format::canonicalize(c).unwrap())
                .unwrap(),
        );
    }
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "{seen:?}");
}

/// F3 of the PR #3 review: NTFS pairs Σ with σ wherever they sit; the old
/// `str::to_lowercase` fold turned a word-final Σ into ς, so `ΑΣ` and `ασ`
/// were planned as two files and written over one another.
#[test]
fn a_final_sigma_collides_with_the_small_sigma_as_on_ntfs() {
    let policy = ReconcilePolicy {
        case_insensitive: true,
        ..posix_policy()
    };
    for (a, b) in [("ΑΣ", "ασ"), ("ΑΣ", "ας"), ("dir/ΟΔΥΣΣΕΥΣ", "dir/οδυσσευς")]
    {
        let source = manifest(vec![mfile(a, 'a', 3, None), mfile(b, 'b', 3, None)]);
        let err = plan_reconcile(&source, &observation(vec![]), &policy)
            .expect_err(&format!("{a} and {b} are one name on NTFS"));
        assert_eq!(err.code, "files/case-collision", "{a} / {b}");
    }
    // Two different names stay two files.
    let source = manifest(vec![mfile("ΑΣ", 'a', 3, None), mfile("ΑΤ", 'b', 3, None)]);
    assert_eq!(
        plan_reconcile(&source, &observation(vec![]), &policy)
            .unwrap()
            .summary
            .creates,
        2
    );
}

/// F2 of the PR #3 review: a checkpoint captured on Linux may hold names
/// NTFS cannot create. On a Windows destination the planner refuses the whole
/// restore, naming every path, before anything is changed.
#[test]
fn an_ntfs_destination_refuses_names_windows_cannot_create_naming_all_of_them() {
    let source = manifest(vec![
        mfile("a.txt", 'a', 3, None),
        mfile("z_pipe|x", 'b', 3, None),
        mfile("sub/q?mark", 'c', 3, None),
        mfile("s*tar", 'd', 3, None),
        mfile("lt<x", 'e', 3, None),
        mfile("ctl\u{1}x", 'f', 3, None),
        mfile("dq\"x", 'g', 3, None),
    ]);
    let policy = ReconcilePolicy {
        ntfs_names: true,
        ..posix_policy()
    };
    let err = plan_reconcile(&source, &observation(vec![]), &policy).unwrap_err();
    assert_eq!(err.code, "files/names-unwritable-on-windows");
    let paths: Vec<String> = err
        .detail
        .get("paths")
        .and_then(|p| p.as_array())
        .unwrap()
        .iter()
        .map(|row| {
            row.as_object()
                .and_then(|o| o.get("path"))
                .and_then(|p| p.as_str())
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(paths.len(), 6, "{paths:?}");
    assert!(!paths.iter().any(|p| p == "a.txt"));
    for p in &paths {
        let shown = p.escape_debug().to_string();
        assert!(
            err.message.contains(&shown),
            "{p:?} missing from the message"
        );
    }
    assert!(err.message.contains("restore-files"), "{}", err.message);
    // A POSIX destination plans every one of them.
    let plan = plan(&source, &observation(vec![]));
    assert_eq!(plan.summary.creates, 7);
}

/// On Windows the default policy is the platform's: names fold case (NTFS) and
/// a mode claim is never planned (Windows observes no POSIX modes, so a
/// "differs" verdict would be invented). It protects at least what a
/// case-insensitive destination on Linux does: boundaries fold and 8.3
/// short-name aliases are refused (W23), with no filesystem asked.
#[cfg(windows)]
#[test]
fn the_windows_default_policy_folds_case_and_ignores_modes() {
    let policy = ReconcilePolicy::default();
    assert!(policy.case_insensitive);
    assert!(!policy.mode_observable);
    assert!(policy.ntfs_names && policy.fold_destination_dirs);
    assert!(policy.fold_boundaries && policy.refuse_aliases);

    let source = manifest(vec![
        mfile(".GIT/hooks/post-checkout", 'a', 3, None),
        mfile("ok.txt", 'b', 3, None),
    ]);
    let plan = plan_reconcile(&source, &observation(vec![]), &policy).unwrap();
    assert_eq!(plan.summary.creates, 1, "{:?}", plan.effects);
    assert!(plan.conflicts.contains(&Conflict::InertByBoundary {
        path: ".GIT/hooks/post-checkout".to_string(),
        boundary: Boundary::ProtectedName(".git".to_string()),
    }));
    let source = manifest(vec![mfile("GIT~1/hooks/post-checkout", 'a', 3, None)]);
    let err = plan_reconcile(&source, &observation(vec![]), &policy).unwrap_err();
    assert_eq!(err.code, "files/short-name-alias", "{}", err.message);

    let source = manifest(vec![
        mfile("README", 'a', 3, None),
        mfile("readme", 'b', 3, None),
    ]);
    let err = plan_reconcile(&source, &observation(vec![]), &policy).unwrap_err();
    assert_eq!(err.code, "files/case-collision");

    let source = manifest(vec![mfile("run.sh", 'a', 3, Some(0o755))]);
    let dest = observation(vec![ofile("run.sh", 3, Some('a'), Some(0o644))]);
    let plan = plan_reconcile(&source, &dest, &policy).unwrap();
    assert!(plan.effects.is_empty(), "no chmod without observable modes");
}

/// The detail rows of a `files/case-collision` refusal, as `(kind, paths)`.
fn collision_kinds(err: &checkpoint_format::CheckpointError) -> Vec<(String, Vec<String>)> {
    err.detail
        .get("collisions")
        .and_then(|c| c.as_array())
        .expect("a collisions array")
        .iter()
        .map(|row| {
            let o = row.as_object().expect("a row is an object");
            (
                o.get("kind")
                    .and_then(|k| k.as_str())
                    .expect("every row says what kind of collision it is")
                    .to_string(),
                o.get("paths")
                    .and_then(|p| p.as_array())
                    .expect("paths")
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect(),
            )
        })
        .collect()
}

/// PR #3 review 2, item 3. On NTFS `Foo` (a file) and `foo/bar` (a directory
/// `foo`) are one name used as both: the whole-path comparison never saw it,
/// the plan was `ok`, and the restore failed part way. A file whose folded
/// path is a folded ANCESTOR directory of another entry is refused, a link
/// like a file, and the same spelling too (a malformed manifest).
#[test]
fn a_file_and_a_directory_that_differ_only_by_case_are_refused_before_anything_changes() {
    for (file, below) in [
        ("Foo", "foo/bar"),
        ("aa", "Aa/x"),
        ("foo", "foo/bar"),
        ("top/Name", "top/name/deeper/file"),
        ("\u{391}\u{3a3}", "\u{3b1}\u{3c3}/x"),
        // The directory is the capital: a lowercase fold turns its final
        // sigma into the other one.
        ("\u{3b1}\u{3c3}", "\u{391}\u{3a3}/x"),
    ] {
        for order in [0, 1] {
            let mut entries = vec![mfile(file, 'a', 3, None), mfile(below, 'b', 3, None)];
            if order == 1 {
                entries.reverse();
            }
            let err = plan_reconcile(&manifest(entries), &observation(vec![]), &insensitive())
                .expect_err(&format!("{file} / {below} is one name on NTFS"));
            assert_eq!(err.code, "files/case-collision", "{file} / {below}");
            assert_eq!(
                collision_kinds(&err),
                vec![(
                    "file-directory".to_string(),
                    vec![file.to_string(), below.to_string()]
                )],
                "{file} / {below}, order {order}"
            );
        }
    }
    // A link in place of the file.
    let source = manifest(vec![
        mlink("Foo", "elsewhere"),
        mfile("foo/bar", 'b', 3, None),
    ]);
    let err = plan_reconcile(&source, &observation(vec![]), &insensitive()).unwrap_err();
    assert_eq!(err.code, "files/case-collision");
    // A case-sensitive destination holds both, as Linux did.
    let source = manifest(vec![
        mfile("Foo", 'a', 3, None),
        mfile("foo/bar", 'b', 3, None),
    ]);
    assert_eq!(plan(&source, &observation(vec![])).summary.creates, 2);
}

/// Two directories that differ only by case are ONE directory on NTFS. Each
/// holds different files (or the pair would already be a file collision), so
/// the restore would merge them into one tree whose paths no longer match the
/// checkpoint's (`dir/y` would come back as `Dir/y`): it cannot round-trip,
/// so it is refused.
#[test]
fn two_directories_that_differ_only_by_case_are_refused_as_they_cannot_round_trip() {
    let source = manifest(vec![
        mfile("Dir/x", 'a', 3, None),
        mfile("dir/y", 'b', 3, None),
        mfile("keep.txt", 'c', 3, None),
    ]);
    let err = plan_reconcile(&source, &observation(vec![]), &insensitive()).unwrap_err();
    assert_eq!(err.code, "files/case-collision");
    assert_eq!(
        collision_kinds(&err),
        vec![(
            "directory-directory".to_string(),
            vec!["Dir/x".to_string(), "dir/y".to_string()]
        )]
    );
    // NTFS pairs the two sigmas wherever they sit, a directory name included.
    let source = manifest(vec![
        mfile("\u{391}\u{3a3}/x", 'a', 3, None),
        mfile("\u{3b1}\u{3c3}/y", 'b', 3, None),
    ]);
    let err = plan_reconcile(&source, &observation(vec![]), &insensitive()).unwrap_err();
    assert_eq!(err.code, "files/case-collision");
    // Deeper, and in any manifest order the same rows come back.
    // (Several entries sit under one spelling: the row shows the same one,
    // the least, whatever order the manifest listed them in.)
    let spellings = ["a/B/c", "A/b/d", "A/B/e", "A/B/a", "a/B/zz"];
    let mut seen = Vec::new();
    for order in [[0, 1, 2, 3, 4], [4, 3, 2, 1, 0], [1, 4, 2, 0, 3]] {
        let source = manifest(
            order
                .iter()
                .map(|&i| mfile(spellings[i], 'a', 3, None))
                .collect(),
        );
        let err = plan_reconcile(&source, &observation(vec![]), &insensitive()).unwrap_err();
        assert_eq!(err.code, "files/case-collision");
        seen.push(checkpoint_format::canonicalize(err.detail.get("collisions").unwrap()).unwrap());
    }
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "{seen:?}");
    // Same directory spelled the same is fine, and so are look-alikes.
    let fine = manifest(vec![
        mfile("dir/x", 'a', 3, None),
        mfile("dir/y", 'b', 3, None),
        mfile("dir/Sub/z", 'c', 3, None),
        mfile("dir2/x", 'd', 3, None),
        mfile("foo", 'e', 3, None),
        mfile("foobar/x", 'f', 3, None),
        mfile("Foo.txt", 'g', 3, None),
        mfile("foo.d/bar", 'h', 3, None),
    ]);
    assert_eq!(
        plan_reconcile(&fine, &observation(vec![]), &insensitive())
            .unwrap()
            .summary
            .creates,
        8
    );
    // A case-sensitive destination keeps two directories.
    let source = manifest(vec![
        mfile("Dir/x", 'a', 3, None),
        mfile("dir/y", 'b', 3, None),
    ]);
    assert_eq!(plan(&source, &observation(vec![])).summary.creates, 2);
}

/// Only what a scoped restore (`take`) writes is judged, so naming the files
/// of ONE of the two spellings is the way out.
#[test]
fn a_scoped_restore_is_judged_on_its_selection_for_directory_collisions_too() {
    let source = manifest(vec![
        mfile("Foo", 'a', 3, None),
        mfile("foo/bar", 'b', 3, None),
        mfile("Dir/x", 'c', 3, None),
        mfile("dir/y", 'd', 3, None),
    ]);
    let scoped = |paths: &[&str]| ReconcilePolicy {
        scope: Some(paths.iter().map(|p| p.to_string()).collect()),
        ..insensitive()
    };
    let err = plan_reconcile(&source, &observation(vec![]), &scoped(&["Foo", "foo"])).unwrap_err();
    assert_eq!(err.code, "files/case-collision");
    // One spelling of each is selected: no collision among what is written.
    plan_reconcile(&source, &observation(vec![]), &scoped(&["foo", "Dir"])).unwrap();
    let err = plan_reconcile(&source, &observation(vec![]), &scoped(&["Dir", "dir"])).unwrap_err();
    assert_eq!(err.code, "files/case-collision");
}

// ---- W17: a destination directory spelled differently by case ----

/// The destination folds directory names by case (NTFS) and the planner is
/// asked to see through it, as a restore and a `diff` both do on Windows.
fn folding() -> ReconcilePolicy {
    ReconcilePolicy {
        fold_destination_dirs: true,
        ..posix_policy()
    }
}

fn plan_folding(source: &TreeManifest, dest: &TreeObservation) -> ReconcilePlan {
    plan_reconcile(source, dest, &folding()).unwrap()
}

/// `Sub/f.txt` saved, `Sub` renamed to `SUB`: the file is the same file. The
/// plan is empty, so a second restore is a no-op and `diff` shows nothing.
#[test]
fn a_directory_renamed_by_case_matches_and_plans_nothing() {
    let source = manifest(vec![mfile("Sub/f.txt", 'a', 3, None)]);
    let dest = observation(vec![ofile("SUB/f.txt", 3, Some('a'), None)]);
    let folded = plan_folding(&source, &dest);
    assert!(folded.effects.is_empty(), "{:?}", folded.effects);
    assert!(folded.conflicts.is_empty(), "{:?}", folded.conflicts);
    // The same pair under the exact policy is a create and a delete.
    let exact = plan(&source, &dest);
    assert_eq!(exact.effects.len(), 2, "{:?}", exact.effects);
}

/// Changed bytes in the renamed directory are an update at the manifest's
/// spelling (the write opens the existing directory whichever way it is
/// spelled), and a stray beside it is the only delete.
#[test]
fn a_changed_file_and_a_stray_in_a_case_renamed_directory_are_one_update_and_one_delete() {
    let source = manifest(vec![
        mfile("Sub/f.txt", 'a', 3, None),
        mfile("Sub/deep/g.txt", 'b', 3, None),
    ]);
    let dest = observation(vec![
        ofile("SUB/f.txt", 3, Some('d'), None),
        ofile("sub/DEEP/g.txt", 3, Some('b'), None),
        ofile("SUB/stray.txt", 1, Some('c'), None),
    ]);
    let plan = plan_folding(&source, &dest);
    assert_eq!(
        plan.effects,
        vec![
            Effect::Delete {
                path: "SUB/stray.txt".to_string(),
                kind: ObservedKind::File,
            },
            Effect::WriteFile {
                path: "Sub/f.txt".to_string(),
                hash: Some(hash('a')),
                size: Some(3),
                mode: None,
                prior: ObservedKind::File,
            },
        ]
    );
}

/// Only the DIRECTORY part is folded: a file whose own name differs by case is
/// still replaced by the checkpoint's spelling (delete, then create), as before.
#[test]
fn the_last_component_is_still_compared_exactly() {
    let source = manifest(vec![mfile("Sub/f.txt", 'a', 3, None)]);
    let dest = observation(vec![ofile("SUB/F.TXT", 3, Some('a'), None)]);
    let plan = plan_folding(&source, &dest);
    let kinds: Vec<(&str, &str)> = plan
        .effects
        .iter()
        .map(|e| {
            (
                match e {
                    Effect::CreateFile { .. } => "create",
                    Effect::Delete { .. } => "delete",
                    _ => "other",
                },
                e.path(),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        vec![("delete", "SUB/F.TXT"), ("create", "Sub/f.txt")]
    );
}

/// A link is matched the same way and is rewritten, as it is under the exact
/// spelling.
#[test]
fn a_link_in_a_case_renamed_directory_is_rewritten_not_deleted_and_created() {
    let source = manifest(vec![mlink("Sub/l", "t")]);
    let dest = observation(vec![olink("SUB/l", "t")]);
    let plan = plan_folding(&source, &dest);
    assert_eq!(plan.effects.len(), 1, "{:?}", plan.effects);
    assert!(matches!(plan.effects[0], Effect::RewriteLink { .. }));
}

/// A pair is matched only when it is unambiguous on both sides. Two manifest
/// entries in directories that fold together (a Linux checkpoint; `diff`
/// compares it) are compared by exact names, and so are two destination
/// entries (a per-directory case-sensitive NTFS tree).
#[test]
fn an_ambiguous_pair_is_compared_by_exact_names() {
    // Manifest side: `A/x` and `a/x`; the destination holds `A/x`.
    let source = manifest(vec![mfile("A/x", 'a', 3, None), mfile("a/x", 'b', 3, None)]);
    let dest = observation(vec![ofile("A/x", 3, Some('a'), None)]);
    let plan = plan_folding(&source, &dest);
    assert_eq!(plan.effects.len(), 1, "{:?}", plan.effects);
    assert_eq!(plan.effects[0].path(), "a/x");
    assert!(matches!(plan.effects[0], Effect::CreateFile { .. }));

    // Destination side: `A/x` and `a/x` on disk, the manifest names `A/x`.
    let source = manifest(vec![mfile("A/x", 'a', 3, None)]);
    let dest = observation(vec![
        ofile("A/x", 3, Some('a'), None),
        ofile("a/x", 3, Some('b'), None),
    ]);
    let plan = plan_folding(&source, &dest);
    assert_eq!(
        plan.effects,
        vec![Effect::Delete {
            path: "a/x".to_string(),
            kind: ObservedKind::File,
        }]
    );

    // And a destination pair with no exact match matches neither.
    let source = manifest(vec![mfile("Sub/x", 'a', 3, None)]);
    let dest = observation(vec![
        ofile("SUB/x", 3, Some('a'), None),
        ofile("sub/x", 3, Some('a'), None),
    ]);
    let plan = plan_folding(&source, &dest);
    assert_eq!(plan.effects.len(), 3, "{:?}", plan.effects);
}

/// The exact policy (every non-Windows destination) is unchanged.
#[test]
fn without_the_fold_a_case_renamed_directory_is_two_names() {
    let source = manifest(vec![mfile("Sub/f.txt", 'a', 3, None)]);
    let dest = observation(vec![ofile("SUB/f.txt", 3, Some('a'), None)]);
    let plan = plan(&source, &dest);
    assert_eq!(plan.effects.len(), 2, "{:?}", plan.effects);
}

/// Top-level names have no directory part: `readme.md` and `README.md` stay
/// two names (the last component is exact).
#[test]
fn a_top_level_name_is_always_exact() {
    let source = manifest(vec![mfile("readme.md", 'a', 3, None)]);
    let dest = observation(vec![ofile("README.md", 3, Some('a'), None)]);
    assert_eq!(plan_folding(&source, &dest).effects.len(), 2);
}

/// A scoped restore (`take`) never deletes, and a matched file in a renamed
/// directory is neither written nor named as a stray.
#[test]
fn a_scoped_restore_matches_through_a_case_renamed_directory() {
    let source = manifest(vec![mfile("Sub/f.txt", 'a', 3, None)]);
    let dest = observation(vec![
        ofile("SUB/f.txt", 3, Some('a'), None),
        ofile("SUB/other.txt", 1, Some('c'), None),
    ]);
    let policy = ReconcilePolicy {
        scope: Some(vec!["Sub/f.txt".to_string()]),
        ..folding()
    };
    let plan = plan_reconcile(&source, &dest, &policy).unwrap();
    assert!(plan.effects.is_empty(), "{:?}", plan.effects);
    assert!(
        plan.conflicts
            .iter()
            .all(|c| !matches!(c, Conflict::LeftAlone { path } if path == "SUB/f.txt")),
        "{:?}",
        plan.conflicts
    );
}

// ---- the refusal text (PR #3 review 3, item 6: mutation survivors) ----

/// What a person reads for each kind of collision: the message says in words
/// WHY the two paths are one name, not only that they collide.
#[test]
fn the_refusal_text_says_why_for_each_kind_of_collision() {
    let message = |entries: Vec<ManifestEntry>| {
        plan_reconcile(&manifest(entries), &observation(vec![]), &insensitive())
            .unwrap_err()
            .message
    };
    let file_file = message(vec![
        mfile("README", 'a', 3, None),
        mfile("readme", 'b', 3, None),
    ]);
    assert!(
        file_file.contains("README  <->  readme  (the same name on this filesystem)"),
        "{file_file}"
    );
    let file_dir = message(vec![
        mfile("Foo", 'a', 3, None),
        mfile("foo/bar", 'b', 3, None),
    ]);
    assert!(
        file_dir.contains("Foo  <->  foo/bar  (one name used as both a file and a directory)"),
        "{file_dir}"
    );
    let dir_dir = message(vec![
        mfile("Dir/x", 'a', 3, None),
        mfile("dir/y", 'b', 3, None),
    ]);
    assert!(
        dir_dir.contains(
            "Dir/x  <->  dir/y  (the same directory spelled two ways, which this filesystem merges)"
        ),
        "{dir_dir}"
    );
    // And each kind says only its own reason.
    assert!(
        !file_file.contains("both a file and a directory"),
        "{file_file}"
    );
    assert!(!file_dir.contains("spelled two ways"), "{file_dir}");
    assert!(
        !dir_dir.contains("both a file and a directory"),
        "{dir_dir}"
    );
}

/// `n` file/file collisions `f00`/`F00`, `f01`/`F01`, ...
fn many_collisions(n: usize) -> checkpoint_format::CheckpointError {
    let mut entries = Vec::new();
    for i in 0..n {
        entries.push(mfile(&format!("f{i:02}"), 'a', 3, None));
        entries.push(mfile(&format!("F{i:02}"), 'b', 3, None));
    }
    plan_reconcile(&manifest(entries), &observation(vec![]), &insensitive()).unwrap_err()
}

/// The text shows twenty collisions and counts the rest; `--json` has them all.
/// Exactly twenty is not cut and says nothing about "more", twenty-one shows
/// twenty and says "and 1 more", thirty says "and 10 more".
#[test]
fn the_refusal_lists_twenty_collisions_and_counts_the_rest() {
    let twenty = many_collisions(20);
    assert!(
        twenty.message.contains("F19  <->  f19"),
        "{}",
        twenty.message
    );
    assert!(
        !twenty.message.contains("more"),
        "twenty fit, nothing is left over: {}",
        twenty.message
    );
    assert_eq!(collision_kinds(&twenty).len(), 20);

    let twenty_one = many_collisions(21);
    assert!(
        twenty_one.message.contains("F19  <->  f19"),
        "{}",
        twenty_one.message
    );
    assert!(
        !twenty_one.message.contains("f20"),
        "the twenty-first is cut from the text: {}",
        twenty_one.message
    );
    assert!(
        twenty_one
            .message
            .contains("...and 1 more (all are in --json)"),
        "{}",
        twenty_one.message
    );
    assert_eq!(collision_kinds(&twenty_one).len(), 21, "--json has all");

    let thirty = many_collisions(30);
    assert!(
        thirty
            .message
            .contains("...and 10 more (all are in --json)"),
        "{}",
        thirty.message
    );
    assert!(!thirty.message.contains("f20"), "{}", thirty.message);
    assert_eq!(collision_kinds(&thirty).len(), 30);
}
