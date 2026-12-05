//! Native APFS selector and store-backed rescue checks.
#![cfg(target_os = "macos")]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use checkpoint_cas::BlobReader;
use checkpoint_format::{sha256_hex, RecordId};
use checkpoint_history::lanes::{read_manifest, LaneRegistryReader, FILES_LANE};
use checkpoint_history::records::RecordStoreReader;
use checkpoint_reconcile::announce::DEFAULT_DELETE_THRESHOLDS;
use checkpoint_reconcile::{
    plan_reconcile, Boundary, Conflict, LiveTreeAuthority, ManifestEntry, ReconcilePolicy,
    TreeManifest, TreeObservation,
};
use checkpoint_verbs::take::{take_files, TakeOutcome};
use common::{
    capture_files, capture_files_and_state, head_checkpoint_id, name_head, open_store, read_head,
    set_current, write_file, StoreFixture, TempDir,
};

fn take(
    store: &StoreFixture,
    root: &Path,
    selector: &str,
    dry_run: bool,
) -> Result<TakeOutcome, checkpoint_format::CheckpointError> {
    take_files(
        &store.publisher,
        "main",
        Some(root),
        &[selector],
        !dry_run,
        true,
        false,
        dry_run,
        DEFAULT_DELETE_THRESHOLDS,
    )
}

#[test]
fn the_store_rescue_captures_listed_paths_even_when_ignored() {
    let base = TempDir::new("mac-alias-rescue");
    let store = open_store(&base.0);
    let root = base.0.join("target");

    write_file(&root.join("probe"), b"case probe");
    let folds = root.join("PROBE").is_file();
    fs::remove_file(root.join("probe")).unwrap();
    let (saved, live) = if folds {
        ("src", "SRC")
    } else {
        ("Café", "Cafe\u{301}")
    };
    let entry = format!("{saved}/a");
    let live_entry = format!("{live}/a");
    write_file(&root.join(&entry), b"from checkpoint");
    write_file(
        &root.join(".ckptignore"),
        format!("/{live}/*\n/{live}\n/private\n").as_bytes(),
    );
    write_file(&root.join("another-file"), b"another rescue entry");
    let record = capture_files(&store, &root);
    name_head(&store, "main", &record);
    set_current(&store, "main");

    fs::rename(root.join(saved), root.join("temporary")).unwrap();
    fs::rename(root.join("temporary"), root.join(live)).unwrap();
    assert!(fs::read_dir(&root)
        .unwrap()
        .any(|item| item.unwrap().file_name() == live));
    write_file(&root.join(&live_entry), b"old working bytes");
    write_file(
        &root.join(live).join("ignored-sibling"),
        b"leave out of rescue",
    );
    write_file(
        &root.join("PRIVATE/notes"),
        b"leave private notes out of rescue",
    );
    let preview = take(&store, &root, &entry, true).unwrap();
    assert_eq!(preview.taking, [entry.as_str()]);

    let outcome = take(&store, &root, &entry, false).unwrap();
    assert_eq!(
        fs::read(root.join(&live_entry)).unwrap(),
        b"from checkpoint"
    );
    let head = read_head(&store, &outcome.rescue_head.unwrap());
    let id = RecordId::new(head_checkpoint_id(&head)).unwrap();
    let record = RecordStoreReader::new(&store.publisher.paths().records_dir)
        .read(&id)
        .unwrap();
    let blobs = BlobReader::new(store.publisher.paths());
    let payload = read_manifest(
        &blobs,
        &LaneRegistryReader::engine_lanes(),
        &record,
        FILES_LANE,
    )
    .unwrap();
    let manifest = checkpoint_reconcile::TreeManifest::from_payload(&payload).unwrap();
    let entries = manifest.entries();
    assert!(entries.iter().any(|entry| match entry {
        checkpoint_reconcile::ManifestEntry::File { path, hash, .. } => {
            path == &live_entry
                && hash.as_deref() == Some(sha256_hex(b"old working bytes").as_str())
        }
        _ => false,
    }));
    assert!(manifest.contains("another-file"));
    assert!(!manifest.contains(&format!("{live}/ignored-sibling")));
    assert!(!manifest.contains("PRIVATE/notes"));
    assert_eq!(
        fs::read(root.join("PRIVATE/notes")).unwrap(),
        b"leave private notes out of rescue"
    );
    assert_eq!(
        manifest.ignore_patterns(),
        [format!("/{live}/*"), format!("/{live}"), "/private".into()]
    );
}

#[test]
fn absolute_selectors_accept_only_a_prefix_that_opens_the_held_root() {
    let base = TempDir::new("mac-absolute-selector");
    let store = open_store(&base.0);
    let root = base.0.join("Café");
    write_file(&root.join("selected"), b"from checkpoint");
    let record = capture_files(&store, &root);
    name_head(&store, "main", &record);
    set_current(&store, "main");
    fs::remove_file(root.join("selected")).unwrap();

    let canonical_alias = base.0.join("Cafe\u{301}/selected");
    let preview = take(&store, &root, canonical_alias.to_str().unwrap(), true).unwrap();
    assert_eq!(preview.taking, ["selected"]);

    let upper = base.0.join("CAFÉ");
    let selector = upper.join("selected");
    if upper.is_dir() {
        let preview = take(&store, &root, selector.to_str().unwrap(), true).unwrap();
        assert_eq!(preview.taking, ["selected"]);
    } else {
        fs::create_dir(&upper).unwrap();
        let refused = take(&store, &root, selector.to_str().unwrap(), true).unwrap_err();
        assert_eq!(refused.code, "take/path-outside-root");
    }
    assert!(!root.join("selected").exists());
    assert!(common::rescue_heads(&store, "take").is_empty());
}

#[test]
fn exfat_selectors_and_planning_protect_the_same_unicode_floor() {
    const FLOOR: &str = "a\u{0345}\u{0300}";
    const SELECTOR: &str = "a\u{03B9}\u{0300}/file";

    struct Mount(PathBuf);
    impl Drop for Mount {
        fn drop(&mut self) {
            let _ = Command::new("hdiutil")
                .args(["detach", "-force"])
                .arg(&self.0)
                .output();
        }
    }
    fn image(args: &[&str]) {
        let output = Command::new("hdiutil").args(args).output().unwrap();
        assert!(
            output.status.success(),
            "hdiutil {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let base = TempDir::new("mac-exfat-floor");
    let store = open_store(&base.0);
    let disk = base.0.join("floor.dmg");
    let mount = base.0.join("volume");
    fs::create_dir(&mount).unwrap();
    image(&[
        "create",
        "-size",
        "64m",
        "-layout",
        "NONE",
        "-fs",
        "ExFAT",
        "-volname",
        "CKPTFLOOR",
        disk.to_str().unwrap(),
    ]);
    image(&[
        "attach",
        "-nobrowse",
        "-mountpoint",
        mount.to_str().unwrap(),
        disk.to_str().unwrap(),
    ]);
    let mount = Mount(mount);
    let root = mount.0.join("target");
    fs::create_dir(&root).unwrap();
    let rooted = checkpoint_fs::PlatformRootedDir::open(&root).unwrap();
    assert!(rooted.apfs_name_policy().is_none());
    let authority = LiveTreeAuthority::from_rooted(rooted, &root).unwrap();
    assert!(!authority.apfs_names().unwrap().contains(FLOOR, SELECTOR));
    assert!(checkpoint_fs::ntfs::prefix_contains_any_case(
        FLOOR, SELECTOR
    ));
    write_file(&root.join(SELECTOR), b"protected floor content");
    write_file(&root.join("visible"), b"outside the floor");
    let boundary = checkpoint_capture::walk::Boundary::new(authority.root_real())
        .with_floor_paths(vec![authority.root_real().join(FLOOR)]);
    let observed = authority
        .walk_observed(&boundary, &checkpoint_capture::ignore::IgnoreSet::none())
        .unwrap();
    assert_eq!(
        observed
            .entries
            .iter()
            .map(|entry| entry.path.as_str())
            .collect::<Vec<_>>(),
        ["visible"]
    );

    let source = base.0.join("source");
    write_file(&source.join(SELECTOR), b"from checkpoint");
    let record = capture_files_and_state(&store, &source, &root.join(FLOOR));
    name_head(&store, "main", &record);
    set_current(&store, "main");
    let refusal = take(&store, &root, SELECTOR, true).unwrap_err();
    assert_eq!(refusal.code, "take/path-in-boundary");
    assert_eq!(
        refusal.detail.get("boundary").and_then(|v| v.as_str()),
        Some("state-lane-floor")
    );

    let manifest = TreeManifest::new(
        None,
        Vec::new(),
        None,
        vec![ManifestEntry::File {
            path: SELECTOR.into(),
            hash: Some(sha256_hex(b"from checkpoint")),
            size: Some(b"from checkpoint".len() as u64),
            mode: None,
        }],
    )
    .unwrap();
    let policy = ReconcilePolicy {
        floor_prefixes: vec![FLOOR.into()],
        ..ReconcilePolicy::default()
    }
    .for_live_destination(&authority);
    let plan = plan_reconcile(&manifest, &TreeObservation::empty(), &policy).unwrap();
    assert!(plan.effects.is_empty());
    assert!(matches!(
        plan.conflicts.as_slice(),
        [Conflict::InertByBoundary { path, boundary: Boundary::StateFloor }] if path == SELECTOR
    ));
    assert_eq!(
        fs::read(root.join(SELECTOR)).unwrap(),
        b"protected floor content"
    );
}
