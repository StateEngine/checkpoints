//! Native restore admission on both staged APFS images.
#![cfg(target_os = "macos")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use checkpoint_cas::BlobReader;
use checkpoint_format::layout::layout;
use checkpoint_format::{sha256_hex, CheckpointError, ContentHash, JsonObject, JsonValue};
use checkpoint_fs::StdRootedDir;
use checkpoint_reconcile::announce::{ManifestEntry as Write, DEFAULT_DELETE_THRESHOLDS};
use checkpoint_reconcile::execute::{confirm_plan, execute_restore, ExecuteArgs, RestorePlan};
use checkpoint_reconcile::{
    plan_reconcile, Conflict, Effect, LiveTreeAuthority, ManifestEntry, ObservedEntry,
    ReconcilePolicy, RescueDigests, RescueRef, RescueSink, TreeManifest, TreeObservation,
};

#[derive(Debug, PartialEq, Eq)]
enum Node {
    Directory,
    File(Vec<u8>),
    Link(PathBuf),
}

fn snapshot(root: &Path) -> BTreeMap<String, Node> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Node>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let kind = entry.file_type().unwrap();
            let node = if kind.is_dir() {
                walk(root, &path, out);
                Node::Directory
            } else if kind.is_symlink() {
                Node::Link(fs::read_link(path).unwrap())
            } else {
                Node::File(fs::read(path).unwrap())
            };
            out.insert(rel, node);
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

const RESCUE_HEAD: &str = "heads/rescue-test.json";
const RESTORED: &[u8] = b"bytes from the checkpoint\n";

struct Fixture {
    tree: PathBuf,
    store: PathBuf,
    authority: LiveTreeAuthority,
    blobs: BlobReader,
    owns_tree: bool,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let tree = std::env::temp_dir().join(format!(
            "ckpt-apfs-restore-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let fixture = Self::create(tree);
        assert!(StdRootedDir::open(&fixture.tree)
            .unwrap()
            .apfs_name_policy()
            .expect("test directory must be APFS")
            .folds_case());
        fixture
    }

    fn create(tree: PathBuf) -> Self {
        fs::create_dir_all(tree.parent().unwrap()).unwrap();
        fs::create_dir(&tree).unwrap();
        let store = tree.join(".checkpoints");
        fs::create_dir_all(store.join("heads")).unwrap();
        fs::write(store.join("heads/main.json"), b"store sentinel").unwrap();
        fs::write(tree.join("delete-me"), b"unsaved target data").unwrap();
        let mut fixture = Self::open(tree);
        fixture.owns_tree = true;
        let blob_path = fixture
            .blobs
            .path_for(&ContentHash::new(sha256_hex(RESTORED)).unwrap());
        fs::create_dir_all(blob_path.parent().unwrap()).unwrap();
        fs::write(blob_path, RESTORED).unwrap();
        fixture
    }

    fn open(tree: PathBuf) -> Self {
        let store = tree.join(".checkpoints");
        let rooted = StdRootedDir::open(&tree).unwrap();
        let authority = LiveTreeAuthority::from_rooted(rooted, &tree).unwrap();
        let blobs = BlobReader::new(&layout(&store));
        Self {
            tree,
            store,
            authority,
            blobs,
            owns_tree: false,
        }
    }

    fn policy(&self) -> ReconcilePolicy {
        ReconcilePolicy {
            store_prefix: Some(".checkpoints".into()),
            ..ReconcilePolicy::default()
        }
        .for_live_destination(&self.authority)
    }

    fn plan(&self, writes: Vec<Write>, deletes: &[&str]) -> RestorePlan {
        RestorePlan {
            delete_paths: deletes.iter().map(|path| (*path).to_string()).collect(),
            source_tip: None,
            entries: writes,
            store_root_real: Some(self.authority.root_real().join(".checkpoints")),
            floor_paths: Vec::new(),
            protected_by_boundary: Vec::new(),
            inert_by_boundary: Vec::new(),
            root_override: None,
        }
    }

    fn assert_refuses(&self, plan: &RestorePlan, code: &str) {
        self.assert_refuses_in_modes(plan, code, [true, false]);
    }

    fn assert_refuses_in_modes(
        &self,
        plan: &RestorePlan,
        code: &str,
        modes: impl IntoIterator<Item = bool>,
    ) {
        let store = snapshot(&self.store);
        let target = snapshot(&self.tree);
        for dry_run in modes {
            let err = execute_restore(
                &self.authority,
                plan,
                &ExecuteArgs {
                    control_dir: self.store.join("restore"),
                    control: None,
                    dry_run,
                },
                None,
                Some(self),
                Some(&self.blobs),
                None,
                DEFAULT_DELETE_THRESHOLDS,
            )
            .expect_err("unsafe restore was admitted");
            assert_eq!(err.code, code, "{err}");
            assert_eq!(snapshot(&self.store), store);
            assert_eq!(snapshot(&self.tree), target);
            assert!(!self.store.join("restore/restore-intent.json").exists());
            assert!(!self.store.join(RESCUE_HEAD).exists());
        }
    }

    fn execute(&self, plan: &RestorePlan) -> checkpoint_reconcile::execute::ExecuteOutcome {
        let args = ExecuteArgs {
            control_dir: self.store.join("restore"),
            control: None,
            dry_run: true,
        };
        execute_restore(
            &self.authority,
            plan,
            &args,
            None,
            Some(self),
            Some(&self.blobs),
            None,
            DEFAULT_DELETE_THRESHOLDS,
        )
        .unwrap();
        let confirmation =
            confirm_plan(&self.authority, plan, None, DEFAULT_DELETE_THRESHOLDS, true).unwrap();
        let outcome = execute_restore(
            &self.authority,
            plan,
            &ExecuteArgs {
                dry_run: false,
                ..args
            },
            Some(&confirmation),
            Some(self),
            Some(&self.blobs),
            None,
            DEFAULT_DELETE_THRESHOLDS,
        )
        .unwrap();
        assert_eq!(outcome.rescue_head.as_deref(), Some("rescue-test"));
        assert!(self.store.join(RESCUE_HEAD).is_file());
        outcome
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if self.owns_tree {
            let _ = fs::remove_dir_all(&self.tree);
        }
    }
}

impl RescueSink for Fixture {
    fn capture(&self, root: &Path) -> Result<RescueRef, CheckpointError> {
        let entries = snapshot(root)
            .into_iter()
            .filter_map(|(path, node)| {
                let row = match node {
                    Node::Directory => return None,
                    Node::File(bytes) => JsonObject::from([
                        ("kind", JsonValue::from("file")),
                        ("hash", JsonValue::from(sha256_hex(&bytes))),
                        ("size", JsonValue::Int(bytes.len() as i64)),
                    ]),
                    Node::Link(target) => JsonObject::from([
                        ("kind", JsonValue::from("link")),
                        ("target", JsonValue::from(target.to_str().unwrap())),
                    ]),
                };
                let mut row = row;
                row.set("path", JsonValue::from(path));
                Some(JsonValue::Object(row))
            })
            .collect();
        let payload = JsonValue::Object(JsonObject::from([("entries", JsonValue::Array(entries))]));
        fs::write(self.store.join(RESCUE_HEAD), b"fixture rescue").unwrap();
        Ok(RescueRef {
            ref_: "rescue-test".into(),
            head: Some("rescue-test".into()),
            id: None,
            digests: Some(RescueDigests::from_payload(&payload)),
        })
    }
}

fn write(path: &str) -> Write {
    Write::File {
        path: path.into(),
        digest: sha256_hex(RESTORED),
        size: RESTORED.len() as u64,
        mode: None,
    }
}

fn manifest(paths: &[&str]) -> TreeManifest {
    TreeManifest::new(
        None,
        Vec::new(),
        None,
        paths
            .iter()
            .map(|path| ManifestEntry::File {
                path: (*path).into(),
                hash: Some(sha256_hex(RESTORED)),
                size: Some(RESTORED.len() as u64),
                mode: None,
            })
            .collect(),
    )
    .unwrap()
}

#[test]
fn canonical_aliases_refuse_before_rescue() {
    let fixture = Fixture::new("canonical");
    for paths in [
        ["Café", "Cafe\u{301}"],
        ["Café/a", "Cafe\u{301}/b"],
        ["Café", "Cafe\u{301}/b"],
        ["a\u{200d}b", "ab"],
        ["Straße", "STRASSE"],
    ] {
        let error = plan_reconcile(
            &manifest(&paths),
            &TreeObservation::empty(),
            &fixture.policy(),
        )
        .unwrap_err();
        assert_eq!(error.code, "files/apfs-name-collision", "{paths:?}");
        fixture.assert_refuses(
            &fixture.plan(paths.map(write).to_vec(), &["delete-me"]),
            error.code,
        );
    }
}

#[test]
fn case_pairs_follow_the_apfs_volume() {
    let fixture = Fixture::new("case");
    let error = plan_reconcile(
        &manifest(&["Widget", "widget"]),
        &TreeObservation::empty(),
        &fixture.policy(),
    )
    .unwrap_err();
    assert_eq!(error.code, "files/apfs-name-collision");
    fixture.assert_refuses(
        &fixture.plan(vec![write("Widget"), write("widget")], &["delete-me"]),
        error.code,
    );

    fs::write(fixture.tree.join("Widget"), b"old bytes").unwrap();
    fs::write(fixture.tree.join("other"), b"old bytes").unwrap();
    let native_folds = fixture.tree.join("widget").is_file();
    match std::env::var("CKPT_TEST_APFS_CASE").as_deref() {
        Ok("sensitive") => assert!(!native_folds),
        Ok("insensitive") => assert!(native_folds),
        Err(_) => {}
        Ok(other) => panic!("unexpected staged APFS case rule {other}"),
    }
    let plan = fixture.plan(vec![write("widget"), write("Other")], &[]);
    if native_folds {
        fixture.execute(&plan);
        assert_eq!(
            snapshot(&fixture.tree).get("Widget"),
            Some(&Node::File(RESTORED.to_vec()))
        );
        assert!(!snapshot(&fixture.tree).contains_key("widget"));
        assert_eq!(
            snapshot(&fixture.tree).get("other"),
            Some(&Node::File(RESTORED.to_vec()))
        );
        assert!(!snapshot(&fixture.tree).contains_key("Other"));
    } else {
        fixture.assert_refuses(&plan, "restore/apfs-name-unproven");
        let exact = fixture.plan(vec![write("Widget")], &[]);
        fixture.execute(&exact);
        assert_eq!(fs::read(fixture.tree.join("Widget")).unwrap(), RESTORED);
    }
}

#[test]
fn protected_aliases_are_never_effects() {
    let fixture = Fixture::new("protected");
    let floor = "Café";
    let aliases = [
        ".G\u{200d}IT/config",
        ".CHECKPOINT-WORKSPACE",
        ".Check\u{200d}points/heads/main.json",
        "Cafe\u{301}/state",
    ];
    let mut policy = fixture.policy();
    policy.floor_prefixes = vec![floor.into()];
    let plan = plan_reconcile(&manifest(&aliases), &TreeObservation::empty(), &policy).unwrap();
    assert!(plan.effects.is_empty());
    assert_eq!(
        plan.conflicts
            .iter()
            .filter(|c| matches!(c, Conflict::InertByBoundary { .. }))
            .count(),
        aliases.len()
    );

    for path in aliases {
        let mut direct = fixture.plan(vec![write(path)], &["delete-me"]);
        direct.floor_paths = vec![fixture.authority.root_real().join(floor)];
        fixture.assert_refuses(&direct, "restore/write-boundary-escape");
        direct.entries.clear();
        direct.delete_paths.push(path.into());
        fixture.assert_refuses(&direct, "restore/boundary-escape");
    }
}

#[test]
fn selectors_and_execution_use_the_same_equivalence() {
    let fixture = Fixture::new("selection");
    let original_dir = "Café";
    let original_leaf = "é.txt";
    let decomposed = "Cafe\u{301}/e\u{301}.txt";
    fs::create_dir(fixture.tree.join(original_dir)).unwrap();
    fs::write(
        fixture.tree.join(original_dir).join(original_leaf),
        b"old bytes",
    )
    .unwrap();
    let original_spelling = snapshot(&fixture.tree)
        .into_iter()
        .find_map(|(path, node)| (node == Node::File(b"old bytes".to_vec())).then_some(path))
        .unwrap();
    let stored_path = if original_spelling == decomposed {
        "Café/é.txt"
    } else {
        decomposed
    };
    let cache_path = format!(
        "{}/cache.tmp",
        original_spelling.rsplit_once('/').unwrap().0
    );
    let observed = TreeObservation {
        root_id: None,
        entries: vec![
            ObservedEntry::File {
                path: original_spelling.clone(),
                size: 9,
                hash: None,
                mode: None,
            },
            ObservedEntry::File {
                path: cache_path.clone(),
                size: 0,
                hash: None,
                mode: None,
            },
        ],
        specials: Vec::new(),
    };
    let mut policy = fixture.policy();
    let selectors = vec!["CAFÉ".into()];
    policy.scope = Some(selectors.clone());
    assert!(checkpoint_capture::in_selection_for(
        &selectors,
        stored_path,
        policy.apfs_names
    ));
    let entries = manifest(&[stored_path, "outside.txt"]).entries().to_vec();
    let source = TreeManifest::new(None, vec!["/CAFE\u{301}/*.TMP".into()], None, entries).unwrap();
    let plan = plan_reconcile(&source, &observed, &policy).unwrap();
    assert!(
        matches!(plan.effects.as_slice(), [Effect::WriteFile { path, .. }] if path == stored_path)
    );

    // Without a scope the existing spelling is still claimed, never deleted.
    policy.scope = None;
    let full = plan_reconcile(&source, &observed, &policy).unwrap();
    assert!(!full
        .effects
        .iter()
        .any(|effect| matches!(effect, Effect::Delete { .. })));
    assert!(full.conflicts.iter().any(|conflict| matches!(
        conflict,
        Conflict::ProtectedByIgnore { path, .. } if path == &cache_path
    )));

    fixture.execute(&fixture.plan(vec![write(stored_path)], &[]));
    let after = snapshot(&fixture.tree);
    assert_eq!(
        after.get(&original_spelling),
        Some(&Node::File(RESTORED.to_vec()))
    );
    assert!(!after.contains_key(stored_path));
    assert!(!after.contains_key("outside.txt"));

    // An alias that changes after preflight loses its witness even if the
    // replacement has the same bytes as the file the rescue captured.
    struct Rebind<'a>(&'a Fixture);
    impl RescueSink for Rebind<'_> {
        fn capture(&self, root: &Path) -> Result<RescueRef, CheckpointError> {
            let rescue = self.0.capture(root)?;
            fs::rename(root.join("Café"), root.join("moved-aside")).unwrap();
            fs::write(root.join("Café"), b"old bytes").unwrap();
            Ok(rescue)
        }
    }
    let race = Fixture::new("rebinding");
    fs::write(race.tree.join("Café"), b"old bytes").unwrap();
    let plan = race.plan(vec![write("Cafe\u{301}")], &[]);
    let token = confirm_plan(
        &race.authority,
        &plan,
        None,
        DEFAULT_DELETE_THRESHOLDS,
        true,
    )
    .unwrap();
    let error = execute_restore(
        &race.authority,
        &plan,
        &ExecuteArgs {
            control_dir: race.store.join("restore"),
            control: None,
            dry_run: false,
        },
        Some(&token),
        Some(&Rebind(&race)),
        Some(&race.blobs),
        None,
        DEFAULT_DELETE_THRESHOLDS,
    )
    .expect_err("the alias lost its witnessed identity");
    assert_eq!(error.code, "restore/apfs-name-unproven");
    assert_eq!(fs::read(race.tree.join("Café")).unwrap(), b"old bytes");
    assert!(race.store.join(RESCUE_HEAD).is_file());
    assert!(!race.store.join("restore/restore-intent.json").exists());
}

#[test]
fn an_unwritable_apfs_component_refuses_before_rescue() {
    let fixture = Fixture::new("unwritable");
    let replacement = "candidate-\u{fffd}";
    fs::write(fixture.tree.join(replacement), b"existing sibling").unwrap();
    let overlong = format!("candidate-{}", "é".repeat(128));
    for path in [overlong.clone(), format!("{overlong}/child")] {
        let err = plan_reconcile(
            &manifest(&[&path]),
            &TreeObservation::empty(),
            &fixture.policy(),
        )
        .unwrap_err();
        assert_eq!(err.code, "fs/apfs-name-unwritable");
        fixture.assert_refuses(&fixture.plan(vec![write(&path)], &["delete-me"]), err.code);
    }
    fixture.assert_refuses(
        &fixture.plan(vec![write("candidate-\0")], &[]),
        "fs/apfs-name-unwritable",
    );
    assert_eq!(
        fs::read(fixture.tree.join(replacement)).unwrap(),
        b"existing sibling"
    );
}

#[test]
fn exfat_keeps_its_own_name_refusals_with_the_apfs_fallback() {
    fn image(args: &[&str]) {
        let output = Command::new("hdiutil").args(args).output().unwrap();
        assert!(
            output.status.success(),
            "hdiutil {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    struct Mount(PathBuf);
    impl Drop for Mount {
        fn drop(&mut self) {
            let _ = Command::new("hdiutil")
                .args(["detach", "-force"])
                .arg(&self.0)
                .output();
        }
    }

    let host = Fixture::new("exfat-image");
    let disk = host.tree.join("names.dmg");
    let mount = host.tree.join("volume");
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
        "CKPTNAMES",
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
    let fixture = Fixture::create(mount.0.join("target"));
    assert!(StdRootedDir::open(&fixture.tree)
        .unwrap()
        .apfs_name_policy()
        .is_none());
    assert!(fixture.authority.name_semantics().ntfs_names);
    assert!(fixture.authority.apfs_names().unwrap().folds_case());

    let plan = plan_reconcile(
        &manifest(&["safe.txt", ".git/Config", ".GIT/config"]),
        &TreeObservation::empty(),
        &fixture.policy(),
    )
    .unwrap();
    assert!(matches!(
        plan.effects.as_slice(),
        [Effect::CreateFile { path, .. }] if path == "safe.txt"
    ));
    assert_eq!(plan.conflicts.len(), 2);

    for (name, code) in [
        ("new-dir/bad?.txt", "files/names-unwritable-on-windows"),
        ("new-dir/GIT~1", "files/short-name-alias"),
    ] {
        let error = plan_reconcile(
            &manifest(&[name]),
            &TreeObservation::empty(),
            &fixture.policy(),
        )
        .unwrap_err();
        assert_eq!(error.code, code);
        fixture.assert_refuses_in_modes(
            &fixture.plan(vec![write(name)], &["delete-me"]),
            "restore/write-boundary-escape",
            [true],
        );
        assert!(!fixture.tree.join("new-dir").exists());
    }
    let error = plan_reconcile(
        &manifest(&["Café", "Cafe\u{301}"]),
        &TreeObservation::empty(),
        &fixture.policy(),
    )
    .unwrap_err();
    assert_eq!(error.code, "files/apfs-name-collision");
}

fn restore_stderr(stderr: &Path) -> String {
    fs::read_to_string(stderr).unwrap_or_else(|error| format!("could not read stderr: {error}"))
}

fn wait_for_pause(child: &mut Child, signal: &Path, seam: &str, stderr: &Path) {
    use std::time::{Duration, Instant};

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            panic!(
                "restore exited before {seam} ({status})\n{}",
                restore_stderr(stderr)
            );
        }
        if fs::read_to_string(signal).is_ok_and(|signal| signal.contains(seam)) {
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let status = child.wait().unwrap();
            panic!(
                "restore did not reach {seam} within 60 seconds ({status})\n{}",
                restore_stderr(stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn assert_restore_child_succeeded(child: &mut Child, stderr: &Path) {
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "restore child failed ({status})\n{}",
        restore_stderr(stderr)
    );
}

#[test]
fn late_exact_rename_or_vacant_collision_refuses_at_the_write() {
    use std::os::unix::fs::MetadataExt;

    const ROOT: &str = "CKPT_APFS_RESTORE_RACE_ROOT";
    if let Some(root) = std::env::var_os(ROOT) {
        let fixture = Fixture::open(PathBuf::from(root));
        let plan = fixture.plan(vec![write("widget")], &["delete-me"]);
        let token = confirm_plan(
            &fixture.authority,
            &plan,
            None,
            DEFAULT_DELETE_THRESHOLDS,
            true,
        )
        .unwrap();
        let error = execute_restore(
            &fixture.authority,
            &plan,
            &ExecuteArgs {
                control_dir: fixture.store.join("restore"),
                control: None,
                dry_run: false,
            },
            Some(&token),
            Some(&fixture),
            Some(&fixture.blobs),
            None,
            DEFAULT_DELETE_THRESHOLDS,
        )
        .expect_err("the write lost its APFS binding");
        assert_eq!(error.code, "restore/apfs-name-unproven", "{error}");
        return;
    }

    let fixture = Fixture::new("late-binding");
    fs::write(fixture.tree.join("case-probe"), b"probe").unwrap();
    let native_folds = fixture.tree.join("CASE-PROBE").is_file();
    fs::remove_file(fixture.tree.join("case-probe")).unwrap();
    if native_folds {
        fs::write(fixture.tree.join("widget"), b"before").unwrap();
    }
    let signal = fixture.store.join("pause-signal");
    let release = fixture.store.join("pause-release");
    let stderr = fixture.store.join("pause-stderr");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "late_exact_rename_or_vacant_collision_refuses_at_the_write",
            "--nocapture",
        ])
        .env(ROOT, &fixture.tree)
        .env("CHECKPOINT_ALLOW_PAUSE_POINTS", "1")
        .env("CHECKPOINT_PAUSE_AT", "restore:resolved-before-unlink")
        .env("CHECKPOINT_PAUSE_SIGNAL", &signal)
        .env("CHECKPOINT_PAUSE_RELEASE", &release)
        .stderr(Stdio::from(fs::File::create(&stderr).unwrap()))
        .spawn()
        .unwrap();

    wait_for_pause(
        &mut child,
        &signal,
        "restore:resolved-before-unlink",
        &stderr,
    );
    assert!(fixture.store.join("restore/restore-intent.json").is_file());
    // Avoid filesystems treating a case-only rename as a no-op.
    if native_folds {
        let inode = fs::metadata(fixture.tree.join("widget")).unwrap().ino();
        fs::rename(fixture.tree.join("widget"), fixture.tree.join("swap-name")).unwrap();
        fs::rename(fixture.tree.join("swap-name"), fixture.tree.join("Widget")).unwrap();
        assert_eq!(
            fs::metadata(fixture.tree.join("Widget")).unwrap().ino(),
            inode
        );
    } else {
        fs::write(fixture.tree.join("Widget"), b"before").unwrap();
        assert!(!fixture.tree.join("widget").exists());
    }
    fs::write(&release, b"continue").unwrap();
    assert_restore_child_succeeded(&mut child, &stderr);
    let nodes = snapshot(&fixture.tree);
    assert_eq!(nodes.get("Widget"), Some(&Node::File(b"before".to_vec())));
    assert!(!nodes.contains_key("widget"));
    assert!(
        !nodes.contains_key("delete-me"),
        "the race was after the second preflight"
    );
    assert!(fixture.store.join(RESCUE_HEAD).is_file());
}

#[test]
fn a_rename_during_staging_preserves_the_new_spelling() {
    use std::os::unix::fs::MetadataExt;

    const ROOT: &str = "CKPT_APFS_STAGED_RENAME_ROOT";
    const SEAM: &str = "fs:staged-before-replace";
    if let Some(root) = std::env::var_os(ROOT) {
        let fixture = Fixture::open(PathBuf::from(root));
        let plan = fixture.plan(vec![write("Widget")], &[]);
        let token = confirm_plan(
            &fixture.authority,
            &plan,
            None,
            DEFAULT_DELETE_THRESHOLDS,
            true,
        )
        .unwrap();
        let error = execute_restore(
            &fixture.authority,
            &plan,
            &ExecuteArgs {
                control_dir: fixture.store.join("restore"),
                control: None,
                dry_run: false,
            },
            Some(&token),
            Some(&fixture),
            Some(&fixture.blobs),
            None,
            DEFAULT_DELETE_THRESHOLDS,
        )
        .expect_err("the original spelling changed while staging");
        assert_eq!(error.code, "restore/apfs-name-unproven", "{error}");
        return;
    }

    let fixture = Fixture::new("staged-rename");
    let original = fixture.tree.join("Widget");
    let renamed = fixture.tree.join("widget");
    fs::write(&original, b"before").unwrap();
    let inode = fs::metadata(&original).unwrap().ino();
    let signal = fixture.store.join("stage-signal");
    let release = fixture.store.join("stage-release");
    let stderr = fixture.store.join("stage-stderr");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "a_rename_during_staging_preserves_the_new_spelling",
            "--nocapture",
        ])
        .env(ROOT, &fixture.tree)
        .env("CHECKPOINT_ALLOW_PAUSE_POINTS", "1")
        .env("CHECKPOINT_PAUSE_AT", SEAM)
        .env("CHECKPOINT_PAUSE_SIGNAL", &signal)
        .env("CHECKPOINT_PAUSE_RELEASE", &release)
        .stderr(Stdio::from(fs::File::create(&stderr).unwrap()))
        .spawn()
        .unwrap();
    wait_for_pause(&mut child, &signal, SEAM, &stderr);
    assert!(fixture.store.join(RESCUE_HEAD).is_file());
    assert!(fixture.store.join("restore/restore-intent.json").is_file());

    let swap = fixture.tree.join("swap-name");
    fs::rename(&original, &swap).unwrap();
    fs::rename(&swap, &renamed).unwrap();
    fs::write(release, b"continue").unwrap();
    assert_restore_child_succeeded(&mut child, &stderr);
    assert_eq!(fs::metadata(renamed).unwrap().ino(), inode);
    let nodes = snapshot(&fixture.tree);
    assert_eq!(nodes.get("widget"), Some(&Node::File(b"before".to_vec())));
    assert!(!nodes.contains_key("Widget"));
    let top_level: Vec<_> = nodes.keys().filter(|name| !name.contains('/')).collect();
    assert_eq!(top_level, [".checkpoints", "delete-me", "widget"]);
    assert_eq!(checkpoint_format::seam::APFS_RESTORE_PAUSE_POINTS, &[SEAM]);
}

#[test]
fn an_aliased_delete_removes_the_husk_under_its_listed_spelling() {
    let fixture = Fixture::new("husk");
    fs::create_dir(fixture.tree.join("Docés")).unwrap();
    fs::write(fixture.tree.join("Docés/old"), b"old").unwrap();
    let listed = fs::read_dir(&fixture.tree)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .find(|name| name.to_str().is_some_and(|name| name.starts_with("Doc")))
        .unwrap();
    let listed = listed.to_str().unwrap();
    let alternate = if listed == "Docés" {
        "Doce\u{301}s"
    } else {
        "Docés"
    };
    let path = format!("{alternate}/old");
    let plan = fixture.plan(Vec::new(), &[path.as_str()]);
    let outcome = fixture.execute(&plan);
    assert_eq!(outcome.announcement.emptied_dirs, [listed]);
    assert_eq!(outcome.removed_dirs, [listed]);
    assert!(!fixture.tree.join(listed).exists());
}
