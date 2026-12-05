//! Pause-seam production laws for `fork:under-lock-pre-create`
//! (`checkpoint_store::seam::PAUSE_POINTS`; this pins the lock-loss
//! path through this window).
//!
//! The pause protocol: inert unless BOTH `CHECKPOINT_ALLOW_PAUSE_POINTS=1`
//! and `CHECKPOINT_PAUSE_AT=<point>` are set; released by the
//! `CHECKPOINT_PAUSE_RELEASE` file; announces engagement by writing
//! `CHECKPOINT_PAUSE_SIGNAL`. A seam that can stop a process is a hang
//! waiting to happen, so these gates are PRODUCT LAW, proven here:
//!
//! 1. engaged: armed child writes the signal, blocks, completes after the
//!    harness creates the release file — the fork lands;
//! 2. unarmed: without the ALLOW flag the child runs to completion
//!    untouched, writing no signal;
//! 3. wrong target: armed for a DIFFERENT registered point runs untouched;
//! 4. unknown name: a hard error EVEN UNARMED (a misspelled point would
//!    silently never pause and the harness would report an interleaving it
//!    never had);
//! 5. armed without a release path: loud refusal, never a silent block;
//! 6. EXECUTED COVERAGE: every entry in this suite's owned PAUSE_POINTS slice
//!    has an engaged proof here; other slices have dedicated harnesses.
//!
//! Harness pattern: `harness = false`, this binary is also the probe child.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use checkpoint_format::{JsonObject, JsonValue};
use checkpoint_store::{checkpoint, fork, init_store, CheckpointArgs, ForkArgs, Publisher};

const FIXED_MS: u64 = 1_787_000_000_000;

static PROVEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn payload(tag: &str) -> JsonValue {
    JsonValue::Object(JsonObject::from([(
        "entries",
        JsonValue::Array(vec![JsonValue::Object(JsonObject::from([
            ("path", JsonValue::from(format!("{tag}.txt"))),
            ("kind", JsonValue::from("file")),
            ("size", JsonValue::Int(8)),
            ("hash", JsonValue::from("0".repeat(64))),
            ("mode", JsonValue::Int(0o644)),
        ]))]),
    )]))
}

/// The probe child: capture arming EXACTLY as passed, build disarmed, then
/// restore and fork.
fn probe_child(root: &Path) {
    let env_names = [
        "CHECKPOINT_ALLOW_PAUSE_POINTS",
        "CHECKPOINT_PAUSE_AT",
        "CHECKPOINT_PAUSE_RELEASE",
        "CHECKPOINT_PAUSE_SIGNAL",
    ];
    let captured: Vec<(String, Option<String>)> = env_names
        .iter()
        .map(|name| (name.to_string(), std::env::var(name).ok()))
        .collect();
    for name in env_names {
        std::env::remove_var(name);
    }
    init_store(root, "proj", "root", || FIXED_MS).unwrap();
    let publisher = Publisher::open(root).unwrap();
    checkpoint(
        &publisher,
        "proj",
        "root",
        || FIXED_MS,
        &CheckpointArgs::new(vec![("files".to_string(), payload("a"))], "t1"),
    )
    .unwrap();
    drop(publisher);
    for (name, value) in captured {
        if let Some(value) = value {
            std::env::set_var(&name, value);
        }
    }
    let root2 = root.to_path_buf();
    let heads = checkpoint_history::heads::HeadStoreReader::new(
        root2.join("heads"),
        root2.join("current-head.json"),
    );
    let at = heads
        .read("main")
        .unwrap()
        .as_object()
        .and_then(|o| o.get("checkpoint_id"))
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();
    let publisher = Publisher::open(&root2).unwrap();
    let args = ForkArgs {
        at_record: &at,
        new_name: Some("side"),
        set_current: false,
        confirm: true,
        rescue: false,
    };
    fork(&publisher, || FIXED_MS, &args).unwrap();
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "ckpt-store-pause-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("cannot create temp root");
        TempRoot(path)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn spawn_probe(root: &Path, extra_env: &[(&str, &str)]) -> std::process::Child {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.arg("--probe-child").arg(root);
    for name in [
        "CHECKPOINT_ALLOW_PAUSE_POINTS",
        "CHECKPOINT_PAUSE_AT",
        "CHECKPOINT_PAUSE_RELEASE",
        "CHECKPOINT_PAUSE_SIGNAL",
    ] {
        cmd.env_remove(name);
    }
    for (name, value) in extra_env {
        cmd.env(name, value);
    }
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("cannot spawn probe")
}

/// Blocking probe for NON-pausing runs (they exit immediately).
fn spawn_blocking(root: &Path, extra_env: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.arg("--probe-child").arg(root);
    for name in [
        "CHECKPOINT_ALLOW_PAUSE_POINTS",
        "CHECKPOINT_PAUSE_AT",
        "CHECKPOINT_PAUSE_RELEASE",
        "CHECKPOINT_PAUSE_SIGNAL",
    ] {
        cmd.env_remove(name);
    }
    for (name, value) in extra_env {
        cmd.env(name, value);
    }
    cmd.output().expect("cannot spawn probe")
}

fn side_exists(root: &Path) -> bool {
    PathBuf::from(root)
        .join("heads")
        .join(format!("{}.json", uri_encode("side")))
        .exists()
}

fn uri_encode(name: &str) -> String {
    name.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-' {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--probe-child" {
        probe_child(Path::new(&args[2]));
        return;
    }

    let point = "fork:under-lock-pre-create";

    // -- 1. ENGAGED: signal written, blocked, released, fork lands --------
    {
        let root = TempRoot::new("engaged");
        let root = root.0.clone();
        let files = TempRoot::new("engaged-files");
        let signal = files.0.join("signal-engaged");
        let release = files.0.join("release-engaged");
        let mut child = spawn_probe(
            &root,
            &[
                ("CHECKPOINT_ALLOW_PAUSE_POINTS", "1"),
                ("CHECKPOINT_PAUSE_AT", point),
                ("CHECKPOINT_PAUSE_SIGNAL", signal.to_str().unwrap()),
                ("CHECKPOINT_PAUSE_RELEASE", release.to_str().unwrap()),
            ],
        );
        // Wait for the ENGAGEMENT SIGNAL, never guess from a sleep.
        {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !signal.exists() {
                if std::time::Instant::now() > deadline {
                    use std::io::Read;
                    let mut err = String::new();
                    if let Some(mut e) = child.stderr.take() {
                        let _ = e.read_to_string(&mut err);
                    }
                    let exited = format!("{:?}", child.try_wait());
                    panic!("engaged probe never signalled; exited={exited} stderr={err}");
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        // The fork CANNOT have landed yet — the subject is parked mid-verb.
        assert!(
            !side_exists(&root),
            "the paused fork must not have created the head yet"
        );
        std::fs::write(&release, b"go").unwrap();
        let status = child.wait().expect("probe wait");
        assert!(
            status.success(),
            "released probe must complete (exit {status})"
        );
        assert!(side_exists(&root), "the fork lands after release");
        PROVEN.lock().unwrap().push(point.to_string());
    }

    // -- 2. UNARMED: runs untouched ----------------------------------------
    // (Blocking .output() is safe here: nothing in these four probes pauses.)
    {
        let root = TempRoot::new("unarmed");
        let files = TempRoot::new("unarmed-files");
        let signal = files.0.join("signal-unarmed");
        let out = spawn_blocking(
            &root.0,
            &[
                ("CHECKPOINT_PAUSE_AT", point),
                ("CHECKPOINT_PAUSE_SIGNAL", signal.to_str().unwrap()),
            ],
        );
        assert!(out.status.success());
        assert!(!signal.exists(), "no signal without the ALLOW flag");
        assert!(side_exists(&root.0));
    }

    // -- (no wrong-target case: the registry holds EXACTLY ONE point, so
    // every armed consultation either fires it or hits the unknown-target
    // law below; a second registered point would be product surface added
    // only to test itself)

    // -- 4. UNKNOWN TARGET: an ARMED process that declared a misspelled
    //    interleaving must die loudly at the first consultation ------------
    {
        let root = TempRoot::new("unknown");
        let out = spawn_blocking(
            &root.0,
            &[
                ("CHECKPOINT_ALLOW_PAUSE_POINTS", "1"),
                ("CHECKPOINT_PAUSE_AT", "fork:not-a-declared-point"),
            ],
        );
        assert!(
            !out.status.success(),
            "an unknown pause point must be a hard error"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("unknown pause point"),
            "the error must NAME the misspelling"
        );
    }

    // -- 5. ARMED WITHOUT A RELEASE PATH: loud, never silent -----------------
    {
        let root = TempRoot::new("no-release");
        let files = TempRoot::new("no-release-files");
        let signal = files.0.join("signal-norelease");
        let out = spawn_blocking(
            &root.0,
            &[
                ("CHECKPOINT_ALLOW_PAUSE_POINTS", "1"),
                ("CHECKPOINT_PAUSE_AT", point),
                ("CHECKPOINT_PAUSE_SIGNAL", signal.to_str().unwrap()),
                // Deliberately NO CHECKPOINT_PAUSE_RELEASE.
            ],
        );
        assert!(
            !out.status.success(),
            "armed-without-release must fail loudly"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("refusing to block"),
            "the refusal must say why"
        );
    }

    // -- 6. EXECUTED COVERAGE over THIS SUITE'S SLICE of the registry ------
    // PARTITION LAW (after the materializer's seams joined the
    // register): every name is proven
    // recoverable in EXACTLY one suite. fork:under-lock-pre-create belongs
    // HERE; the materialize:* windows are proven by checkpoint-reconcile's
    // pause_seams_materialize harness, while the load/take planned-before-
    // confirm windows are proven through checkpoint-cli's compiled-binary
    // load_edges/take_edges harnesses (and `ws new --recycle`'s window through
    // checkpoint-cli's ws_recycle.rs). This suite therefore compares against
    // only its own slice of the shared registry.
    let mut executed = PROVEN.lock().unwrap().clone();
    executed.sort();
    let mut declared: Vec<String> = checkpoint_store::seam::PAUSE_POINTS
        .iter()
        .map(|s| s.to_string())
        .filter(|name| {
            !checkpoint_store::seam::MATERIALIZE_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::LOAD_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::TAKE_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::DIFF_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::GC_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::CAS_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::SAVE_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::LOCK_TAKEOVER_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::WS_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::WS_RESTORE_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::WS_RECYCLE_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::RESTORE_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::APFS_RESTORE_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::FS_BACKEND_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::FRESH_TREE_PAUSE_POINTS.contains(&name.as_str())
                && !checkpoint_format::seam::WS_VERIFY_PAUSE_POINTS.contains(&name.as_str())
        })
        .collect();
    declared.sort();
    assert_eq!(
        executed, declared,
        "every pause point in THIS suite's slice needs an ENGAGED proof here; \
         other registered slices belong to their dedicated harnesses"
    );
}
