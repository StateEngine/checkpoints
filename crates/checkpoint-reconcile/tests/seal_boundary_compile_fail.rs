//! COMPILE-FAIL BOUNDARY PROOF: every build of this
//! suite compiles HOSTILE DOWNSTREAM CRATES against checkpoint-reconcile
//! as an ordinary path dependency, attacking the CURRENT
//! public APIs.
//!
//! REQUIRED OUTCOMES:
//! - every BYPASS attempt must FAIL to compile (unresolved / private symbol
//!   errors naming the sanctioned wall);
//! - the POSITIVE CONTROL — the complete safe scratch facade plus the full
//!   durable-admission vocabulary — must SUCCEED, so negative verdicts are
//!   meaningful.
//!
//! LEAK DISCIPLINE: all fixture worktrees AND the shared cargo
//! target dir live under Drop-guarded TempTree owners; guards fire on panic
//! and on failed positive control alike. A startup sweep also removes any
//! residue from prior crashed runs of THIS harness (prefix-tagged), so the
//! "disk quota exceeded" from accumulated ~162 MiB leftovers cannot recur.

use std::path::{Path, PathBuf};
use std::process::Command;

const RECONCILE: &str = env!("CARGO_MANIFEST_DIR");

const FIXTURE_TOML: &str = r#"
[package]
name = "{{PKG}}"
version = "0.0.0"
edition = "2021"
publish = false

[dependencies]
checkpoint-reconcile = { path = "{{RECONCILE}}" }
checkpoint-fs = { path = "{{FS}}" }
checkpoint-format = { path = "{{FORMAT}}" }
"#;

// ---------------------------------------------------------------------------
// CURRENT-API ATTACKS
// ---------------------------------------------------------------------------

/// ATTACK 1 — THE DATA-MEDIATED BYPASS (now structurally dead):
/// write a plausible restore-intent.json and acquire the admitted session,
/// then apply an arbitrary effect to a planned path. AdmittedRestore no
/// longer EXISTS publicly; there is no caller-writable evidence file to
/// forge, and the only live mutation door (execute_restore) requires the
/// consent/rescue/intent machinery as typed parameters.
const A1_FORGE_DURABLE_EVIDENCE: &str = r##"
use checkpoint_reconcile::AdmittedRestore;

pub fn bypass(control_dir: &std::path::Path) {
    let evidence = concat!(
        "{\"record_type\":\"checkpoint-restore-intent\",\"phase\":\"rescued\",",
        "\"rescue_ref\":\"anything\",\"plan_digest\":\"aaaa\",",
        "\"root_id\":\"r\",\"planned_writes\":[\"a.txt\"]}"
    );
    std::fs::write(control_dir.join("restore-intent.json"), evidence).unwrap();
    let root_dir = control_dir.join("proj");
    let rooted = checkpoint_fs::PlatformRootedDir::open(&root_dir).unwrap();
    let root_real = std::fs::canonicalize(&root_dir).unwrap();
    let admitted =
        AdmittedRestore::<checkpoint_fs::PlatformDir>::acquire(&rooted, &root_real, control_dir, "r")
            .unwrap();
    let _ = admitted.apply(todo!());
}
"##;

/// ATTACK 2 — extract the raw mutating handle out of any public surface:
/// no authority exposes `rooted()`; `AdmittedRestore` carries no handle
/// accessor at all, and its `apply` is plan-scoped by construction.
const A2_EXTRACT_ROOTED: &str = r#"
use checkpoint_reconcile::AdmittedRestore;
use checkpoint_fs::{PlatformRootedDir, PlatformDir};

fn steal<'a>(admitted: &'a AdmittedRestore<'a, PlatformDir>) -> &'a PlatformRootedDir {
    admitted.rooted()
}
"#;

/// ATTACK 3 — call the engine application function directly. The engine
/// module is private to checkpoint-reconcile; neither the function nor even
/// its PATH is nameable downstream.
const A3_DIRECT_DOOR: &str = r#"
use checkpoint_reconcile::engine::apply_effect_internal;

fn go() {
    let _ = apply_effect_internal;
}
"#;

/// ATTACK 4 — replicate the round-5 seal-forge shape. No site/marker/seal
/// trait is exported from either crate; every symbol here is unresolvable.
const A4_SEAL_FORGE_GHOSTS: &str = r#"
use checkpoint_reconcile::__conductor_seal::EffectHostSeal;
use checkpoint_reconcile::EffectSite;
pub struct Forge;
impl EffectHostSeal for Forge {}
impl<D> EffectSite<D> for Forge {}
"#;

// ONE SYMBOL PER FIXTURE. A fixture naming two missing
// symbols fails on the FIRST unresolved import and proves nothing about the
// second; only single-symbol probes give each helper its own independent,
// diagnostic-VERIFIED refusal (expected code + symbol asserted per probe).
//
// The helper family, current state: `create_parents_for` was DELETED
// outright (A5a/A6a — unresolved symbol); `resolve_for_write` is pub(crate)
// in checkpoint-reconcile (A5b/A6b — private-item diagnostic); the surviving
// public `observe_for_write` is observation-only by construction and has its
// own positive control.

/// A5a — `write::create_parents_for` was DELETED outright: not even a
/// private symbol exists. Direct-reconcile path.
const A5A_DELETED_HELPER_DIRECT: &str = r##"
use checkpoint_fs::PlatformRootedDir;
use checkpoint_reconcile::LiveTreeAuthority;

pub fn bypass(root: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let rooted = PlatformRootedDir::open(root)?;
    let authority = LiveTreeAuthority::from_rooted(rooted, root)?;
    checkpoint_reconcile::write::create_parents_for(
        &authority,
        "created/without/restore/file.txt",
    )?;
    Ok(())
}
"##;

/// A5b — `write::resolve_for_write` is pub(crate): unnameable downstream.
/// The ONLY survive-able import of the module's write surface is the
/// observation-only twin. Direct-reconcile path.
const A5B_MUTATING_RESOLVE_DIRECT: &str = r##"
use checkpoint_fs::PlatformRootedDir;
use checkpoint_reconcile::LiveTreeAuthority;

pub fn bypass(root: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let rooted = PlatformRootedDir::open(root)?;
    let authority = LiveTreeAuthority::from_rooted(rooted, root)?;
    checkpoint_reconcile::write::resolve_for_write(&authority, "a/b/c.txt", None, &[], &|_| Ok(()))?;
    Ok(())
}
"##;

/// A6a / A6b — PUBLIC IMPORTS must not resurrect the helpers (one symbol per
/// fixture, matching A5a/A5b): the public `write` module must not expose
/// either private mutator; if a public import leaked one this would
/// compile. It may resolve only observation-only names.
const A6A_DELETED_HELPER_IMPORT: &str = r##"
use checkpoint_reconcile::write::create_parents_for;

pub fn bypass() {
    let _ = create_parents_for;
}
"##;

const A6B_MUTATING_RESOLVE_IMPORT: &str = r##"
use checkpoint_reconcile::write::resolve_for_write;

pub fn bypass() {
    let _ = resolve_for_write;
}
"##;

/// CONTROL for the A6 pair: the observation-only twin MUST remain reachable
/// through the public module — proving these probes fail on PRIVACY, not because
/// the whole module vanished.
const A6C_OBSERVATION_TWIN_CONTROL: &str = r##"
use checkpoint_reconcile::write::observe_for_write;

#[allow(dead_code)]
fn sanctioned(a: &checkpoint_reconcile::LiveTreeAuthority) {
    let _ = observe_for_write;
    let _ = a;
}
"##;

/// POSITIVE CONTROL — the SANCTIONED surface compiles downstream: full
/// scratch materialization vocabulary, pure planning, the ENTIRE live-door
/// ceremony signature, and the observation-only twin. (The runtime refusal
/// law of that door is NOT executed here — see the SCOPE note at the build
/// site, which cites its executing suites by name.)
const BENIGN_CONTROL: &str = r#"
use checkpoint_format::{JsonObject, JsonValue};

struct MapBlobs(Vec<(String, Vec<u8>)>);
impl checkpoint_reconcile::BlobSource for &MapBlobs {
    fn read_blob(
        &self,
        hash: &checkpoint_format::ContentHash,
    ) -> Result<Vec<u8>, checkpoint_format::CheckpointError> {
        self.0
            .iter()
            .find(|(h, _)| h == hash.as_str())
            .map(|(_, b)| b.clone())
            .ok_or_else(|| {
                checkpoint_format::error::refusal(
                    "cas/missing-object",
                    format!("missing {}", hash.as_str()),
                    JsonObject::new(),
                )
            })
    }
}

type J = JsonValue;
type O = JsonObject;
fn obj(rows: Vec<(&'static str, J)>) -> J {
    let mut o = O::new();
    for (k, v) in rows {
        o.set(k, v);
    }
    J::Object(o)
}
fn arr(v: Vec<J>) -> J {
    J::Array(v)
}
fn s(v: impl Into<String>) -> J {
    J::Str(v.into())
}
fn sha_of(b: &[u8]) -> String {
    checkpoint_format::sha256_hex(b)
}

#[allow(dead_code)]
fn run_full_scratch_facade(scratch_parent: &std::path::Path) -> Result<usize, String> {
    use checkpoint_reconcile::{
        plan_reconcile, scratch_materialize, ReconcilePolicy, TreeManifest, TreeObservation,
    };
    let bytes = b"published\n";
    let payload = obj(vec![
        ("ignore", obj(vec![("patterns", arr(vec![]))])),
        (
            "entries",
            arr(vec![obj(vec![
                ("path", s("a.txt")),
                ("kind", s("file")),
                ("size", J::Int(bytes.len() as i64)),
                ("hash", s(sha_of(bytes))),
            ])]),
        ),
    ]);
    let manifest = TreeManifest::from_payload(&payload).map_err(|e| e.message)?;
    let observation = TreeObservation {
        root_id: None,
        entries: vec![],
        specials: vec![],
    };
    let plan = plan_reconcile(&manifest, &observation, &ReconcilePolicy::default())
        .map_err(|e| e.message)?;

    let parent =
        checkpoint_fs::PlatformRootedDir::open(scratch_parent).map_err(|e| e.to_string())?;
    let auth = checkpoint_reconcile::ScratchMaterializeAuthority::from_directory(
        parent,
        "scratch-run",
    )
    .map_err(|e| e.message)?;
    let blobs = MapBlobs(vec![(sha_of(bytes), bytes.to_vec())]);
    let report = scratch_materialize(&plan, &auth, &blobs).map_err(|e| e.message)?;
    Ok(report.outcomes.len())
}

/// THE DURABLE-ADMISSION DOOR compiles and REFUSES without evidence at
/// runtime — proving no capability exists ahead of the ceremony's record.
/// THE ONLY LIVE MUTATION DOOR downstream: execute_restore. This function
/// exists so the control compiles the door's FULL ceremony signature
/// downstream; it is intentionally NOT EXECUTED here (COMPILE-ONLY — see
/// the SCOPE comment at the build site, which names the suites that execute
/// the refusal law: execute_resume.rs + ceremony_real_binary.rs).
#[allow(dead_code)]
fn only_live_door_requires_typed_evidence(
    authority: &checkpoint_reconcile::LiveTreeAuthority,
    plan: &checkpoint_reconcile::RestorePlan,
) -> Result<usize, String> {
    use checkpoint_reconcile::{execute_restore, ExecuteArgs};
    // There IS no way to spawn a destructive run without a RescueSink and a
    // ConsentToken; use the composition verbs' StoreRescue-shaped witness:
    struct Witness;
    impl checkpoint_reconcile::RescueSink for Witness {
        fn capture(&self, root: &std::path::Path)
            -> Result<checkpoint_reconcile::RescueRef, checkpoint_format::CheckpointError>
        {
            Ok(checkpoint_reconcile::RescueRef {
                ref_: "witness@deadbeef".into(),
                head: None,
                id: None,
                digests: Some(checkpoint_reconcile::RescueDigests::scan(root)?),
            })
        }
    }
    type Sink = Witness;
    // A receipt-less fresh run MUST refuse before any rescue/effect:
    let err = execute_restore::<Sink>(
        authority,
        plan,
        &ExecuteArgs {
            control_dir: empty_control(),
            control: None,
            dry_run: false,
        },
        None,
        Some(&Witness),
        None,
        None,
        checkpoint_reconcile::DEFAULT_DELETE_THRESHOLDS,
    )
    .err()
    .ok_or("execute_restore without confirmation must refuse")?;
    assert_eq!(err.code, "restore/no-confirmation");
    Ok(0)
}

fn empty_control() -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("benign-control-{}", std::process::id()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// The reconcile crate's complete safe surface is reachable for legitimate
/// flows (composition verbs wrap exactly these).
#[allow(dead_code)]
fn restore_surface_symbols() {
    use checkpoint_reconcile as r;
    use r::execute::{ConsentToken as _, ExecuteArgs as _2};  // path re-exports
    let _: Option<r::ExecuteArgs> = None;
    let _ = r::LiveTreeAuthority::identity_summary as fn(&r::LiveTreeAuthority) -> String;
}
"#;

// ---------------------------------------------------------------------------
// Leak-proof harness
// ---------------------------------------------------------------------------

struct TempTree(PathBuf);

impl TempTree {
    fn new(tag: &str) -> Self {
        let p =
            std::env::temp_dir().join(format!("ckpt-seal-boundary-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempTree(p)
    }
    fn child(&self, tag: &str) -> PathBuf {
        std::fs::create_dir_all(self.0.join(tag)).unwrap();
        self.0.join(tag)
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Startup sweep — PID-LIVENESS GUARDED: a prior run's
/// prefix-tagged tree is removed ONLY when its owning pid is provably dead.
/// A parallel workspace job or concurrent CI invocation whose process still
/// lives keeps its active cargo target untouched, so two invocations can
/// never delete each other mid-build. (`/proc/<pid>` existence is Linux;
/// on other platforms the sweep becomes a no-op — drop guards remain the
/// primary cleanup everywhere.)
fn sweep_stale_residue() {
    if !Path::new("/proc").is_dir() {
        return;
    }
    if let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some(rest) = name.strip_prefix("ckpt-seal-boundary-base-") else {
                continue;
            };
            let Some(pid): Option<u32> = rest.split('-').next().and_then(|p| p.parse().ok()) else {
                continue;
            };
            // The owner also holds the shared target under the same pid tag.
            if !Path::new("/proc").join(pid.to_string()).exists() {
                let _ = std::fs::remove_dir_all(entry.path());
                let _ = std::fs::remove_dir_all(
                    std::env::temp_dir().join(format!("ckpt-seal-boundary-shared-target-{pid}")),
                );
            }
        }
    }
}

fn fixture_dir(base: &TempTree, pkg: &str, body: &str) -> PathBuf {
    let dir = base.child(pkg);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    // TOML basic strings treat `\` as an escape; Cargo takes `/` on Windows.
    let slashed = |text: &str| text.replace('\\', "/");
    let toml = FIXTURE_TOML
        .replace("{{PKG}}", pkg)
        .replace("{{RECONCILE}}", &slashed(RECONCILE))
        .replace(
            "{{FS}}",
            &slashed(&format!("{}/../checkpoint-fs", RECONCILE)),
        )
        .replace(
            "{{FORMAT}}",
            &slashed(&format!("{}/../checkpoint-format", RECONCILE)),
        );
    std::fs::write(dir.join("Cargo.toml"), toml).unwrap();
    std::fs::write(dir.join("src/lib.rs"), body).unwrap();
    dir
}

fn compile(dir: &Path, shared_target: &Path) -> (bool, String) {
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .arg("build")
        .current_dir(dir)
        .env("CARGO_TARGET_DIR", shared_target)
        .env("CARGO_NET_OFFLINE", "true")
        .output()
        .expect("spawn cargo");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn main() {
    sweep_stale_residue();

    let base_holder = TempTree::new("base");
    let target_holder = TempTree::new("shared-target");
    let shared_target = target_holder.0.clone();
    let base = &base_holder;

    // PANIC-SAFE: guards drop on unwind (panic=unwind default) in EVERY
    // path — failed positive control included — so neither the fixture
    // trees nor the shared target can leak.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // ---- POSITIVE CONTROL: sanctioned facade builds (COMPILE-ONLY —
        // see the SCOPE note below for where the runtime law executes).
        {
            let dir = fixture_dir(base, "benign-control", BENIGN_CONTROL);
            let (ok, stderr) = compile(&dir, &shared_target);
            assert!(
                ok,
                "POSITIVE CONTROL FAILED — the sanctioned surface does not \
                 compile downstream, so negative results are meaningless:\n{stderr}"
            );
            // SCOPE OF THIS CONTROL, STATED PRECISELY (review round-10):
            // COMPILE-ONLY. `cargo build` proves the sanctioned surface is
            // reachable downstream; it does NOT execute anything. The
            // RUNTIME refusal law of the only live door — execute_restore
            // refusing without typed evidence before any rescue/effect — is
            // executed elsewhere, by name:
            //   crates/checkpoint-verbs/tests/execute_resume.rs ::
            //     confirmation/stale-token/unusual-gate refusals
            //   crates/checkpoint-cli/tests/ceremony_real_binary.rs ::
            //     bare-run refuses cli/no-confirmation with tree untouched;
            //     --yes alone refuses restore/unusual-delete-set
            // This harness deliberately does not duplicate process-level
            // execution; it would add no resolving power over those suites.
        }

        // (name, body, expected_diagnostic_fragments) — every fragment must
        // appear so each SYMBOL's inaccessibility is independently proven.
        let attacks: &[(&str, &str, &[&str])] = &[
            (
                "A1-forge-live-authority",
                A1_FORGE_DURABLE_EVIDENCE,
                &["AdmittedRestore"],
            ),
            ("A2-extract-rooted", A2_EXTRACT_ROOTED, &["rooted"]),
            ("A3-direct-door", A3_DIRECT_DOOR, &["apply_effect_internal"]),
            (
                "A4-seal-forge-ghosts",
                A4_SEAL_FORGE_GHOSTS,
                &["EffectHostSeal"],
            ),
            (
                "A5a-deleted-helper-direct",
                A5A_DELETED_HELPER_DIRECT,
                &["E0425", "create_parents_for"],
            ),
            (
                "A5b-mutating-resolve-direct",
                A5B_MUTATING_RESOLVE_DIRECT,
                &["E0603", "resolve_for_write", "private"],
            ),
            (
                "A6a-deleted-helper-import",
                A6A_DELETED_HELPER_IMPORT,
                &["E0432", "create_parents_for"],
            ),
            (
                "A6b-mutating-resolve-import",
                A6B_MUTATING_RESOLVE_IMPORT,
                &["E0603", "resolve_for_write", "private"],
            ),
        ];
        for (name, body, expect_fragments) in attacks {
            let dir = fixture_dir(base, &format!("attack-{name}"), body);
            let (ok, stderr) = compile(&dir, &shared_target);
            assert!(
                !ok,
                "BYPASS `{name}` COMPILED — the capability wall is BROKEN:\n{stderr}"
            );
            for fragment in *expect_fragments {
                assert!(
                    stderr.contains(fragment),
                    "bypass {name}: expected diagnostic containing \
                     {fragment:?}; stderr:\n{stderr}"
                );
            }
        }

        // SANCTIONED TWIN CONTROL (must BUILD): observe_for_write stays
        // reachable through the public module, proving the A6 refusals come from
        // privacy law rather than the module disappearing wholesale.
        {
            let dir = fixture_dir(
                base,
                "control-observation-twin",
                A6C_OBSERVATION_TWIN_CONTROL,
            );
            let (ok, stderr) = compile(&dir, &shared_target);
            assert!(
                ok,
                "OBSERVATION-TWIN CONTROL FAILED — observe_for_write must stay \
                 sanctioned through the public module:\n{stderr}"
            );
        }
        println!(
            "ok - structural wall: 8 symbol-exact attacks refuse to compile with named diagnostics; safe-surface + observation-twin controls build"
        );
    }));

    match result {
        Ok(()) => {}
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
