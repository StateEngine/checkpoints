//! Crash/pause seams for kill-testing publication boundaries.
//!
//! The env protocol:
//! arming requires BOTH `CHECKPOINT_ALLOW_CRASH_POINTS=1` and
//! `CHECKPOINT_CRASH_AT=<name>`; an unknown name is a hard error. The seam
//! prints a synchronous announce marker on stdout, then dies without
//! running destructors: by `abort()`, or by the death a binary installs with
//! [`set_crash_death`].

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

/// Exhaustive production list; extend only with the capability that fires it.
/// The one exhaustive production register: the verb-owned names
/// (`checkpoint_store::verbs::VERB_CRASH_POINTS`, whose wrapper delegates
/// to this leaf) are registered here too — the
/// `checkpoint_store::verbs::crash_point` wrapper delegates to this function for any
/// registered name, so arming/announce semantics stay byte-identical across
/// the whole surface.
pub const CRASH_POINTS: &[&str] = &[
    "save:manifests-written-record-unwritten",
    "save:record-written-head-unmoved",
    // Publication boundary granularity. Fired by the optional PublishOptions
    // observer wired in crate::publish — checkpoint-fs itself stays
    // policy-free.
    "save:staging-created",
    "save:staged-synced",
    "save:parent-created",
    "save:promoted",
    "save:dest-synced",
    // Batched durability (crate::publish::PublishBatch): the four barriers of
    // group commit. Every one is BEFORE the manifest/record publish, so a
    // death at any of them must leave no record and only harmless orphans.
    "save:batch-staged-unsynced",
    "save:batch-synced-unrenamed",
    "save:batch-renamed-dirs-unsynced",
    "save:batch-dirs-synced-record-unwritten",
    // Packs (crate::publish::packs): the windows of a pack write. All are
    // before the record publish; a death leaves an unreferenced tmp file or
    // an unreferenced durable pack, both harmless.
    "save:pack-written-unsynced",
    "save:pack-synced-unrenamed",
    "save:pack-renamed-dir-unsynced",
    // Pack consolidation: the new pack is durable, the inputs not yet gone.
    "pack:merged-inputs-present",
    "pack:merged-inputs-removed-dir-unsynced",
    // Verbs (VERB_CRASH_POINTS registration) and the journal heal.
    "rewound-save:rescue-created-head-unmoved",
    "save:head-moved-journal-unwritten",
    "fork:head-created-current-unmoved",
    "fork:head-created-journal-unwritten",
    "delete:head-removed-journal-unwritten",
    "overwrite:rescue-created-head-unmoved",
    "overwrite:head-moved-journal-unwritten",
    "journal:heal-rewritten-append-unwritten",
    // Materializer: one seam per
    // restore phase. PROVEN in checkpoint-restore's kill suite
    // (crash_seams_restore.rs), not in this crate's verb suite — see
    // RESTORE_CRASH_POINTS.
    "restore:rescued-nothing-deleted",
    "restore:mid-delete",
    "restore:deletes-done-writes-pending",
    // Load composition: the load order law's own
    // window — files written, `current` not yet moved. PROVEN in
    // checkpoint-verbs' kill suite
    // (crash_seams_load.rs) — see LOAD_CRASH_POINTS.
    "load:files-restored-current-unmoved",
    // The three materializer windows INSIDE
    // the write pass (between two entry writes), between writes and husks,
    // and between husks and completion — fired by checkpoint-restore's
    // execute loop and PROVEN kill-and-resume recoverable in its kill
    // suite (crash_seams_restore.rs) — see RESTORE_CRASH_POINTS.
    "restore:mid-write",
    // Per-effect husk granularity, mirroring
    // mid-delete — fired after EACH successful rmdir in the husk pass.
    "restore:mid-husk",
    "restore:writes-done-husks-pending",
    "restore:husks-done-complete-pending",
    // Store GC owns these four irreversible sweep windows.
    "gc:receipts-written-nothing-swept",
    "gc:records-deleted-blobs-pending",
    "gc:blob-deleted-index-unwritten",
    "gc:sweep-done-run-unclosed",
    // Retention: rescue-head closing and GC receipt pruning windows.
    "gc:head-decisions-written-none-closed",
    "gc:head-removed-progress-unwritten",
    "gc:overflow-row-written-run-unremoved",
    // Packs: GC rewrites a pack without its collectable objects.
    "gc:pack-replacements-durable-old-present",
    "gc:pack-old-staged-unfinished",
    "gc:pack-old-removed-rows-unwritten",
    // `ckpt upgrade`: schema bump, pack durable, read-back, loose removal.
    // Proven in checkpoint-cli's `upgrade_crash.rs` (see UPGRADE_CRASH_POINTS).
    "upgrade:config-written-nothing-repacked",
    "upgrade:packs-durable-loose-present",
    "upgrade:verified-loose-present",
    "upgrade:loose-mid-removal",
    "upgrade:loose-removed-dirs-unsynced",
    // Workspaces: `ws save` and the eleven windows of `ws reclaim`. Proven
    // in checkpoint-cli's `ws_reclaim_crash.rs` (see WS_CRASH_POINTS).
    "ws-save:saved-head-untagged",
    "ws-save:tagged-record-unwritten",
    "ws-reclaim:rescue-saved-unverified",
    "ws-reclaim:rescue-verified-intent-unwritten",
    "ws-reclaim:intent-recorded-tree-in-place",
    "ws-reclaim:renamed-to-trash-unverified",
    "ws-reclaim:trash-verified-rescue-unstamped",
    "ws-reclaim:rescue-stamped-deleting-unrecorded",
    "ws-reclaim:deleting-recorded-nothing-deleted",
    "ws-reclaim:mid-delete",
    "ws-reclaim:contents-deleted-root-standing",
    "ws-reclaim:tree-gone-record-unfinished",
    "ws-reclaim:vcs-cleaned-record-unfinished",
    // `ws restore`: the windows between the intent and the ready record.
    // Proven in checkpoint-cli's `ws_restore_crash.rs` (see
    // WS_RESTORE_CRASH_POINTS).
    "ws-restore:intent-recorded-nothing-staged",
    "ws-restore:files-written-unverified",
    "ws-restore:staged-recorded-unplaced",
    "ws-restore:placed-record-unfinished",
    "ws-restore:registering-recorded",
    "ws-restore:published",
    "ws-restore:sentinel-written",
    "ws-restore:placing-recorded",
    "ws-restore:renamed-unrecorded",
    "ws-restore:placed-recorded",
    "ws-restore:staging-cleared",
    "ws-restore:ready-lock-unremoved",
    // `ws new`: the windows between the intent and the ready record. Proven
    // in checkpoint-cli's `ws_new_crash.rs` (see WS_NEW_CRASH_POINTS).
    "ws-new:intent-recorded",
    "ws-new:staged-private",
    "ws-new:branching-recorded",
    "ws-new:branch-made",
    "ws-new:registering-recorded",
    "ws-new:published",
    "ws-new:sentinel-written",
    "ws-new:placing-recorded",
    "ws-new:renamed-unrecorded",
    "ws-new:placed-recorded",
    "ws-new:staging-cleared",
    "ws-new:ready-lock-unremoved",
    // `ckpt ws new --recycle`: a released tree turned into a new workspace in
    // place. Proven in checkpoint-cli's `ws_recycle_crash.rs` (see
    // WS_RECYCLE_CRASH_POINTS).
    "ws-recycle:intent-recorded",
    "ws-recycle:staged-tree-untouched",
    "ws-recycle:clearing-recorded",
    "ws-recycle:mid-clear",
    "ws-recycle:cleared-unplaced",
    "ws-recycle:mid-place",
    "ws-recycle:placed-git-unswitched",
    "ws-recycle:head-moved-index-unwritten",
    "ws-recycle:switched-unmarked",
    "ws-recycle:marked-records-unfinished",
    "ws-recycle:old-recycled-new-unready",
    "fs:aside-checked-before-unlink",
    // `ckpt materialize` (checkpoint-reconcile's fresh-tree writer): a tree
    // built in a staging container beside the target and placed with one
    // rename. Proven in checkpoint-cli's `materialize_crash.rs` (see
    // FRESH_TREE_CRASH_POINTS).
    "fresh-tree:mid-write",
    "fresh-tree:written-unplaced",
    "fresh-tree:placed-staging-left",
];

/// The fresh-tree (`ckpt materialize`) slice of [`CRASH_POINTS`]: proven in
/// exactly one suite (`crates/checkpoint-cli/tests/materialize_crash.rs`),
/// through the compiled binary. Before the rename the target is absent and
/// only the staging container is left; after it the whole tree is at the
/// target.
pub const FRESH_TREE_CRASH_POINTS: &[&str] = &[
    "fresh-tree:mid-write",
    "fresh-tree:written-unplaced",
    "fresh-tree:placed-staging-left",
];

/// The `ckpt upgrade` slice of [`CRASH_POINTS`]: proven in exactly one suite
/// (`crates/checkpoint-cli/tests/upgrade_crash.rs`), through the compiled
/// binary. At every one of them the store is valid and every object is
/// readable, and running the upgrade again finishes it.
pub const UPGRADE_CRASH_POINTS: &[&str] = &[
    "upgrade:config-written-nothing-repacked",
    "upgrade:packs-durable-loose-present",
    "upgrade:verified-loose-present",
    "upgrade:loose-mid-removal",
    "upgrade:loose-removed-dirs-unsynced",
];

/// The `ws restore` slice of [`CRASH_POINTS`]: proven in exactly one suite
/// (`crates/checkpoint-cli/tests/ws_restore_crash.rs`), through the compiled
/// binary. At each the target holds nothing of the restore or the whole
/// verified tree, never part of one, and the next `ws restore --yes` resumes
/// or finishes it.
pub const WS_RESTORE_CRASH_POINTS: &[&str] = &[
    "ws-restore:intent-recorded-nothing-staged",
    "ws-restore:files-written-unverified",
    "ws-restore:staged-recorded-unplaced",
    "ws-restore:placed-record-unfinished",
    "ws-restore:registering-recorded",
    "ws-restore:published",
    "ws-restore:sentinel-written",
    "ws-restore:placing-recorded",
    "ws-restore:renamed-unrecorded",
    "ws-restore:placed-recorded",
    "ws-restore:staging-cleared",
    "ws-restore:ready-lock-unremoved",
];

/// The `ws new` slice of [`CRASH_POINTS`]: proven in exactly one suite
/// (`crates/checkpoint-cli/tests/ws_new_crash.rs`), through the compiled
/// binary. Before the rename the target is absent and the record says
/// `creating`; after it the whole tree is at the target with its marker, and
/// `ws new <name> --continue` finishes (or `--abandon` undoes an unplaced
/// one).
pub const WS_NEW_CRASH_POINTS: &[&str] = &[
    "ws-new:intent-recorded",
    "ws-new:staged-private",
    "ws-new:branching-recorded",
    "ws-new:branch-made",
    "ws-new:registering-recorded",
    "ws-new:published",
    "ws-new:sentinel-written",
    "ws-new:placing-recorded",
    "ws-new:renamed-unrecorded",
    "ws-new:placed-recorded",
    "ws-new:staging-cleared",
    "ws-new:ready-lock-unremoved",
];

/// The `ws new --recycle` slice of [`CRASH_POINTS`]: proven in exactly one
/// suite (`crates/checkpoint-cli/tests/ws_recycle_crash.rs`), each killed in a
/// real process and recovered: the tree is the old one (its rescue proven and
/// recorded) or, once files were removed, the exact new one after
/// `--continue`; no byte the rescue does not hold is ever removed.
pub const WS_RECYCLE_CRASH_POINTS: &[&str] = &[
    "ws-recycle:intent-recorded",
    "ws-recycle:staged-tree-untouched",
    "ws-recycle:clearing-recorded",
    "ws-recycle:mid-clear",
    "ws-recycle:cleared-unplaced",
    "ws-recycle:mid-place",
    "ws-recycle:placed-git-unswitched",
    "ws-recycle:head-moved-index-unwritten",
    "ws-recycle:switched-unmarked",
    "ws-recycle:marked-records-unfinished",
    "ws-recycle:old-recycled-new-unready",
    // The guarded removal's window between its last look and its unlink
    // (checkpoint-fs), killed under a recycle's clearing.
    "fs:aside-checked-before-unlink",
];

/// The `ws save` / `ws reclaim` slice of [`CRASH_POINTS`]: proven in exactly
/// one suite (`crates/checkpoint-cli/tests/ws_reclaim_crash.rs`), through the
/// compiled binary, under the same partition law as [`RESTORE_CRASH_POINTS`].
/// Each window has a defined recovery: the tree is in place, or it is in the
/// trash area with the registry record saying `reclaiming`, and the next
/// `ws reclaim --yes` finishes or reports.
pub const WS_CRASH_POINTS: &[&str] = &[
    "ws-save:saved-head-untagged",
    "ws-save:tagged-record-unwritten",
    "ws-reclaim:rescue-saved-unverified",
    "ws-reclaim:rescue-verified-intent-unwritten",
    "ws-reclaim:intent-recorded-tree-in-place",
    "ws-reclaim:renamed-to-trash-unverified",
    "ws-reclaim:trash-verified-rescue-unstamped",
    "ws-reclaim:rescue-stamped-deleting-unrecorded",
    "ws-reclaim:deleting-recorded-nothing-deleted",
    "ws-reclaim:mid-delete",
    "ws-reclaim:contents-deleted-root-standing",
    "ws-reclaim:tree-gone-record-unfinished",
    "ws-reclaim:vcs-cleaned-record-unfinished",
];

/// The batched-durability slice of [`CRASH_POINTS`]: the four group-commit
/// barriers of `checkpoint_store::publish::PublishBatch`, proven in exactly
/// one suite (`crates/checkpoint-store/tests/crash_seams_batch.rs`) under the
/// same partition law as [`RESTORE_CRASH_POINTS`].
pub const BATCH_CRASH_POINTS: &[&str] = &[
    "save:batch-staged-unsynced",
    "save:batch-synced-unrenamed",
    "save:batch-renamed-dirs-unsynced",
    "save:batch-dirs-synced-record-unwritten",
];

/// The pack-write slice of [`CRASH_POINTS`]: proven in exactly one suite
/// (`crates/checkpoint-store/tests/crash_seams_packs.rs`).
pub const PACK_CRASH_POINTS: &[&str] = &[
    "save:pack-written-unsynced",
    "save:pack-synced-unrenamed",
    "save:pack-renamed-dir-unsynced",
    "pack:merged-inputs-present",
    "pack:merged-inputs-removed-dir-unsynced",
];

/// The composition order-law slice of [`CRASH_POINTS`], proven in exactly
/// one suite (`crates/checkpoint-verbs/tests/crash_seams_load.rs`) under
/// the same partition law as [`RESTORE_CRASH_POINTS`].
pub const LOAD_CRASH_POINTS: &[&str] = &["load:files-restored-current-unmoved"];

/// The materializer's phase-seam slice of [`CRASH_POINTS`]: each name is
/// proven recoverable in EXACTLY one suite, and these belong to
/// checkpoint-restore's kill suite (`crash_seams_restore.rs`), which
/// asserts its EXECUTED proofs equal this slice — the same law the verb
/// suite enforces for `VERB_CRASH_POINTS` in the verbs crate.
pub const RESTORE_CRASH_POINTS: &[&str] = &[
    "restore:rescued-nothing-deleted",
    "restore:mid-delete",
    "restore:deletes-done-writes-pending",
    // Mid-write (after EACH successful file/link
    // write in the write loop), husks-pending (before the husk pass), and
    // complete-pending (before finalize) — each proven recoverable below.
    // The husk pass gets the same per-effect
    // granularity mid-delete and mid-write already had — restore:mid-husk
    // fires after EACH successful rmdir and is proven recoverable in
    // checkpoint-restore's kill suite.
    "restore:mid-write",
    "restore:mid-husk",
    "restore:writes-done-husks-pending",
    "restore:husks-done-complete-pending",
];

static ARMING_CHECKED: AtomicBool = AtomicBool::new(false);

static CRASH_DEATH: OnceLock<fn() -> !> = OnceLock::new();

/// Make an armed crash point die by `death` instead of `abort()`.
///
/// `abort()` raises SIGABRT, and SIGABRT dumps core. Where the kernel pipes
/// core dumps to a crash reporter (apport, systemd-coredump), every crash
/// point then starts a helper that runs as root for a second or more. The
/// workspace verbs' holder scan cannot inspect that helper, so a scan made
/// meanwhile by the recovery a crash test is checking (or by any other test)
/// answers "cannot tell" instead of the answer under test. A binary whose
/// crash tests scan for holders installs a death that dumps nothing, such as
/// SIGKILL: just as abrupt, no unwinding and no destructors. The first call
/// wins; later calls are ignored.
pub fn set_crash_death(death: fn() -> !) {
    let _ = CRASH_DEATH.set(death);
}

/// The test-only PAUSE seam: an interleaving that matters gets a
/// NAME and is waited on, exactly as a crash that matters is killed at:
/// hand-timed sleeps pass when the race happens to go your way and report
/// coverage they never earned.
///
/// THIS SEAM IS ITSELF AN ATTACK SURFACE — a seam that can stop a process
/// is a hang waiting to happen — so it is inert unless BOTH are set:
///   CHECKPOINT_PAUSE_AT=POINT            which point to pause at
///   CHECKPOINT_ALLOW_PAUSE_POINTS=1      explicit opt-in
/// Release is the CHECKPOINT_PAUSE_RELEASE file; engagement is announced by
/// writing CHECKPOINT_PAUSE_SIGNAL so a harness knows the subject has
/// ARRIVED rather than guessing from a sleep. A forgotten release fails
/// loudly on a deadline instead of hanging a suite forever.
pub const PAUSE_POINTS: &[&str] = &[
    // fork holds the store lock and has NOT yet created the head. This is
    // the window in which every OTHER racer must observe `lock/held`, which
    // is what pins the lock-loss path deterministically.
    "fork:under-lock-pre-create",
    // Load: authority and source-tip witnesses are fixed, but no
    // confirmation or filesystem effect has begun. A harness can replace the
    // root or move the source head and prove the ensuing revalidation refuses.
    "load:planned-before-confirm",
    "take:planned-before-confirm",
    // Diff: the rooted live tree has been observed, but comparison and
    // content expansion have not begun. The compiled CLI harness swaps the
    // pathname here and proves the held authority remains the source of truth.
    "diff:tree-observed-before-compare",
    // GC: one rooted authority has been acquired before observation;
    // later seams bracket mark and the first durable decision receipt.
    "gc:authority-opened-before-mark",
    "gc:authority-opened-before-lock",
    "gc:lock-bound-before-mark",
    "gc:marked-before-plan",
    "gc:planned-before-receipts",
    "gc:transition-staged-before-unlink",
    "gc:transition-validated-before-restore",
    "gc:recovery-preflight-complete-before-publish",
    "gc:recovery-target-published",
    // THE MATERIALIZER'S OWN
    // observation-to-effect windows, inside the SHARED effect engine
    // (checkpoint-reconcile::engine) so BOTH consumers — prove's scratch
    // rehearsal and the destructive write pass — are deterministically
    // interleavable at them. PROVEN by deterministic parent/child proofs in
    // crates/checkpoint-reconcile/tests/pause_seams_materialize.rs (executed
    // set == MATERIALIZE_PAUSE_POINTS, partition law like RESTORE_CRASH_POINTS).
    // Each name fires AFTER the effect's inputs were observed/validated and
    // BEFORE the first filesystem mutation of that effect.
    "materialize:before-file-publish",
    "materialize:pre-link-publish",
    "materialize:pre-mode-set",
    // CAS corrupt-object repair: the damaged bytes are durably filed under
    // quarantine/ but the verified bytes are NOT yet republished at the
    // address. A harness kills the process here and proves the address is
    // merely "missing" (never intact) and the next save republishes.
    "cas:quarantined-before-republish",
    // Save: the capture (and every dedup decision it made) is finished, the
    // store lock is NOT yet taken. The window in which a collection can
    // sweep an object the capture decided it already held; proven through
    // the compiled CLI (checkpoint-cli/tests/store_races.rs).
    "save:captured-before-lock",
    // Save: the tree has been listed and no file has been read. A restore
    // that starts here must be refused by the restore guard the save holds
    // (shared) for its whole run, or the capture would record a mixture;
    // proven through the compiled CLI (checkpoint-cli/tests/cli/file_verbs/
    // resolve.rs).
    "save:walked-before-read",
    // The store lock is held and the command has not begun its work. Every
    // save and head change passes here; a harness that starts a restore at
    // this point proves the command keeps the restore guard for its whole run
    // (docs/HAZARDS.md R8).
    "store:lock-held-before-work",
    // The store lock's takeover window, inside the witnessed removal that a
    // stale reclaim and a release both use: the name was just verified to
    // denote the witnessed inode / the entry was just renamed away and not
    // yet verified. Two real processes are interleaved at them in
    // checkpoint-store/tests/lock_takeover.rs.
    "fs:removal-identity-checked-before-rename",
    "fs:removal-renamed-before-verify",
    // Staged restore bytes are ready and the guarded replacement has not
    // displaced the old entry. See APFS_RESTORE_PAUSE_POINTS.
    "fs:staged-before-replace",
    // Workspaces: a reclaim has recorded `phase: deleting` and not yet
    // removed anything. The tree is in the trash area, verified; a harness
    // that wants to play a writer (or a mount) arriving AFTER the last
    // verification does it here, deterministically, and proves what the
    // delete does about it. Proven through the compiled CLI in
    // `crates/checkpoint-cli/tests/ws_reclaim_safety.rs` and
    // `ws_reclaim_mounts.rs` (see WS_PAUSE_POINTS).
    "ws-reclaim:deleting-recorded-before-delete",
    // Everything but the root `.git` has been deleted; the history is about
    // to be looked at one last time and `.git` has not been touched.
    "ws-reclaim:contents-deleted-git-standing",
    "ws-reclaim:intent-recorded-before-rename",
    // `ws new --recycle`: the tree is proven and staged; the last checks and
    // the clearing are next. Proven through the compiled CLI in
    // `crates/checkpoint-cli/tests/ws_recycle.rs` (see WS_RECYCLE_PAUSE_POINTS).
    "ws-recycle:staged-before-last-checks",
    // ws restore: the intent is recorded (and the restore lock held) and
    // nothing is staged; the verified tree is staged and about to be renamed
    // into place. Proven through the compiled CLI in
    // `crates/checkpoint-cli/tests/ws_restore.rs` (see WS_RESTORE_PAUSE_POINTS).
    "ws-restore:intent-recorded-before-staging",
    "ws-restore:staged-before-rename",
    // restore-files: a path has been resolved for unlinking and the unlink
    // has not happened. A harness that makes a mount appear here proves the
    // unlink does not follow the path into it (see RESTORE_PAUSE_POINTS).
    "restore:resolved-before-unlink",
    // restore: a file the restore is about to delete or replace has been moved
    // aside, read, and found to be exactly what the rescue holds; nothing
    // has been removed. The name is vacant. A harness that writes the name
    // here proves a program arriving after the last look loses nothing:
    // what it creates is left alone (docs/HAZARDS.md S2-2).
    "restore:verified-before-removal",
    // A command that saves a tree or moves a head holds the restore guard
    // SHARED and has not yet read the restore record. A harness that starts a
    // restore here proves the restore is refused (the guard is held), so the
    // record read next cannot be one that appears between the two steps
    // (docs/HAZARDS.md R8).
    "restore:guard-held-before-record-read",
    // restore: the exclusive restore guard is held and the executor has not
    // yet read the record for admission. A harness that swaps `restore/`
    // here proves admission reads the record through the held directory,
    // not by path (docs/HAZARDS.md R19).
    "restore:guard-held-before-admission",
    // restore: the rescue is made and the intent is not yet recorded. A
    // harness that opens a file here proves the second preflight refuses
    // with nothing changed and no interrupted restore on record.
    "restore:rescued-before-intent",
    // restore: a `--continue` or `--abort` has written everything and has not
    // yet looked at the tree again. A harness that changes a file here proves
    // the record is kept (not released) when the tree no longer agrees.
    "restore:written-before-verify",
    // The Windows backend's two handle-relative operations that used to derive
    // a path from a handle (PR #3 review, F4): a rename has built its request
    // and not issued it; a directory listing has opened its cursor and not
    // read. A harness that swaps the directory's path for a junction here
    // proves the operation still acts on the held handle (see
    // FS_BACKEND_PAUSE_POINTS).
    "fs:rename-prepared-before-call",
    "fs:enumerate-opened-before-read",
    // `ckpt materialize`: the new tree is complete (and synced) in its
    // staging container and not yet renamed into place. A harness that
    // swaps the parent or plants the target here proves the rename never
    // replaces anything and the tree is never placed where the path no
    // longer leads (see FRESH_TREE_PAUSE_POINTS).
    "fresh-tree:staged-before-place",
    // `ws verify`: the index is listed and every eligible file was seen as a
    // regular file; nothing is hashed yet. A harness that swaps a directory
    // for a link to a clean copy here, and back before the sync, proves the
    // bytes hashed are bound to the file synced.
    "ws-verify:listed-before-hash",
    // `ws verify`: every file is hashed and found equal to git's index, and
    // nothing has been synced or recorded. A harness that rewrites a file
    // here proves the run records nothing for bytes it did not check (see
    // WS_VERIFY_PAUSE_POINTS).
    "ws-verify:hashed-before-sync",
    // `ws verify`: every checked file is synced, no directory yet. A harness
    // that puts a fifo in place of a directory here proves the directory
    // sync does not block on it.
    "ws-verify:files-synced-before-dirs",
    // `ws verify`: everything is synced, nothing recorded yet; the last look
    // at the files, directories and index comes next.
    "ws-verify:synced-before-recheck",
];

/// The `ws verify` slice of [`PAUSE_POINTS`], proven through the compiled
/// CLI in `crates/checkpoint-cli/tests/ws_verify.rs`.
pub const WS_VERIFY_PAUSE_POINTS: &[&str] = &[
    "ws-verify:listed-before-hash",
    "ws-verify:hashed-before-sync",
    "ws-verify:files-synced-before-dirs",
    "ws-verify:synced-before-recheck",
];

/// The fresh-tree (`ckpt materialize`) slice of [`PAUSE_POINTS`], proven
/// through the compiled CLI in `crates/checkpoint-cli/tests/materialize.rs`.
pub const FRESH_TREE_PAUSE_POINTS: &[&str] = &["fresh-tree:staged-before-place"];

/// The `restore-files` pause-seam slice of [`PAUSE_POINTS`], proven through
/// the compiled CLI in `crates/checkpoint-cli/tests/ws_reclaim_mounts.rs`.
pub const RESTORE_PAUSE_POINTS: &[&str] = &[
    "restore:resolved-before-unlink",
    "restore:verified-before-removal",
    "restore:guard-held-before-record-read",
    "restore:guard-held-before-admission",
    "restore:rescued-before-intent",
    "restore:written-before-verify",
];

/// The native APFS restore slice, engaged by the staged rename test in
/// `crates/checkpoint-reconcile/tests/macos_restore_names.rs`.
pub const APFS_RESTORE_PAUSE_POINTS: &[&str] = &["fs:staged-before-replace"];

/// The Windows filesystem backend's slice of [`PAUSE_POINTS`], proven by two
/// real processes in `crates/checkpoint-fs/tests/windows_leg.rs`.
pub const FS_BACKEND_PAUSE_POINTS: &[&str] = &[
    "fs:rename-prepared-before-call",
    "fs:enumerate-opened-before-read",
];

/// The `ws reclaim` pause-seam slice of [`PAUSE_POINTS`]: the window between
/// the last verification and the first removal, proven through the compiled
/// CLI.
pub const WS_PAUSE_POINTS: &[&str] = &[
    "ws-reclaim:deleting-recorded-before-delete",
    "ws-reclaim:contents-deleted-git-standing",
    // The rescue is verified and the intent recorded; the tree has not been
    // moved. A harness that interrupts a restore into the workspace here
    // proves the reclaim looks at the restore record again before it
    // renames the tree (docs/HAZARDS.md R13).
    "ws-reclaim:intent-recorded-before-rename",
];

/// The `ws new --recycle` pause-seam slice of [`PAUSE_POINTS`]: a file
/// written into the tree after its proof, met right before the first
/// removal, is kept and stops the run.
pub const WS_RECYCLE_PAUSE_POINTS: &[&str] = &["ws-recycle:staged-before-last-checks"];

/// The `ws restore` pause-seam slice of [`PAUSE_POINTS`]: a second restore,
/// a reclaim, and a target that appears, each met while a restore holds one
/// of these windows, proven through the compiled CLI.
pub const WS_RESTORE_PAUSE_POINTS: &[&str] = &[
    "ws-restore:intent-recorded-before-staging",
    "ws-restore:staged-before-rename",
];

/// The CAS repair's pause-seam slice of [`PAUSE_POINTS`], proven through the
/// store engine (`crates/checkpoint-store/tests/cas_repair.rs`).
pub const CAS_PAUSE_POINTS: &[&str] = &["cas:quarantined-before-republish"];

/// The lock-takeover slice of [`PAUSE_POINTS`], proven in
/// `crates/checkpoint-store/tests/lock_takeover.rs`.
pub const LOCK_TAKEOVER_PAUSE_POINTS: &[&str] = &[
    "fs:removal-identity-checked-before-rename",
    "fs:removal-renamed-before-verify",
];

/// The save path's pause-seam slice of [`PAUSE_POINTS`]: the unlocked window
/// between capture and the store lock, proven through the compiled CLI.
pub const SAVE_PAUSE_POINTS: &[&str] = &[
    "save:captured-before-lock",
    "save:walked-before-read",
    "store:lock-held-before-work",
];

/// The materializer's pause-seam slice of [`PAUSE_POINTS`]: deterministic
/// parent/child proofs run against the scratch consumer in exactly one
/// suite (`crates/checkpoint-reconcile/tests/pause_seams_materialize.rs`),
/// which asserts its EXECUTED set equals this slice — the same law
/// [`RESTORE_CRASH_POINTS`] enforces for the crash register.
pub const MATERIALIZE_PAUSE_POINTS: &[&str] = &[
    "materialize:before-file-publish",
    "materialize:pre-link-publish",
    "materialize:pre-mode-set",
];

/// Load's plan-to-confirm race seam, proven through the compiled CLI.
pub const LOAD_PAUSE_POINTS: &[&str] = &["load:planned-before-confirm"];

/// Take's plan-to-confirm race seam, proven through the compiled CLI.
pub const TAKE_PAUSE_POINTS: &[&str] = &["take:planned-before-confirm"];

/// Diff's post-observation read-only authority seam, proven through the CLI.
pub const DIFF_PAUSE_POINTS: &[&str] = &["diff:tree-observed-before-compare"];

/// GC's retained-authority race seams, proven through the store engine.
pub const GC_PAUSE_POINTS: &[&str] = &[
    "gc:authority-opened-before-lock",
    "gc:lock-bound-before-mark",
    "gc:authority-opened-before-mark",
    "gc:marked-before-plan",
    "gc:planned-before-receipts",
    "gc:transition-staged-before-unlink",
    "gc:transition-validated-before-restore",
    "gc:recovery-preflight-complete-before-publish",
    "gc:recovery-target-published",
];

/// Wait at point `name`, if this process is armed here, until the release
/// file appears. Unknown names are a HARD ERROR even when unarmed — a
/// misspelled point would silently never pause and the harness would report
/// an interleaving it never had.
pub fn pause_point(name: &str) {
    if !PAUSE_POINTS.contains(&name) {
        panic!("unknown pause point: {name}");
    }
    // An UNARMED process runs untouched — an env value nobody consults is
    // inert (an ordinary process may carry one its environment restored).
    if std::env::var("CHECKPOINT_ALLOW_PAUSE_POINTS").as_deref() != Ok("1") {
        return;
    }
    let Ok(target) = std::env::var("CHECKPOINT_PAUSE_AT") else {
        return;
    };
    // LIST MODE: `a,b` pauses at each named point in turn. Each point has
    // its own rendezvous, `<SIGNAL>.<point>` and `<RELEASE>.<point>`, so a
    // harness can hold one process in two windows of one operation. A
    // single name keeps the plain `<SIGNAL>` / `<RELEASE>` paths.
    let targets: Vec<&str> = target.split(',').collect();
    let list_mode = targets.len() > 1;
    // But an ARMED process has declared an interleaving it wants named; a
    // misspelled target would silently never pause anywhere, and the harness
    // would report an interleaving it never had. Refuse loudly.
    for each in &targets {
        if !PAUSE_POINTS.contains(each) {
            panic!("unknown pause point: {each}");
        }
    }
    if !targets.contains(&name) {
        return;
    }
    let Ok(release) = std::env::var("CHECKPOINT_PAUSE_RELEASE") else {
        panic!("pause point {name} is armed but CHECKPOINT_PAUSE_RELEASE is unset; refusing to block with no way to be released");
    };
    // ANNOUNCE THAT WE ARE HERE, BEFORE WAITING — the half-rendezvous law:
    // without this, the harness wins the race against the
    // subject's arrival and tests an interleaving that never happened. A
    // failed announce must be LOUD: a seam
    // that silently skips it hands back a result the test believes was
    // produced under its interleaving.
    let release = if list_mode {
        format!("{release}.{name}")
    } else {
        release
    };
    if let Ok(signal) = std::env::var("CHECKPOINT_PAUSE_SIGNAL") {
        let signal = if list_mode {
            format!("{signal}.{name}")
        } else {
            signal
        };
        std::fs::write(
            &signal,
            format!("{{\"event\":\"pause-point-engaged\",\"point\":\"{name}\"}}\n"),
        )
        .unwrap_or_else(|err| {
            panic!("pause point {name}: cannot write engagement signal {signal}: {err}")
        });
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !std::path::Path::new(&release).exists() {
        if std::time::Instant::now() >= deadline {
            panic!("pause point {name} waited 30000ms for {release} and was never released");
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Fire point `name`: end the process at this exact boundary when armed, by
/// `abort()` or by the death installed with [`set_crash_death`]. In
/// production (not armed) this is a no-op.
pub fn crash_point(name: &str) {
    if !CRASH_POINTS.contains(&name) {
        panic!("unknown crash point: {name}");
    }
    crash_at_registered_point(name);
}

fn crash_at_registered_point(name: &str) {
    if std::env::var("CHECKPOINT_ALLOW_CRASH_POINTS").as_deref() != Ok("1") {
        return;
    }
    let Ok(target) = std::env::var("CHECKPOINT_CRASH_AT") else {
        return;
    };
    if target != name {
        return;
    }
    // Synchronous unbuffered announce before death.
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "CRASH-POINT {name}");
    let _ = out.flush();
    ARMING_CHECKED.store(true, Ordering::SeqCst);
    if let Some(death) = CRASH_DEATH.get() {
        death();
    }
    std::process::abort();
}
