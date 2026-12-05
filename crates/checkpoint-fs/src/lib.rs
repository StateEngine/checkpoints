//! checkpoint-fs — rooted filesystem authority.
//!
//! Built against `docs/FS-THREAT-MODEL.md`. Ordinary code
//! in this workspace is unsafe-free (§6 U1); where direct OS integration
//! genuinely requires unsafe (U2/U3 — the Windows backend is the expected
//! case), it is isolated in ONE platform module. The enforceable shape of
//! that rule: this crate is `#![deny(unsafe_code)]` everywhere, with a
//! single `#[allow(unsafe_code)]` scoped to `backend::windows_impl` and
//! documented there. `deny` + a targeted module `allow` is used because a
//! crate-level `forbid` cannot be scoped — on Linux (where the module is
//! cfg'd out) the effective rule is still "no unsafe anywhere".
//!
//! What this crate guarantees (the tests under `tests/` are the evidence;
//! see `docs/FS-THREAT-MODEL.md`):
//!
//! - [`RootedDir`]: one opened directory is the authority; all operations
//!   are component-by-component relative to opened handles (C2/R1), with
//!   no-follow on every component (C3), type checks on the handle (C4),
//!   path validation before any syscall (C5), absent-as-an-answer error
//!   normalization (C8), and atomic destination-local publication with
//!   file-fsync + rename + dir-fsync (C7/R5). Link and mode effects
//!   ([`RootedDir::create_symlink`], [`RootedDir::chmod`]) follow the same
//!   no-follow discipline end to end.
//! - [`ByteBudget`]: role-specific streaming budgets (§8); reads stream and
//!   refuse oversized input from the handle's measured size before reading.
//! - The containment core exists behind [`backend::DirHandle`] per platform:
//!   std-only via `/proc/self/fd` (Linux, zero unsafe), cap-std as the
//!   evaluated comparison backend (Linux-only), and `windows-sys`
//!   handle-relative `NtCreateFile` opens (Windows; the U2 unsafe module).
#![deny(unsafe_code)]

pub mod account;
pub mod apfs;
pub mod backend;
pub mod budget;
pub mod error;
pub mod lockfile;
pub mod mounts;
pub mod ntfs;
pub mod path;
pub mod process;
pub mod rooted;

#[cfg(unix)]
pub use backend::open_directory_nofollow;
pub use backend::{
    file_id, open_regular_nofollow, DirEntryInfo, EntryKind, EntryMeta, FileId, HandleIdentity,
    NameSemantics, ReplaceProbe, SharingConflict, SpecialKind, StatFacts,
};
pub use budget::ByteBudget;
pub use path::{
    lexical_resolve, relative_posix_prefix, validate_child_name, validate_rel_path,
    MAX_PATH_COMPONENTS,
};
pub use rooted::{
    ContentExpectation, Existing, ExistingGuard, FileObservation, FreshDir, FreshTree, LockOpen,
    PublishOptions, PublishOutcome, RemovalWitness, RootedDir, StagedPublication, StagedRemoval,
    StreamOutcome, SymlinkOutcome, WriteStagingCheck, WriteStagingPhase, MODE_MASK,
};

/// Whether this platform's production backend ([`PlatformRootedDir`]) makes
/// a whole filesystem durable in one call ([`RootedDir::sync_filesystem`],
/// `syncfs` on Linux). Where it does not, a writer that must be durable
/// before it says so (a restore recording `complete`) syncs every file it
/// writes before the rename that publishes it (`FlushFileBuffers` on
/// Windows) and every directory it wrote into.
pub const FILESYSTEM_SYNC_AVAILABLE: bool = cfg!(target_os = "linux");

/// Whether an unprivileged process can mount a filesystem over a directory
/// it owns (macOS: `hdiutil attach -mountpoint`, any disk image or FUSE
/// volume). Where it can, a mount may appear inside a tree (or a store)
/// between a walk's listing and its reads or writes, so EVERY rooted
/// authority there refuses to cross a mount in every open
/// ([`RootedDir::refuse_mount_crossing`] is on from [`RootedDir::open`], and
/// child roots inherit it). On
/// Linux minting a mount needs privilege the threat model does not grant
/// (docs/FS-THREAT-MODEL.md), and Windows mount points are reparse points
/// the backend never enters.
pub const UNPRIVILEGED_MOUNTS: bool = cfg!(target_os = "macos");

/// [`NameSemantics`] of the directory at `path`: this platform's, plus what
/// the filesystem holding it says. A directory that cannot be opened is
/// judged by the strictest rules (fail closed).
pub fn name_semantics_at(path: &std::path::Path) -> NameSemantics {
    match PlatformRootedDir::open(path) {
        Ok(root) => root.name_semantics().or(NameSemantics::PLATFORM),
        Err(_) => NameSemantics::STRICTEST,
    }
}

/// The descriptor backend (rustix `*at` syscalls, no unsafe): the
/// production backend on Linux and macOS. On macOS the CLI runs only the
/// verbs its safety case covers so far (`checkpoint-cli`'s `platform_scope`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub type StdRootedDir = RootedDir<backend::std_impl::StdDir>;

/// The cap-std backend (a Linux-only comparison backend, not used in production).
#[cfg(target_os = "linux")]
pub type CapRootedDir = RootedDir<backend::cap_impl::CapDir>;

/// The Windows process probe (`OpenProcess` / `GetProcessTimes`), for the
/// store lock's liveness check; it lives in the one scoped-unsafe module.
#[cfg(windows)]
pub use backend::windows_impl::{process_probe as windows_process_probe, ProcessProbe};

/// The Windows handle-relative backend (`windows-sys`; the U2 unsafe module).
#[cfg(windows)]
pub type WinRootedDir = RootedDir<backend::windows_impl::WinDir>;

/// THE SELECTED PRODUCTION ROOT for this platform: every downstream crate holds THIS alias, so the workspace
/// compiles on all three OS targets while runtime authority stays platform-
/// honest.
///
/// - linux and macOS: the descriptor (`openat`) backend ([`StdRootedDir`])
/// - windows: the Win32 no-reparse handle backend (`WinRootedDir`)
/// - any other unix: the fail-closed fallback — compiles everywhere,
///   refuses every operation at runtime with `fs/platform-unavailable`
///   until a certified backend lands (which needs evidence, never an assumption).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub type PlatformRootedDir = StdRootedDir;
#[cfg(windows)]
pub type PlatformRootedDir = WinRootedDir;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub type PlatformRootedDir = RootedDir<backend::unavailable_impl::UnavailableDir>;

/// The selected inner `DirHandle` backend type (for generic authorities
/// parameterized on the backend itself rather than the rooted wrapper).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub type PlatformDir = backend::std_impl::StdDir;
#[cfg(windows)]
pub type PlatformDir = backend::windows_impl::WinDir;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub type PlatformDir = backend::unavailable_impl::UnavailableDir;

/// Ask the kernel to start writing `file`'s dirty pages back now, without
/// waiting (`posix_fadvise(DONTNEED)`, which on Linux begins writeback of
/// the range); a later `sync_data` then waits for less. Best effort: an
/// error, or a platform without it, changes nothing but speed.
pub fn start_writeback(file: &std::fs::File) {
    #[cfg(target_os = "linux")]
    {
        let _ = rustix::fs::fadvise(file, 0, None, rustix::fs::Advice::DontNeed);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file;
}
