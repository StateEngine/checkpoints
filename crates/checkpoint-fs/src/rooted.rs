//! `RootedDir` — the public root-handle abstraction (FS-THREAT-MODEL §3).
//!
//! One opened directory is the authority. Every operation takes a relative
//! path string, validates it (C5, via [`crate::path::validate_rel_path`]),
//! and resolves it component-by-component through opened handles (C2/R1) —
//! no absolute path is ever re-resolved after [`RootedDir::open`]. Absence
//! (ENOENT) is an answer (`Ok(None)`), not an error (C8/R3); everything else
//! is a typed [`CheckpointError`].

use std::io;
use std::path::{Path, PathBuf};

use checkpoint_format::CheckpointError;

use crate::backend::{DirHandle, EntryKind, HandleIdentity};
use crate::budget::ByteBudget;
use crate::error::{io as io_err, type_mismatch};

/// A live, unforgeable witness for one regular file selected for removal.
///
/// The opened handle stays alive from observation through deletion. Its
/// private strong platform identity is compared with the handle atomically
/// moved into the durable removal-transition namespace.
pub struct RemovalWitness {
    file: std::fs::File,
    identity: crate::backend::PublicationIdentity,
    len: u64,
    modified_ms: f64,
}

/// What an inventory saw of one regular file, WITHOUT keeping it open: the
/// file's strong identity, length and modification time. A sweep over tens
/// of thousands of loose files cannot hold one descriptor each, so the
/// inventory records this and [`RootedDir::witness_observed`] turns it back
/// into a live [`RemovalWitness`] one file at a time, refusing if the name
/// now denotes anything but the file that was observed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FileObservation {
    identity: crate::backend::PublicationIdentity,
    len: u64,
    modified_ms: f64,
}

/// Opaque handle authority for one verified removal transition.
///
/// Only [`RootedDir::stage_witnessed_removal`] can construct it. Finishing
/// consumes bytes through this retained handle, never through a pathname.
#[derive(Debug)]
pub struct StagedRemoval {
    file: std::fs::File,
    identity: crate::backend::PublicationIdentity,
}

impl RemovalWitness {
    /// Read bytes from the retained witnessed inode under a caller budget.
    pub fn read_bounded(&self, limit: u64) -> Result<Vec<u8>, checkpoint_format::CheckpointError> {
        use std::io::{Read, Seek};
        if self.len > limit {
            return Err(crate::error::budget_exceeded(
                "<witness>",
                "witness",
                self.len,
                limit,
            ));
        }
        let mut file = self
            .file
            .try_clone()
            .map_err(|error| crate::error::io(error, "clone witnessed file", "<witness>"))?;
        file.seek(std::io::SeekFrom::Start(0))
            .map_err(|error| crate::error::io(error, "seek witnessed file", "<witness>"))?;
        let mut bytes = Vec::with_capacity(self.len as usize);
        file.take(limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| crate::error::io(error, "read witnessed file", "<witness>"))?;
        if bytes.len() as u64 > limit {
            return Err(crate::error::budget_exceeded(
                "<witness>",
                "witness",
                bytes.len() as u64,
                limit,
            ));
        }
        Ok(bytes)
    }
    /// A fresh duplicate of the retained handle, rewound to offset 0, for
    /// STREAMING the witnessed inode's bytes (hashing a file too large to
    /// buffer through [`Self::read_bounded`]). It is the same open file
    /// description lineage as the witness, never a re-resolved pathname.
    pub fn reader(&self) -> Result<std::fs::File, checkpoint_format::CheckpointError> {
        use std::io::Seek;
        let mut file = self
            .file
            .try_clone()
            .map_err(|error| crate::error::io(error, "clone witnessed file", "<witness>"))?;
        file.seek(std::io::SeekFrom::Start(0))
            .map_err(|error| crate::error::io(error, "seek witnessed file", "<witness>"))?;
        Ok(file)
    }

    /// What this witness saw, as a descriptor-free record (see
    /// [`FileObservation`]).
    pub fn observation(&self) -> FileObservation {
        FileObservation {
            identity: self.identity,
            len: self.len,
            modified_ms: self.modified_ms,
        }
    }

    /// Size measured from the retained file handle.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the witnessed file is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Modification time in milliseconds since the Unix epoch.
    pub fn modified_ms(&self) -> f64 {
        self.modified_ms
    }
}

/// Streaming read chunk: 64 KiB, the only allocation a streaming read ever
/// makes regardless of file size or budget (R4/B5).
const STREAM_CHUNK: usize = 64 * 1024;

/// The mode mask applied to every chmod through this crate: `0o7777`.
/// Masking happens HERE,
/// inside the fs layer, so no caller can set bits outside the checkpoint
/// mode vocabulary through [`RootedDir::chmod`] or
/// [`RootedDir::durable_write_with_mode`].
pub const MODE_MASK: u32 = 0o7777;

/// The result of a [`RootedDir::create_symlink`]: whether the link was
/// freshly created or replaced an existing entry (the unlink-for-replace
/// discipline).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymlinkOutcome {
    /// No entry existed at the path; the link was created.
    Created,
    /// An existing file or symlink was unlinked AS THE THING IT WAS (a link
    /// unlinked as a link, never followed) and the link was created.
    Replaced { replaced: EntryKind },
}

/// What stands at a name at the moment a destructive step (an unlink, or the
/// rename that replaces it) is about to act on it, as seen through ONE open
/// handle where a handle can exist. The step's caller compares it with what it
/// witnessed earlier (see [`RootedDir::remove_entry_no_xdev_guarded`] and
/// [`RootedDir::durable_write_replacing`]) and refuses, with the entry
/// untouched, when it is not that.
#[derive(Debug)]
pub enum Existing<'a> {
    /// Nothing is there.
    Absent,
    /// A regular file, opened no-follow. The handle stays open through the
    /// step that follows, so the step and the look are of the same file where
    /// the platform can do that (Windows: the removal is of this handle).
    File(&'a std::fs::File),
    /// A symbolic link (never opened, never followed), with its target as
    /// read at that name (`None` if the platform cannot read it).
    Link(Option<&'a str>),
    /// A directory.
    Directory,
    /// A special file.
    Other,
}

/// The check run on an [`Existing`] immediately before the entry is removed or
/// replaced. An `Err` stops the step before it touches the entry.
pub type ExistingGuard<'g> = &'g dyn Fn(Existing<'_>) -> Result<(), CheckpointError>;

/// The two observations of a staged write's held destination directory.
#[derive(Clone, Copy)]
pub enum WriteStagingPhase {
    Created,
    BeforeReplace,
}

/// Check the held parent and the temporary spelling before any displacement.
pub type WriteStagingCheck<'a, D> =
    &'a mut dyn FnMut(&D, &str, WriteStagingPhase) -> Result<(), CheckpointError>;

/// An entry held open for a [`ExistingGuard`] and the step after it.
pub(crate) enum Held {
    Absent,
    File(std::fs::File),
    /// A link, with its target if it could be read and, where the platform
    /// can open the link ITSELF (Windows), the handle it was judged by: the
    /// removal then acts on that handle and not on whatever the name denotes
    /// by then.
    Link(Option<String>, Option<std::fs::File>),
    Directory,
    /// A special file, with the same handle where there is one.
    Other(Option<std::fs::File>),
}

impl Held {
    pub(crate) fn as_existing(&self) -> Existing<'_> {
        match self {
            Held::Absent => Existing::Absent,
            Held::File(file) => Existing::File(file),
            Held::Link(target, _) => Existing::Link(target.as_deref()),
            Held::Directory => Existing::Directory,
            Held::Other(_) => Existing::Other,
        }
    }
}

/// Look at the entry `name` of `dir` without following it, holding it open if
/// it is a regular file (`for_removal`: with the access the backend needs to
/// remove that very handle).
pub(crate) fn hold_existing<D: DirHandle>(
    dir: &D,
    name: &std::ffi::OsStr,
    for_removal: bool,
    rel: &str,
) -> Result<Held, CheckpointError> {
    let meta = match dir.symlink_metadata(name) {
        Ok(meta) => meta,
        Err(e) if is_absent(&e) => return Ok(Held::Absent),
        Err(e) => return Err(io_err(e, "inspect", rel)),
    };
    Ok(match meta.kind {
        EntryKind::File => {
            let opened = if for_removal {
                dir.open_file_for_removal(name)
            } else {
                dir.open_file(name)
            };
            match opened {
                Ok(file) => match file.metadata() {
                    Ok(stat) if stat.is_file() => Held::File(file),
                    Ok(_) => Held::Other(None),
                    Err(e) => return Err(io_err(e, "fstat", rel)),
                },
                // Gone, or swapped for a link, between the look and the open.
                Err(e) if is_absent(&e) => Held::Absent,
                Err(e) if nofollow_refused(&e) => {
                    hold_entry_itself(dir, name, for_removal, rel, true)?
                }
                Err(e) if held_by_a_sharing_violation(&e) => return Err(held_open(dir, name, rel)),
                Err(e) => return Err(io_err(e, "open for the check", rel)),
            }
        }
        EntryKind::Dir => Held::Directory,
        EntryKind::Symlink => hold_entry_itself(dir, name, for_removal, rel, true)?,
        EntryKind::Other | EntryKind::Unknown => {
            hold_entry_itself(dir, name, for_removal, rel, false)?
        }
    })
}

/// A link or a special file. Where the platform can open the entry itself
/// (`for_removal`, Windows), it is opened, judged by what the HANDLE is, and
/// kept for the removal; a name that was swapped for a regular file since the
/// first look is refused rather than removed (the removal would act on a file
/// nobody looked at). Elsewhere (or when only a look is wanted) the entry is
/// described by name, as before: Linux moves the name aside first.
fn hold_entry_itself<D: DirHandle>(
    dir: &D,
    name: &std::ffi::OsStr,
    for_removal: bool,
    rel: &str,
    as_link: bool,
) -> Result<Held, CheckpointError> {
    let by_name = |handle: Option<std::fs::File>| {
        if as_link {
            Held::Link(link_target(dir, name), handle)
        } else {
            Held::Other(handle)
        }
    };
    if !for_removal {
        return Ok(by_name(None));
    }
    let file = match dir.open_entry_for_removal(name) {
        Ok(file) => file,
        Err(e) if is_absent(&e) => return Ok(Held::Absent),
        Err(e) if e.kind() == io::ErrorKind::Unsupported => return Ok(by_name(None)),
        Err(e) => return Err(io_err(e, "open the entry itself for the check", rel)),
    };
    match handle_kind(&file) {
        Ok(HandleKind::Reparse) => Ok(Held::Link(link_target(dir, name), Some(file))),
        Ok(HandleKind::Special) => Ok(Held::Other(Some(file))),
        Ok(HandleKind::Directory) => Ok(Held::Directory),
        Ok(HandleKind::Regular) => Err(checkpoint_format::error::refusal(
            "fs/file-identity-changed",
            format!(
                "refusing to remove {rel:?}: it was a link or special file a moment ago and is a \
                 regular file now, which nobody has looked at. Nothing was removed; run the \
                 command again"
            ),
            checkpoint_format::JsonObject::from([(
                "path",
                checkpoint_format::JsonValue::from(rel),
            )]),
        )),
        Err(e) => Err(io_err(e, "fstat", rel)),
    }
}

/// What an entry opened by [`DirHandle::open_entry_for_removal`] is.
enum HandleKind {
    /// A symbolic link, junction or other reparse point.
    Reparse,
    Directory,
    Regular,
    Special,
}

#[cfg(windows)]
fn handle_kind(file: &std::fs::File) -> io::Result<HandleKind> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let stat = file.metadata()?;
    Ok(
        if stat.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            HandleKind::Reparse
        } else if stat.is_dir() {
            HandleKind::Directory
        } else if stat.is_file() {
            HandleKind::Regular
        } else {
            HandleKind::Special
        },
    )
}

#[cfg(not(windows))]
fn handle_kind(file: &std::fs::File) -> io::Result<HandleKind> {
    let stat = file.metadata()?;
    Ok(if stat.file_type().is_symlink() {
        HandleKind::Reparse
    } else if stat.is_dir() {
        HandleKind::Directory
    } else if stat.is_file() {
        HandleKind::Regular
    } else {
        HandleKind::Special
    })
}

/// Windows: the open was refused because another handle is open on the file
/// in a way the open does not allow (`ERROR_SHARING_VIOLATION`).
fn held_by_a_sharing_violation(e: &io::Error) -> bool {
    cfg!(windows) && e.raw_os_error() == Some(32)
}

/// `fs/held-open`: a program has the file open in a way that stops ckpt from
/// looking at it for removal, so it was not looked at, removed or replaced.
/// The system is asked afterwards which kind of open it is, so that the
/// message says whether a program can WRITE to the file (removing it would
/// lose what that program writes next) or merely does not allow it to be
/// replaced (nothing would be lost; it cannot be done while that is open).
fn held_open<D: DirHandle>(dir: &D, name: &std::ffi::OsStr, rel: &str) -> CheckpointError {
    use crate::backend::SharingConflict;
    let conflict = dir
        .sharing_conflict(name)
        .unwrap_or(SharingConflict::Unknown);
    let (why, what) = match conflict {
        SharingConflict::Writer => (
            "writer",
            "is open in a running program that can write to it (replacing or removing it \
             would lose what that program writes next)",
        ),
        SharingConflict::NoDelete => (
            "no-delete",
            "is open in a running program that does not allow it to be replaced or removed \
             (that program is not writing to it, but Windows will not let it be replaced \
             while it is open)",
        ),
        SharingConflict::Both => (
            "writer-and-no-delete",
            "is open in a running program that can write to it and in one that does not \
             allow it to be replaced",
        ),
        SharingConflict::Unknown => (
            "unknown",
            "is open in a running program that can write to it or does not allow it to be \
             replaced (it could not be found out which)",
        ),
    };
    checkpoint_format::error::refusal(
        "fs/held-open",
        format!(
            "{rel:?} {what}, so ckpt could not look at it and left it exactly as it is. Close the \
             program that has it open and run the command again"
        ),
        checkpoint_format::JsonObject::from([
            ("path", checkpoint_format::JsonValue::from(rel)),
            ("why", checkpoint_format::JsonValue::from(why)),
        ]),
    )
}

/// The target of the link at `name`, verbatim and slash-normalised, if it can
/// be read.
fn link_target<D: DirHandle>(dir: &D, name: &std::ffi::OsStr) -> Option<String> {
    dir.read_link(name)
        .ok()
        .map(|target| posix_slashed(&target))
}

/// The result of a streaming read: how many bytes were actually streamed
/// (the length actually hashed/read is what callers record — the governing
/// doc's "record the length actually hashed", §"Stable capture").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamOutcome {
    pub bytes: u64,
}

/// The result of a durable publication: whether the parent-directory fsync
/// actually ran (R5 — `false` is the honest win32 answer; always `true` on
/// this platform when fsync was requested).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishOutcome {
    pub dir_synced: bool,
}

/// A caller-supplied content expectation for a publication: when carried on [`PublishOptions`], the
/// post-promote verification streams the published bytes THROUGH THE
/// NO-FOLLOW OPENED DESTINATION HANDLE under `budget` and refuses the
/// receipt (`fs/promote-unverified`, reason `"content"`) unless the
/// stream-hash equals `sha256_hex` (case-insensitive hex compare). A budget
/// breach refuses typed `fs/budget-exceeded` BEFORE reading past the limit
/// (the fstat size pre-check keeps a sparse oversized file from ever being
/// read). Production callers (checkpoint-store) supply the CAS digest they
/// intend to publish; `None` skips the leg.
#[derive(Debug, Clone, Copy)]
pub struct ContentExpectation<'r> {
    pub sha256_hex: &'r str,
    pub budget: ByteBudget,
}

/// The `fsync` option: `true` = atomicity + durability
/// (the store default), `false` = atomicity only (restore content writes,
/// `CONTENT_WRITE_FSYNC = false`).
///
/// The struct carries an OPTIONAL boundary observer (`on_boundary`):
/// when set, it is invoked
/// synchronously with a boundary name at each authority-carrying step of
/// [`RootedDir::stage_publication`](RootedDir::stage_publication) /
/// [`StagedPublication::promote`] — exactly the five declared seam names:
/// `save:staging-created`, `save:staged-synced`, `save:parent-created`,
/// `save:promoted`, `save:dest-synced`. checkpoint-fs stays POLICY-FREE: it
/// never reads environment or decides what firing means; it only calls the
/// hook, synchronously, immediately after the named effect completes and
/// before anything further happens. Production passes `None` (the
/// `DURABLE`/`ATOMIC_ONLY` consts). The lifetime exists so the observer can
/// be a borrowed closure; every pre-existing use (`PublishOptions::DURABLE`)
/// continues to compile unchanged.
///
/// A second OPTIONAL field, `on_pre_promote`, is the TEST-ONLY fault/race
/// injection point for the post-promote verification guard: it
/// fires synchronously AFTER the destination
/// parent has been acquired and identity-witnessed (`save:parent-created`)
/// and BEFORE the promotion rename — exactly the window the verification
/// exists to defend, and a window no boundary observer covers. Production
/// never sets it (both consts carry `None`, and nothing else in this
/// workspace constructs `PublishOptions` literally); like `on_boundary`,
/// checkpoint-fs stays POLICY-FREE — it only calls the hook and never reads
/// environment or interprets what the hook did.
///
/// A third OPTIONAL field, `expected_content`, carries the
/// [`ContentExpectation`] for the post-promote CONTENT leg:
/// `Some` makes [`StagedPublication::promote`] prove the published bytes
/// hash to the expected digest under the caller's role budget before any
/// receipt is issued. Production passes `None` where no expectation exists
/// and `Some` where the layer owns the intended digest.
#[derive(Clone, Copy)]
pub struct PublishOptions<'r> {
    pub fsync: bool,
    pub on_boundary: Option<&'r (dyn Fn(&str) + Send + Sync)>,
    /// Test-only race-injection hook between destination acquisition and
    /// the rename. Production: always `None`.
    pub on_pre_promote: Option<&'r (dyn Fn() + Send + Sync)>,
    /// Content-leg expectation for the post-promote verification
    /// (see [`ContentExpectation`]). Production: `None`, or `Some` with the
    /// layer's own intended digest.
    pub expected_content: Option<ContentExpectation<'r>>,
}

impl PublishOptions<'static> {
    pub const DURABLE: PublishOptions<'static> = PublishOptions {
        fsync: true,
        on_boundary: None,
        on_pre_promote: None,
        expected_content: None,
    };
    pub const ATOMIC_ONLY: PublishOptions<'static> = PublishOptions {
        fsync: false,
        on_boundary: None,
        on_pre_promote: None,
        expected_content: None,
    };
}

impl PublishOptions<'_> {
    /// Announce one publication boundary through the optional observer
    /// (synchronous, before any later effect; a missing observer is the
    /// production no-op).
    fn announce(&self, boundary: &str) {
        if let Some(on_boundary) = self.on_boundary {
            on_boundary(boundary);
        }
    }
}

/// A publication staged under the authority's tmp/ tree and not yet
/// promoted — the in-flight state of
/// [`RootedDir::stage_publication`](RootedDir::stage_publication).
///
/// The staged file is held by TWO handles, both pinned at creation:
/// the staging file's own fd (written + fsynced before this type exists)
/// and the tmp directory handle the staging NAME lives in. Every further
/// effect — promotion rename, failure sweep — resolves through one of those
/// held handles (`*at`-style relative operations), never through a path
/// string re-resolved against the ambient filesystem (R1/C2): renaming or
/// symlink-swapping `<root>/tmp` after staging cannot redirect or strand
/// the staged bytes.
///
/// Sweep-on-failure is structural (C7): if the holder
/// is dropped without a successful [`promote`](Self::promote) — an error
/// return, a panic, an early `?` anywhere upstream — [`Drop`] unlinks the
/// staging name THROUGH the pinned tmp handle. A successful promote marks
/// the name consumed first, so the sweep can never touch the published
/// inode.
pub struct StagedPublication<'r, D: DirHandle> {
    /// The root authority this staging was derived from; promotion
    /// re-derives the destination parent THROUGH it, so a caller cannot
    /// promote across authorities.
    root: &'r RootedDir<D>,
    /// The pinned directory holding the staging name (the walked tmp/
    /// inode, NOT the possibly-replaced `<root>/tmp` name).
    tmp_dir: D,
    /// The staging file's single-component name inside `tmp_dir`.
    staging: String,
    /// True while the staging name still exists in `tmp_dir`. Cleared by a
    /// successful promote (name consumed by the rename) and by the sweep.
    live: bool,
    /// Live reference to the staged inode retained across rename and the
    /// complete post-promotion verification. Keeping this handle open means
    /// unlink-and-replace cannot recycle its identity before comparison.
    staged_file: std::fs::File,
}

/// A directory tree rooted at an opened handle, with its identity witnessed
/// at open time (R2).
pub struct RootedDir<D: DirHandle> {
    root: D,
    identity: HandleIdentity,
    /// Identities this authority must NEVER act through:
    /// every directory handle opened by a component walk is
    /// re-witnessed and compared against this set BEFORE the operation's
    /// effect, so a renamed/swapped member is refused by INODE wherever its
    /// name now sits — no cached path prefix can go stale. Tiny by
    /// construction (callers register a handful of identities).
    forbidden: Vec<HandleIdentity>,
    /// The path this authority was ACQUIRED from, retained solely as a
    /// revalidation witness ([`Self::revalidate_binding`]): effects always
    /// run through the pinned handle chain, but a writer that must issue
    /// receipts for the tree AT ITS NAME needs to know when the name has
    /// stopped naming the witnessed inode. `None` for child-root
    /// authorities ([`Self::open_child_root`]), whose continuity is the
    /// parent handle chain and which have no independent name binding.
    acquired_from: Option<PathBuf>,
    /// When set, EVERY directory this authority opens on the way to an
    /// effect is opened with `RESOLVE_NO_XDEV`: a path that runs through a
    /// mount point (a bind mount of the same filesystem included) fails
    /// `fs/mount-boundary` instead of acting on the mount's contents. Set by
    /// callers that mutate a live tree they did not create (restore).
    no_cross_mounts: bool,
}
fn is_absent(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
}

/// Separators to `/`.
/// On Unix nothing changes; win32's `\` becomes `/`.
fn posix_slashed(p: &Path) -> String {
    let s = p.to_string_lossy();
    #[cfg(windows)]
    {
        s.replace('\\', "/")
    }
    #[cfg(not(windows))]
    {
        s.into_owned()
    }
}

/// A no-follow refusal from the platform: the terminal component turned out
/// to be a symlink/reparse point under a no-follow open (C3). ELOOP on
/// Linux and macOS (each with its own number); on Windows the backend maps
/// the reparse-point NTSTATUS codes to a single DOS code
/// (`windows_impl::ERROR_CANT_RESOLVE_FILENAME`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn nofollow_refused(e: &io::Error) -> bool {
    e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
}

/// `EXDEV` from a no-cross-mount open (`openat2(RESOLVE_NO_XDEV)` on Linux,
/// the held child's device on macOS): the name is a mount point.
fn crossed_mount(e: &io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        e.raw_os_error() == Some(rustix::io::Errno::XDEV.raw_os_error())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = e;
        false
    }
}

/// The typed form of a failed no-cross-mount open: a mount is
/// `fs/mount-boundary`, an unsupporting kernel `fs/mount-guard-unavailable`,
/// anything else the ordinary open-directory vocabulary.
fn no_xdev_err(e: io::Error, rel: &str) -> CheckpointError {
    if crossed_mount(&e) {
        return crate::error::mount_boundary(rel);
    }
    if e.kind() == io::ErrorKind::Unsupported {
        return crate::error::mount_guard_unavailable(rel);
    }
    open_subdir_err(e, rel)
}

/// The Windows shape of [`nofollow_refused`].
#[cfg(windows)]
fn nofollow_refused(e: &io::Error) -> bool {
    e.raw_os_error() == Some(crate::backend::windows_impl::ERROR_CANT_RESOLVE_FILENAME)
}

/// The fail-closed fallback shape of [`nofollow_refused`]: no certified
/// backend exists on this platform, so no refusal code can ever arise.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn nofollow_refused(_e: &io::Error) -> bool {
    false
}

/// ENOTDIR from a walk step means a non-directory where a directory was
/// required; a no-follow refusal means a symlink met under no-follow. Both
/// are typed, never raw errnos to the caller (P4, C3). The Windows backend
/// maps its wrong-container-type statuses to `ERROR_DIRECTORY` (267).
fn open_subdir_err(e: io::Error, rel: &str) -> CheckpointError {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    const WRONG_CONTAINER: i32 = rustix::io::Errno::NOTDIR.raw_os_error();
    #[cfg(windows)]
    const WRONG_CONTAINER: i32 = crate::backend::windows_impl::ERROR_DIRECTORY;
    // Fail-closed fallback platform: no backend, so this code can never be
    // produced; a sentinel that no raw OS error carries.
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    const WRONG_CONTAINER: i32 = i32::MIN;
    if nofollow_refused(&e) {
        return type_mismatch(rel, "directory", "symlink component");
    }
    match e.raw_os_error() {
        Some(code) if code == WRONG_CONTAINER => {
            type_mismatch(rel, "directory", "non-directory component")
        }
        _ => io_err(e, "open directory", rel),
    }
}

mod displace;
mod fresh;
mod identity;
mod legacy_tests;
mod lock;
mod publication;
mod read;
mod replace_tests;
#[cfg(all(test, target_os = "linux"))]
mod tests;
mod tree;

pub use fresh::{FreshDir, FreshTree};
pub use lock::LockOpen;
