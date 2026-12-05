use super::read::stream_hash_under_budget;
use std::ffi::OsStr;
use std::io::{self, Write};

use checkpoint_format::{CheckpointError, JsonObject, JsonValue};

use crate::backend::DirHandle;
use crate::error::io as io_err;
use crate::path::validate_rel_path;

use super::displace::{displace, settle, sibling_rel, Placement, Waiting, REPLACED_HALF_DONE};
use super::{
    hold_existing, is_absent, nofollow_refused, ExistingGuard, PublishOptions, PublishOutcome,
    RootedDir, StagedPublication, WriteStagingCheck, WriteStagingPhase, MODE_MASK,
};

enum WritePlacement<'a, D> {
    Replace,
    NoReplace,
    Guarded(ExistingGuard<'a>, Option<WriteStagingCheck<'a, D>>),
}

impl<D: DirHandle> Drop for StagedPublication<'_, D> {
    fn drop(&mut self) {
        if self.live {
            self.live = false;
            // Failure sweep THROUGH AUTHORITY (f): unlink relative to the
            // PINNED tmp handle. unlink takes the name, never a target
            // (C3), and cannot reach outside the witnessed tmp inode even
            // if `<root>/tmp` itself was renamed or re-linked mid-flight.
            // Best-effort: a sweep error must
            // not mask the operation's own outcome.
            let _ = self.tmp_dir.remove_file(OsStr::new(&self.staging));
        }
    }
}

impl<D: DirHandle> StagedPublication<'_, D> {
    /// The staging file's name inside the authority's tmp/ tree
    /// (`<label>-<pid hex>-<16 hex>.tmp`).
    pub fn staging_name(&self) -> &str {
        &self.staging
    }

    /// Promote the staged file to `final_name` inside `dest_parent_rel`
    /// with CONTINUOUS authority (steps c–e of the publication lifecycle):
    ///
    /// - **c) destination-parent acquisition**: the parent chain is
    ///   created if absent ([`RootedDir::ensure_dir_all`]) and then
    ///   RE-DERIVED as a child-root chain through THIS staging's root
    ///   handle — every component opened no-follow ([`DirHandle::open_subdir`];
    ///   a symlink swapped in at any component fails typed
    ///   `fs/type-mismatch`, C3/A3) and identity-witnessed on open (R2,
    ///   forbidden-set checked). No precomputed `PathBuf` is trusted; the
    ///   only path string used is the validated component list itself.
    /// - **root binding witness (R2)**: before the effect, the root's
    ///   acquisition binding is revalidated
    ///   ([`RootedDir::revalidate_binding`]) — a store root renamed or
    ///   replaced after open refuses typed BEFORE anything moves.
    /// - **d) promotion**: a single *at()-style RELATIVE rename between
    ///   the two HELD handles — the pinned tmp dir and the freshly
    ///   acquired destination dir ([`DirHandle::rename`]). Both ends of
    ///   the rename resolve against pinned inodes, so neither the source
    ///   nor the target can be redirected by a concurrent swap (C7).
    /// - **post-promote verification (three legs)**: the rename alone does
    ///   not prove anything — a swap between rename and verification must
    ///   never earn a receipt. The destination parent is re-derived through
    ///   the root handle once more and, through that fresh witness:
    ///   1. "directory" — its identity is compared with the handle the
    ///      rename ran through (visibility at the address);
    ///   2. "identity" — the final name is opened NO-FOLLOW (a symlink
    ///      refuses ELOOP-shaped, its target never followed) and fstat'd;
    ///      where both sides are available it must BE the staged inode;
    ///   3. "content" — with a `ContentExpectation` present, the opened
    ///      handle is stream-hashed under the expectation's budget and
    ///      compared case-insensitively against the expected hex digest.
    ///
    ///   Any failure returns the typed refusal `fs/promote-unverified`
    ///   with detail `{"path","name","reason"}`, reason one of
    ///   identity|content|directory|absent (the caller gets NO receipt).
    ///   A budget breach refuses typed `fs/budget-exceeded` before reading.
    ///   The moved staging name is gone from tmp/ either way, so the Drop
    ///   sweep is a harmless ENOENT; the orphaned copy sits in a detached
    ///   inode the next GC pass reclaims.
    /// - **receipt guard**: after the destination-directory
    ///   fsync and the `save:dest-synced` boundary,
    ///   [`RootedDir::revalidate_binding`] runs ONE more time immediately
    ///   before [`PublishOutcome`] is returned; its refusal propagates
    ///   typed. This encodes the durability-vs-receipt asymmetry: bytes
    ///   may be published AND durable in a tree the root's name no longer
    ///   names — durable truth that is unreachable through the operator's
    ///   store path still refuses the RECEIPT (`fs/root-identity-changed`).
    /// - **e) destination-directory fsync** (R5): real fsync on POSIX;
    ///   win32 answers the honest `dir_synced: false` (the platform
    ///   backend's documented no-op) — no cfg here, the backend owns it.
    ///
    /// On ANY error the staged file is swept through authority (Drop) and
    /// the refusal propagates.
    pub fn promote(
        mut self,
        dest_parent_rel: &str,
        final_name: &str,
        options: PublishOptions,
    ) -> Result<PublishOutcome, CheckpointError> {
        let result = self.promote_inner(dest_parent_rel, final_name, options, false);
        if result.is_ok() {
            // The rename consumed the staging name; Drop must not sweep.
            self.live = false;
        }
        // On Err, `live` stays set: Drop sweeps THROUGH AUTHORITY (f).
        result
    }

    /// Promote the fully written staging inode atomically only while the
    /// destination is absent.
    ///
    /// A destination that already exists is never replaced. All of the
    /// retained-root, post-promotion identity, content, and durability
    /// checks performed by [`Self::promote`] remain in force.
    pub fn promote_noreplace(
        mut self,
        dest_parent_rel: &str,
        final_name: &str,
        options: PublishOptions,
    ) -> Result<PublishOutcome, CheckpointError> {
        let result = self.promote_inner(dest_parent_rel, final_name, options, true);
        if result.is_ok() {
            self.live = false;
        }
        result
    }

    fn promote_inner(
        &self,
        dest_parent_rel: &str,
        final_name: &str,
        options: PublishOptions,
        no_replace: bool,
    ) -> Result<PublishOutcome, CheckpointError> {
        // C5: both names validated before any syscall. An empty parent
        // names the ROOT ITSELF (e.g. `store.json` at the store top level);
        // validate_rel_path refuses empty strings, so the root case is
        // spelled explicitly rather than smuggled through validation.
        let components = if dest_parent_rel.is_empty() {
            Vec::new()
        } else {
            validate_rel_path(dest_parent_rel)?
        };
        validate_rel_path(final_name)?;

        // R2: revalidate the ROOT BINDING before the effect. Everything
        // below resolves through handles pinned at/below this root, so a
        // replaced root would otherwise silently redirect nothing — but it
        // WOULD strand the publish into a detached tree while the visible
        // store path holds different bytes. Refuse instead.
        self.root.revalidate_binding()?;

        // c) create the destination chain if absent, then acquire the
        // destination parent as a CHILD ROOT through the root handle:
        // every component opened no-follow and forbidden-checked (the
        // walk witnesses each opened handle's identity before descending).
        let existing = self.root.walk(&components, dest_parent_rel)?;
        let existing = match existing {
            Some(dir) => Some(dir),
            None => {
                self.root.ensure_dir_all(dest_parent_rel)?;
                self.root.walk(&components, dest_parent_rel)?
            }
        };
        let dest_dir = existing.ok_or_else(|| {
            io_err(
                io::Error::from(io::ErrorKind::NotFound),
                "open destination directory",
                dest_parent_rel,
            )
        })?;
        let dest_identity = dest_dir
            .identity()
            .map_err(|e| io_err(e, "witness destination identity", dest_parent_rel))?;
        // The destination shard/parent is acquired, created if absent, and
        // identity-witnessed: the last point a death is recoverable as
        // "nothing was published".
        options.announce("save:parent-created");

        // TEST-ONLY race-injection point (see PublishOptions::on_pre_promote):
        // the exact window the post-promote verification below defends.
        // Production never sets the hook; this branch is a no-op there.
        if let Some(on_pre_promote) = options.on_pre_promote {
            on_pre_promote();
        }

        // d) ONE relative rename between two held handles (C7). If the
        // destination name was swapped to a symlink AFTER our walk, the
        // rename still lands IN THE WITNESSED DIRECTORY INODE (rename(2)
        // never follows the resolved target of a dirfd-relative path) —
        // nothing escapes, and the verification below catches the swap.
        let renamed = if no_replace {
            self.tmp_dir.rename_noreplace(
                OsStr::new(&self.staging),
                &dest_dir,
                OsStr::new(final_name),
            )
        } else {
            self.tmp_dir
                .rename(OsStr::new(&self.staging), &dest_dir, OsStr::new(final_name))
        };
        renamed.map_err(|e| io_err(e, "promote", dest_parent_rel))?;
        // The rename is ATOMIC (POSIX): from here on the destination name
        // holds either nothing or the whole file — a death at this boundary
        // leaves whole, byte-verifiable bytes at their address.
        options.announce("save:promoted");

        // Post-promote verification (see method doc), THREE LEGS through
        // the freshly re-derived destination handle:
        //
        // 1. "directory" — the fresh walk's witnessed identity must equal
        //    the identity the rename ran through (the pre-existing
        //    visibility guard);
        // 2. "identity" — the final name is opened NO-FOLLOW through that
        //    same witness handle (a terminal symlink refuses ELOOP-shaped
        //    and is NEVER followed) and fstat'd; where both identities are
        //    available the file AT THE PROMOTED NAME must BE the staged
        //    inode ([`Self::staged_identity`]);
        // 3. "content" — when the caller supplied a
        //    [`ContentExpectation`], the opened destination handle is
        //    stream-hashed under the expectation's budget; a breach
        //    refuses typed `fs/budget-exceeded`, a digest mismatch refuses
        //    reason "content".
        //
        // Every leg failure earns the same typed refusal
        // (`fs/promote-unverified`) with a machine-readable `reason`
        // naming WHICH proof failed — never a success receipt.
        let witness = if components.is_empty() {
            self.root.root_handle_clone()?
        } else {
            self.root
                .walk(&components, dest_parent_rel)?
                .ok_or_else(|| {
                    io_err(
                        io::Error::from(io::ErrorKind::NotFound),
                        "re-derive destination directory",
                        dest_parent_rel,
                    )
                })?
        };
        let unverified = |reason: &'static str| {
            checkpoint_format::error::refusal(
                "fs/promote-unverified",
                format!(
                    "the promoted name {final_name:?} did not verify at its address \
                     through a fresh authority walk ({reason} leg): no receipt is issued"
                ),
                JsonObject::from([
                    ("path", JsonValue::from(dest_parent_rel)),
                    ("name", JsonValue::from(final_name)),
                    ("reason", JsonValue::from(reason)),
                ]),
            )
        };
        // Leg 1 — directory: the rename must be VISIBLE at its address.
        let now = witness
            .identity()
            .map_err(|e| io_err(e, "re-witness destination", dest_parent_rel))?;
        if now != dest_identity {
            return Err(unverified("directory"));
        }
        // Leg 2 — identity: the thing AT THE NAME must be the staged inode.
        // The open is NO-FOLLOW on the terminal component: a swapped-in
        // symlink fails ELOOP-shaped here and its target is never touched.
        let mut promoted = match witness.open_file(OsStr::new(final_name)) {
            Ok(file) => file,
            Err(e) if is_absent(&e) => return Err(unverified("absent")),
            Err(e) if nofollow_refused(&e) => return Err(unverified("identity")),
            Err(e) => return Err(io_err(e, "open promoted name", dest_parent_rel)),
        };
        let stat = promoted
            .metadata()
            .map_err(|e| io_err(e, "fstat promoted name", dest_parent_rel))?;
        if !stat.is_file() {
            return Err(unverified("identity"));
        }
        let staged_identity = crate::backend::publication_identity(&self.staged_file)
            .map_err(|e| io_err(e, "re-witness staged identity", dest_parent_rel))?;
        let now = crate::backend::publication_identity(&promoted)
            .map_err(|e| io_err(e, "witness promoted identity", dest_parent_rel))?;
        if now != staged_identity {
            return Err(unverified("identity"));
        }
        // Leg 3 — content: the staged inode's BYTES are what the caller
        // meant to publish.
        if let Some(expectation) = options.expected_content {
            let digest =
                stream_hash_under_budget(&mut promoted, expectation.budget, dest_parent_rel)?;
            if !digest.eq_ignore_ascii_case(expectation.sha256_hex) {
                return Err(unverified("content"));
            }
        }

        // e) fsync the destination directory we renamed INTO (its handle
        // pins the inode regardless of later name games). POSIX: a real
        // barrier; win32: the backend returns the honest `false`.
        let dir_synced = if options.fsync {
            let synced = dest_dir
                .sync_dir()
                .map_err(|e| io_err(e, "sync dir", dest_parent_rel))?;
            // The destination-directory barrier has run (POSIX): a death at
            // this boundary is durability-equivalent to full success — only
            // the receipt never reached the caller.
            options.announce("save:dest-synced");
            synced
        } else {
            false
        };
        // Receipt guard, the LAST witness before Ok: revalidate the root's NAME binding once more,
        // immediately before issuing the receipt.
        //
        // Durability-vs-receipt asymmetry (documented): at this point the
        // bytes ARE published and — under `fsync: true` — DURABLE at their
        // address in whatever tree the pinned handles named. But if the
        // store root's NAME was swapped mid-flight, that tree is DETACHED
        // from the path the operator's store lives at: the truth is
        // unreachable through the store path. Durability of the bytes is
        // not transferable to a receipt for bytes the operator cannot
        // reach, so the receipt is refused typed
        // (`fs/root-identity-changed`) even though nothing needs redoing
        // inside the detached tree. The refusal propagates as-is.
        self.root.revalidate_binding()?;
        Ok(PublishOutcome { dir_synced })
    }

    /// The staging file's write handle, for streaming a large publication
    /// (a pack) into it after [`RootedDir::stage_named_publication`] created
    /// it empty. `&File` implements `Write`; use `try_clone` for an owned
    /// handle. The pinned identity captured at creation stays the one the
    /// post-promote verification compares, so the file must be written in
    /// place, never replaced.
    pub fn file(&self) -> &std::fs::File {
        &self.staged_file
    }

    /// Flush the staged file's data and metadata to stable storage
    /// (fsync on the pinned staging fd). Additive batching primitive: a
    /// caller that staged under `fsync: false` can issue this barrier for
    /// many staged files concurrently (it takes `&self`), BEFORE promoting
    /// any of them. Does not consume or alter the staging.
    pub fn sync_file(&self) -> Result<(), CheckpointError> {
        self.staged_file
            .sync_all()
            .map_err(|e| io_err(e, "fsync file", &self.staging))
    }

    /// Explicitly discard the staged file: unlink THROUGH AUTHORITY (the
    /// pinned tmp handle) and consume the holder. Errors are swallowed —
    /// discarding a vanished staging file is success.
    pub fn discard(mut self) {
        self.live = false;
        let _ = self.tmp_dir.remove_file(OsStr::new(&self.staging));
    }
}

impl<D: DirHandle> RootedDir<D> {
    /// Atomic destination-local staging + publication: stage beside the
    /// destination with O_EXCL, write, fsync the file (unless
    /// `fsync: false`), rename over the destination, fsync the parent dir.
    /// Staging is in the destination's own directory, so cross-filesystem
    /// rename is impossible by construction (C7).
    pub fn durable_write(
        &self,
        rel: &str,
        bytes: &[u8],
        options: PublishOptions,
    ) -> Result<PublishOutcome, CheckpointError> {
        self.durable_write_inner(rel, bytes, None, options, WritePlacement::Replace)
    }

    /// [`durable_write`](Self::durable_write) carrying the published file's
    /// permission bits: the mode (masked with [`MODE_MASK`]) is applied to
    /// the STAGING file's own fd — fchmod discipline — BEFORE the publish
    /// rename, so the rename publishes an already-moded inode. There is no
    /// post-rename chmod window for a hardlink swap onto the published name
    /// to swing onto some OTHER inode (the write-then-chmod window could be
    /// raced onto a store blob's inode);
    /// applying the mode pre-publish removes the window, and the published
    /// bytes+mode are unchanged.
    pub fn durable_write_with_mode(
        &self,
        rel: &str,
        bytes: &[u8],
        mode: u32,
        options: PublishOptions,
    ) -> Result<PublishOutcome, CheckpointError> {
        self.durable_write_inner(rel, bytes, Some(mode), options, WritePlacement::Replace)
    }

    /// [`durable_write`](Self::durable_write) /
    /// [`durable_write_with_mode`](Self::durable_write_with_mode) that shows
    /// `guard` what stands at the destination, opened if it is a regular
    /// file, IMMEDIATELY before the rename that replaces it, and does not
    /// rename if the guard refuses (the staging file is swept; the
    /// destination is untouched). The handle stays open through the rename.
    ///
    /// The guard is the last look: it runs after the bytes are staged and
    /// synced, so the time the content took to write is not part of the gap.
    /// What remains is the rename's own latency, and a write through a
    /// descriptor somebody else already holds.
    pub fn durable_write_replacing(
        &self,
        rel: &str,
        bytes: &[u8],
        mode: Option<u32>,
        options: PublishOptions,
        guard: ExistingGuard<'_>,
    ) -> Result<PublishOutcome, CheckpointError> {
        self.durable_write_inner(
            rel,
            bytes,
            mode,
            options,
            WritePlacement::Guarded(guard, None),
        )
    }

    /// Guarded replacement with a check on the held parent after creating
    /// the staging entry and again after staging, before displacement. A
    /// refusal sweeps the temporary file and leaves the destination alone.
    pub fn durable_write_replacing_with_staging_check(
        &self,
        rel: &str,
        bytes: &[u8],
        mode: Option<u32>,
        options: PublishOptions,
        guard: ExistingGuard<'_>,
        staging_check: WriteStagingCheck<'_, D>,
    ) -> Result<PublishOutcome, CheckpointError> {
        self.durable_write_inner(
            rel,
            bytes,
            mode,
            options,
            WritePlacement::Guarded(guard, Some(staging_check)),
        )
    }

    /// Atomically publish bytes only if the destination name is absent.
    /// The optional mode is applied to the staging inode before publication.
    /// Existing files, directories, symlinks and names claimed concurrently
    /// are preserved by the backend's no-replace rename. Unsupported backends
    /// fail closed; this never falls back to a replacing rename.
    pub fn durable_write_noreplace(
        &self,
        rel: &str,
        bytes: &[u8],
        mode: Option<u32>,
        options: PublishOptions,
    ) -> Result<PublishOutcome, CheckpointError> {
        self.durable_write_inner(rel, bytes, mode, options, WritePlacement::NoReplace)
    }

    fn durable_write_inner(
        &self,
        rel: &str,
        bytes: &[u8],
        mode: Option<u32>,
        options: PublishOptions,
        placement: WritePlacement<'_, D>,
    ) -> Result<PublishOutcome, CheckpointError> {
        let components = validate_rel_path(rel)?;
        let (parent_components, final_name) = components.split_at(components.len() - 1);
        let final_name = &final_name[0];
        // Walk first: an existing parent chain (the common case) costs one
        // walk. Only an ABSENT chain pays for creation and a second walk.
        let existing = self.walk(parent_components, rel)?;
        let dir = match existing {
            Some(dir) => Some(dir),
            None => {
                self.ensure_dir_all(&parent_components.join("/"))?;
                self.walk(parent_components, rel)?
            }
        };
        let dir = dir.ok_or_else(|| {
            // ensure_dir_all just created this chain; absence here means it
            // vanished under us mid-operation (A3) — absent is an answer.
            io_err(
                io::Error::from(io::ErrorKind::NotFound),
                "open destination directory",
                rel,
            )
        })?;
        let staging = staging_name("write")?;
        let staged = dir
            .create_staging(OsStr::new(&staging))
            .map_err(|e| io_err(e, "stage", rel))?;
        let result = finish_write(
            &dir,
            staged,
            &staging,
            final_name,
            bytes,
            options,
            // A-F1: the mode rides through to be fchmod'd onto the staging
            // INODE after the bytes land (a write strips setuid/setgid) and
            // before the publish rename.
            mode.map(|mode| mode & MODE_MASK),
            rel,
            placement,
        );
        // The staging file is swept on any failure but one: when the old file
        // is already gone and the new one could not be put at its name, the
        // staged file IS the new content, and the error says it is waiting
        // there (`fs/replaced-half-done`). Sweeping it would make that false.
        if matches!(&result, Err(error) if error.code != REPLACED_HALF_DONE) {
            let _ = dir.remove_file(OsStr::new(&staging)); // sweep staging
        }
        result
    }

    /// Promote an already-staged, already-fsynced file into place
    pub fn durable_promote(
        &self,
        parent_rel: &str,
        staging_name: &str,
        final_name: &str,
        options: PublishOptions,
    ) -> Result<PublishOutcome, CheckpointError> {
        let components = validate_rel_path(parent_rel)?;
        let dir = match self.walk(&components, parent_rel)? {
            Some(dir) => dir,
            None => {
                return Err(io_err(
                    io::Error::from(io::ErrorKind::NotFound),
                    "promote",
                    parent_rel,
                ))
            }
        };
        validate_rel_path(staging_name)?;
        validate_rel_path(final_name)?;
        dir.rename(OsStr::new(staging_name), &dir, OsStr::new(final_name))
            .map_err(|e| io_err(e, "rename", parent_rel))?;
        let dir_synced = if options.fsync {
            dir.sync_dir()
                .map_err(|e| io_err(e, "sync dir", parent_rel))?
        } else {
            false
        };
        Ok(PublishOutcome { dir_synced })
    }

    /// fsync the directory at `rel` (the root itself when empty), reached
    /// through the authority's no-follow walk. Additive batching primitive:
    /// callers that promoted many files with `fsync: false` into one
    /// directory make all of those renames durable with ONE barrier here.
    /// Returns the backend's honest answer (`false` where directory fsync
    /// is a no-op, i.e. win32). Errors if the directory is absent.
    pub fn sync_directory(&self, rel: &str) -> Result<bool, CheckpointError> {
        let components = if rel.is_empty() {
            Vec::new()
        } else {
            validate_rel_path(rel)?
        };
        self.revalidate_binding()?;
        let dir = if components.is_empty() {
            self.root_handle_clone()?
        } else {
            self.walk(&components, rel)?.ok_or_else(|| {
                io_err(
                    io::Error::from(io::ErrorKind::NotFound),
                    "open directory to sync",
                    rel,
                )
            })?
        };
        dir.sync_dir().map_err(|e| io_err(e, "sync dir", rel))
    }

    /// How the filesystem holding this root compares and accepts names
    /// ([`DirHandle::name_semantics`], asked of the held root handle).
    pub fn name_semantics(&self) -> crate::backend::NameSemantics {
        self.root.name_semantics()
    }

    /// [`Self::name_semantics`] of the directory at `rel` (the root itself
    /// when empty), reached through the authority's no-follow walk: on ext4,
    /// f2fs or tmpfs a directory below the root may fold case (`chattr +F`)
    /// where the root does not. A directory that cannot be reached is judged
    /// by the strictest rules.
    pub fn dir_name_semantics(&self, rel: &str) -> crate::backend::NameSemantics {
        if rel.is_empty() {
            return self.root.name_semantics();
        }
        let Ok(components) = validate_rel_path(rel) else {
            return crate::backend::NameSemantics::STRICTEST;
        };
        match self.walk(&components, rel) {
            Ok(Some(dir)) => dir.name_semantics(),
            _ => crate::backend::NameSemantics::STRICTEST,
        }
    }

    /// Make everything written to the filesystem that holds this root
    /// durable in one barrier ([`DirHandle::sync_filesystem`]: `syncfs` on
    /// the root's own handle, never a path). Returns `false` where the
    /// backend has no such call ([`crate::FILESYSTEM_SYNC_AVAILABLE`]), so
    /// the caller knows it must have synced each file and directory itself.
    /// An error (a writeback failure, a root swapped since open) means the
    /// writes may not survive a power loss: do not report them done.
    ///
    /// THE HELD ROOT DESCRIPTOR, never a clone: `syncfs` reports a writeback
    /// error through the file's `f_sb_err`, which is sampled when the file is
    /// opened, so a descriptor opened after the writes (a fresh `openat(".")`)
    /// never sees an EIO or ENOSPC they met. The root handle was opened when
    /// this authority was, before anything it wrote (H132).
    pub fn sync_filesystem(&self) -> Result<bool, CheckpointError> {
        self.revalidate_binding()?;
        self.root
            .sync_filesystem()
            .map_err(|e| io_err(e, "sync filesystem", ""))
    }

    /// Stage bytes for a LATER cross-directory promotion, holding authority
    /// continuously until [`StagedPublication::promote`] or
    /// [`StagedPublication::discard`] — the tmp/-based lifecycle
    /// `BlobStore.putBytes` runs, which
    /// [`Self::durable_write`]'s destination-local staging cannot spell:
    /// its rename is within ONE directory, while the CAS protocol stages in
    /// `<root>/tmp/` and promotes into `objects/<hh>/`.
    ///
    /// Authority argument of every step:
    ///
    /// - **binding witness (R2)**: the root's name binding is revalidated
    ///   before anything is created — a store root swapped after open
    ///   refuses typed instead of staging into a ghost tree.
    /// - **tmp acquisition (C2/C3)**: `tmp_rel` is validated (C5), created
    ///   if absent ([`Self::ensure_dir_all`]), then RE-DERIVED as a child
    ///   root through the root handle — every component opened no-follow,
    ///   so a `<root>/tmp` replaced by a symlink (to anywhere) fails typed
    ///   `fs/type-mismatch` BEFORE the create; staging never follows it.
    /// - **a) exclusive create**: [`DirHandle::create_staging`] —
    ///   O_CREAT|O_EXCL|O_NOFOLLOW relative to the PINNED tmp handle; a
    ///   link planted at the staging name fails rather than being written
    ///   through.
    /// - **b) staged-file fsync**: on the staging fd itself, while the
    ///   bytes are still private to tmp/ (skipped
    ///   under `PublishOptions::ATOMIC_ONLY`, R5).
    /// - **f) failure sweep**: any post-create failure unlinks the staging
    ///   name THROUGH THE PINNED TMP HANDLE before returning; the returned
    ///   holder's [`Drop`](StagedPublication) keeps that guarantee for
    ///   every later failure path, including panics.
    pub fn stage_publication(
        &self,
        tmp_rel: &str,
        label: &str,
        bytes: &[u8],
        options: PublishOptions,
    ) -> Result<StagedPublication<'_, D>, CheckpointError> {
        let staging = staging_name(label)?;
        self.stage_named_publication(tmp_rel, &staging, bytes, options)
    }

    /// [`Self::stage_publication`] with a CALLER-SUPPLIED staging name —
    /// for authorities whose layer owns the staging-name vocabulary (the
    /// store mints `<label>-<pid>-<entropy>.tmp` names itself). The name
    /// must be a single validated component (C5); exclusivity still comes
    /// from the exclusive create, so a colliding name fails EEXIST-shaped
    /// rather than clobbering.
    pub fn stage_named_publication(
        &self,
        tmp_rel: &str,
        staging: &str,
        bytes: &[u8],
        options: PublishOptions,
    ) -> Result<StagedPublication<'_, D>, CheckpointError> {
        let components = validate_rel_path(tmp_rel)?;
        if validate_rel_path(staging)?.len() != 1 {
            return Err(checkpoint_format::error::refusal(
                "fs/path-invalid",
                format!("staging name {staging:?} must be a single component"),
                JsonObject::from([("path", JsonValue::from(staging))]),
            ));
        }
        // R2 binding witness before the first effect (the create below).
        self.revalidate_binding()?;
        // C2/C3: acquire the tmp directory through the root handle chain;
        // ensure_dir_all type-checks every component it opens no-follow.
        self.ensure_dir_all(tmp_rel)?;
        let tmp_dir = self.walk(&components, tmp_rel)?.ok_or_else(|| {
            io_err(
                io::Error::from(io::ErrorKind::NotFound),
                "open staging directory",
                tmp_rel,
            )
        })?;
        // a) exclusive create through the pinned handle (no-follow).
        let mut staged = tmp_dir
            .create_staging(OsStr::new(staging))
            .map_err(|e| io_err(e, "stage", tmp_rel))?;
        options.announce("save:staging-created");
        // b) write + fsync on the staging fd, then witness the staging
        // INODE's identity through that same fd (this is the
        // identity the post-promote verification compares against). Any
        // post-create failure is swept THROUGH AUTHORITY (f) before the
        // error propagates.
        let outcome = (|| -> Result<(), CheckpointError> {
            staged
                .write_all(bytes)
                .map_err(|e| io_err(e, "write staging", tmp_rel))?;
            if options.fsync {
                staged
                    .sync_all()
                    .map_err(|e| io_err(e, "fsync file", tmp_rel))?;
            }
            crate::backend::publication_identity(&staged)
                .map_err(|e| io_err(e, "witness staged identity", tmp_rel))?;
            Ok(())
        })();
        match outcome {
            Ok(()) => {}
            Err(err) => {
                drop(staged);
                let _ = tmp_dir.remove_file(OsStr::new(staging));
                return Err(err);
            }
        }
        // The staged bytes are private to tmp/ and (under DURABLE) fsynced:
        // this is the last boundary before promotion begins.
        options.announce("save:staged-synced");
        Ok(StagedPublication {
            root: self,
            tmp_dir,
            staging: staging.to_string(),
            live: true,
            staged_file: staged,
        })
    }
}

/// Write-fsync-rename-dirsync a staged file into place.
/// A carried `mode` is fchmod'd onto the staging INODE through its own fd
/// after the bytes land (a write strips setuid/setgid bits) and BEFORE the
/// publish rename, so the mode travels with the inode and no post-rename
/// chmod window exists.
#[allow(clippy::too_many_arguments)]
fn finish_write<D: DirHandle>(
    dir: &D,
    mut staged: std::fs::File,
    staging: &str,
    final_name: &str,
    bytes: &[u8],
    options: PublishOptions,
    mode: Option<u32>,
    rel: &str,
    mut placement: WritePlacement<'_, D>,
) -> Result<PublishOutcome, CheckpointError> {
    if let WritePlacement::Guarded(_, Some(check)) = &mut placement {
        check(dir, staging, WriteStagingPhase::Created)?;
    }
    staged
        .write_all(bytes)
        .map_err(|e| io_err(e, "write staging", rel))?;
    if options.fsync {
        staged
            .sync_all()
            .map_err(|e| io_err(e, "fsync file", rel))?;
    }
    if let Some(mode) = mode {
        chmod_staged_file(&staged, mode, rel)?;
    }
    drop(staged);
    match placement {
        WritePlacement::NoReplace => dir
            .rename_noreplace(OsStr::new(staging), dir, OsStr::new(final_name))
            .map_err(|e| io_err(e, "rename without replacing", rel))?,
        WritePlacement::Replace => dir
            .rename(OsStr::new(staging), dir, OsStr::new(final_name))
            .map_err(|e| io_err(e, "rename", rel))?,
        WritePlacement::Guarded(guard, check) => {
            if let Some(check) = check {
                checkpoint_format::seam::pause_point("fs:staged-before-replace");
                check(dir, staging, WriteStagingPhase::BeforeReplace)?;
            }
            replace_checked(dir, staging, final_name, rel, guard)?;
        }
    }
    let dir_synced = if options.fsync {
        dir.sync_dir().map_err(|e| io_err(e, "sync dir", rel))?
    } else {
        false
    };
    Ok(PublishOutcome { dir_synced })
}

/// Put the staged file at `final_name`, replacing what is there only if
/// `guard` accepts it.
///
/// THE OLD ENTRY IS MOVED ASIDE FIRST (`displace.rs`) and looked at there; the
/// staged file is then renamed into the vacant name WITHOUT replacing, and only
/// after that is the old entry removed. A name that was taken again in the gap
/// is never overwritten: it is looked at (the guard says whether it is what
/// was rescued) and the replacement stops. Any failure after the entry was
/// moved renames it back.
///
/// A filesystem that cannot rename without replacing keeps the older protocol:
/// look through an open handle, then the replacing rename.
fn replace_checked<D: DirHandle>(
    dir: &D,
    staging: &str,
    final_name: &str,
    rel: &str,
    guard: ExistingGuard<'_>,
) -> Result<(), CheckpointError> {
    let name = OsStr::new(final_name);
    let staging_name = OsStr::new(staging);
    let vacated = match displace(dir, name, rel, guard)?.vacated() {
        Some(vacated) => vacated,
        None => {
            let _held = {
                let held = hold_existing(dir, name, false, rel)?;
                guard(held.as_existing())?;
                held
            };
            return dir
                .rename(staging_name, dir, name)
                .map_err(|e| io_err(e, "rename", rel));
        }
    };
    super::displace::in_the_gap();
    let placed = dir.rename_noreplace(staging_name, dir, name);
    settle(
        dir,
        name,
        vacated,
        placed,
        guard,
        &Placement {
            rel,
            what: "rename",
            waiting: Waiting::Staged(sibling_rel(rel, staging)),
        },
    )
}

/// fchmod an open staging file: the mode lands on the staging INODE
/// through its own fd while the file is still the O_EXCL staging name, so
/// the publish rename ships an already-moded file and no post-rename chmod
/// window exists. Modes are unobservable on Windows (recover's mode arm is
/// `cfg(not(windows))` for the same reason) — a no-op there.
#[cfg(unix)]
fn chmod_staged_file(staged: &std::fs::File, mode: u32, rel: &str) -> Result<(), CheckpointError> {
    use std::os::unix::fs::PermissionsExt;
    staged
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|e| io_err(e, "chmod staging", rel))
}

/// The Windows shape of [`chmod_staged_file`]: modes are unobservable.
#[cfg(windows)]
fn chmod_staged_file(
    _staged: &std::fs::File,
    _mode: u32,
    _rel: &str,
) -> Result<(), CheckpointError> {
    Ok(())
}

/// A collision-free staging name, mirroring `stagingPath`
/// `{label}-{pid:x}-{8 random bytes hex}.tmp`.
///
/// The suffix is OS randomness via getrandom, failing
/// closed with a typed error — no /dev/urandom device dependency and no
/// deterministic fallback anywhere in the write path (the old time-xor-
/// counter fallback was removed). Exclusivity itself still
/// rests on O_EXCL at create; randomness only keeps collisions rare.
pub(super) fn staging_name(label: &str) -> Result<String, CheckpointError> {
    let mut bytes = [0u8; 8];
    getrandom::getrandom(&mut bytes).map_err(|e| {
        checkpoint_format::error::refusal(
            "random/entropy-unavailable",
            format!("OS entropy unavailable for a staging name: {e}"),
            JsonObject::from([(
                "reason",
                JsonValue::from(
                    "staging names require OS entropy; no deterministic fallback exists",
                ),
            )]),
        )
    })?;
    Ok(format!(
        "{label}-{:x}-{}.tmp",
        std::process::id(),
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}
