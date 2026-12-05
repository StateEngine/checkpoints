//! Rooted traversal, mount handling, refusals and ordered observations.

use std::collections::HashSet;

use checkpoint_format::error::refusal;
use checkpoint_format::{CheckpointError, JsonObject, JsonValue};
use checkpoint_fs::backend::DirHandle;
use checkpoint_fs::{ByteBudget, DirEntryInfo, EntryKind, RootedDir};

use crate::ignore::{is_ignored, IgnoreSet};
use crate::stat_cache::StatStamp;
use crate::utf16_code_unit_cmp;

use super::boundary::Protection;
use super::{
    Boundary, ObserveOptions, ObservedWalk, PrunedRow, SkippedRow, UnreadableRow, WalkBudgets,
    WalkEntryKind, WalkedEntry, REMEDY,
};

pub(super) fn walk_with<D: DirHandle + Sync>(
    root: &RootedDir<D>,
    boundary: &Boundary,
    ignore: &IgnoreSet,
    budgets: WalkBudgets,
    observe: Option<ObserveOptions<'_>>,
    strict: bool,
    apfs: Option<checkpoint_fs::apfs::ApfsBoundaryPolicy>,
) -> Result<ObservedWalk, CheckpointError> {
    let mut walker = Walker {
        root,
        ignore,
        boundary,
        budgets,
        visited: 0,
        path_bytes: 0,
        out: ObservedWalk::default(),
        protection: Protection::new(
            boundary,
            observe.map_or(&[], |o| o.extra_protected_names),
            apfs,
        ),
        observe,
        mounts: HashSet::new(),
        table_unreadable: false,
    };
    match checkpoint_fs::mounts::nested_mounts(&boundary.root) {
        Ok(found) => walker.mounts = found.into_iter().collect(),
        Err(err) if walker.observe.is_some() => walker.out.unreadable.push(UnreadableRow {
            path: ".".to_string(),
            code: format!("mount-table-unreadable: {err}"),
        }),
        // A capture that only READS (a save) goes on without the table: the
        // kernel's own refusal to cross a mount, the mount-root attribute and
        // the device still keep a mount out, except a bind mount of this very
        // filesystem where the kernel lacks both. It says so (the notice).
        Err(err) if !strict => {
            walker.table_unreadable = true;
            walker.out.walk.mount_table_unreadable = Some(err.to_string());
        }
        Err(err) => {
            return Err(refusal(
                "files/mount-table-unreadable",
                format!(
                    "the mount table could not be read ({err}), so the capture cannot tell \
                     which directories are mount points whose contents are not this tree's"
                ),
                JsonObject::from([("cause", JsonValue::from(err.to_string()))]),
            ))
        }
    }
    let root_dir = match root.walk_root() {
        Ok(handle) => handle,
        Err(err) => {
            let err = walker.map_list_error(None, err);
            walker.tolerate(".", err)?;
            return Ok(walker.out);
        }
    };
    walker.walk_dir(&root_dir, None, 0)?;
    drop(root_dir);
    walker
        .out
        .walk
        .entries
        .sort_unstable_by(|a, b| utf16_code_unit_cmp(&a.path, &b.path));
    walker
        .out
        .walk
        .skipped
        .sort_unstable_by(|a, b| utf16_code_unit_cmp(&a.path, &b.path));
    walker
        .out
        .walk
        .mounts
        .sort_unstable_by(|a, b| utf16_code_unit_cmp(a, b));
    walker
        .out
        .unreadable
        .sort_unstable_by(|a, b| utf16_code_unit_cmp(&a.path, &b.path));
    Ok(walker.out)
}

/// The most path text a walk will hold, a bound on memory that does not
/// depend on how long the individual paths are.
const MAX_PATH_BYTES: u64 = 1024 * 1024 * 1024;

/// One directory's entry list is bounded, incrementally, at this many
/// entries: far past any real directory, small enough that a hostile one
/// cannot make the listing itself the memory problem.
const WALK_DIR_ENTRIES: ByteBudget = ByteBudget {
    role: "dir-entries",
    bytes: 1024 * 1024,
};

struct Walker<'a, D: DirHandle + Sync> {
    root: &'a RootedDir<D>,
    ignore: &'a IgnoreSet,
    boundary: &'a Boundary,
    budgets: WalkBudgets,
    visited: u64,
    path_bytes: u64,
    out: ObservedWalk,
    /// `Some` for an observing walk: unreadable paths are recorded instead
    /// of refusing, and ignored/protected paths are reported.
    observe: Option<ObserveOptions<'a>>,
    protection: Protection<'a>,
    /// Mount points beneath the root, from the kernel's table, relative.
    mounts: HashSet<String>,
    /// The table could not be read and the walk went on without it: every
    /// directory is also checked by attribute and device.
    table_unreadable: bool,
}

impl<D: DirHandle + Sync> Walker<'_, D> {
    /// An observing walk records a read failure and carries on; a capture
    /// walk (and any budget refusal, which is not a read failure) returns it.
    fn tolerate(&mut self, path: &str, err: CheckpointError) -> Result<(), CheckpointError> {
        let read_failure = err.code == "files/unreadable-directory" || !err.code.contains('/');
        if self.observe.is_none() || !read_failure {
            return Err(err);
        }
        let code = err
            .detail
            .get("code")
            .and_then(JsonValue::as_str)
            .unwrap_or(err.code)
            .to_string();
        self.out.unreadable.push(UnreadableRow {
            path: path.to_string(),
            code,
        });
        Ok(())
    }

    /// The path as the operator wrote it, or the root itself when the walk
    /// failed at the top.
    fn describe(&self, prefix: Option<&str>) -> String {
        match prefix {
            None => format!("{} (the capture root itself)", self.boundary.root.display()),
            Some(rel) => rel.to_string(),
        }
    }

    /// A name the cross-platform validator refuses (trailing dot/space,
    /// colon, reserved device shape — legal on Linux but not portable across
    /// the engine) refuses the capture loudly, naming the path and the
    /// `.ckptignore` line that leaves it out, rather than being silently
    /// dropped or captured unportably. Every rel this walker builds is
    /// checked here, one new component at a time, before it reaches any
    /// syscall.
    fn check_name(&self, rel: &str, name: &str, depth: usize) -> Result<(), CheckpointError> {
        match checkpoint_fs::validate_child_name(rel, name, depth) {
            Ok(()) => Ok(()),
            Err(e) => Err(invalid_name(
                rel,
                format!(
                    "its name cannot be represented as a portable checkpoint path ({})",
                    e.message
                ),
            )),
        }
    }

    /// Enumerate one directory through its open handle. An unreadable
    /// listing refuses the WHOLE capture: a
    /// partial capture that skipped what it could not read would be a
    /// manifest claiming authority over a tree it never saw. The
    /// per-directory cardinality budget ([`WALK_DIR_ENTRIES`]) propagates
    /// unchanged — it already names role/limit.
    fn list(&self, dir: &D, prefix: Option<&str>) -> Result<Vec<DirEntryInfo>, CheckpointError> {
        self.root
            .walk_list(dir, prefix.unwrap_or("<root>"), WALK_DIR_ENTRIES)
            .map_err(|e| self.map_list_error(prefix, e))
    }

    /// The refusal a directory that cannot be opened or listed becomes.
    fn map_list_error(&self, prefix: Option<&str>, e: CheckpointError) -> CheckpointError {
        if e.code == "fs/budget-exceeded" || e.code == "fs/path-invalid" {
            return e;
        }
        let described = self.describe(prefix);
        let cause = e.message.clone();
        refusal(
            "files/unreadable-directory",
            format!(
                "cannot read the directory {described} ({code}); a capture must see the \
                 whole tree to claim authority over it, so it refuses rather than \
                 recording a manifest it knows is short — exclude that path in {REMEDY} \
                 if it does not belong in the checkpoint, or make it readable",
                code = e.code
            ),
            JsonObject::from([
                ("path", JsonValue::from(described)),
                ("code", JsonValue::from(e.code)),
                ("remedy", JsonValue::from(REMEDY)),
                ("cause", JsonValue::from(cause)),
            ]),
        )
    }

    /// A path that existed at listing time and is gone by lstat/readlink
    /// time. It is a typed error (not a raw errno) naming the path.
    fn absent_race(&self, rel: &str) -> CheckpointError {
        use std::io;
        CheckpointError::io(
            io::Error::from_raw_os_error(2), // ENOENT
            format!("{rel:?} vanished while the capture was walking"),
            JsonObject::from([("path", JsonValue::from(rel))]),
        )
    }

    fn entries_refusal(&self, prefix: Option<&str>) -> CheckpointError {
        let described = self.describe(prefix);
        let limit = self.budgets.max_entries;
        refusal(
            "files/walk-budget-exceeded",
            format!(
                "the walk examined more than {limit} entries (at {described:?}) and refuses \
                 rather than capturing a tree it cannot bound; exclude large subtrees \
                 in {REMEDY}"
            ),
            JsonObject::from([
                ("resource", JsonValue::from("entries")),
                ("path", JsonValue::from(described)),
                (
                    "counted",
                    JsonValue::from(i64::try_from(self.visited).unwrap_or(i64::MAX)),
                ),
                (
                    "limit",
                    JsonValue::from(i64::try_from(limit).unwrap_or(i64::MAX)),
                ),
                ("remedy", JsonValue::from(REMEDY)),
            ]),
        )
    }

    fn path_bytes_refusal(&self, prefix: Option<&str>) -> CheckpointError {
        let described = self.describe(prefix);
        refusal(
            "files/walk-budget-exceeded",
            format!(
                "the walk holds more than {MAX_PATH_BYTES} bytes of path names (at \
                 {described:?}) and refuses rather than capturing a tree it cannot bound; \
                 exclude large subtrees in {REMEDY}"
            ),
            JsonObject::from([
                ("resource", JsonValue::from("path-bytes")),
                ("path", JsonValue::from(described)),
                (
                    "counted",
                    JsonValue::from(i64::try_from(self.path_bytes).unwrap_or(i64::MAX)),
                ),
                (
                    "limit",
                    JsonValue::from(i64::try_from(MAX_PATH_BYTES).unwrap_or(i64::MAX)),
                ),
                ("remedy", JsonValue::from(REMEDY)),
            ]),
        )
    }

    fn walk_dir(
        &mut self,
        dir: &D,
        prefix: Option<&str>,
        depth: usize,
    ) -> Result<(), CheckpointError> {
        let listing = match self.list(dir, prefix) {
            Ok(listing) => listing,
            Err(err) => return self.tolerate(prefix.unwrap_or("."), err),
        };
        let name_at = prefix.map_or(0, |p| p.len() + 1);
        for info in listing {
            self.visited += 1;
            if self.visited > self.budgets.max_entries {
                return Err(self.entries_refusal(prefix));
            }
            let join = |name: &str| {
                let mut rel = String::with_capacity(name_at + name.len());
                if let Some(prefix) = prefix {
                    rel.push_str(prefix);
                    rel.push('/');
                }
                rel.push_str(name);
                rel
            };
            let Some(name) = info.name.to_str() else {
                if self.observe.is_some() {
                    let lossy = info.name.to_string_lossy();
                    self.out.unreadable.push(UnreadableRow {
                        path: join(&lossy),
                        code: "invalid-name".to_string(),
                    });
                    continue;
                }
                // A capture matches the boundary and the ignore rules
                // against the name with each invalid byte escaped as `\xNN`
                // (a backslash is never in a portable name, so a valid name
                // never spells one), so `.ckptignore` can leave it out.
                let escaped = escape_name(&info.name);
                let rel = join(&escaped);
                if self.protection.protects(&escaped, &rel) || is_ignored(&rel, self.ignore) {
                    continue;
                }
                return Err(invalid_name(
                    &rel,
                    "its name is not valid UTF-8 (the invalid bytes are shown as \\xNN); \
                     ckpt records paths as text and cannot claim it"
                        .to_string(),
                ));
            };
            let rel = join(name);
            // An observing walk checks the name first: it feeds `ws reclaim`,
            // which deletes ignored roots by path, so a name the engine
            // cannot represent stays an unreadable row there (cannot tell)
            // rather than becoming an ignored root a delete would have to
            // name.
            if self.observe.is_some() {
                if let Err(err) = self.check_name(&rel, name, depth) {
                    self.tolerate(&rel, err)?;
                    continue;
                }
            }
            // CHECKED BEFORE THE IGNORE SET, DELIBERATELY
            // a `.ckptignore` negation must not
            // be able to pull a protected path back into the capture.
            if self.protection.protects(name, &rel) {
                if self.observe.is_some() {
                    self.out.protected.push(rel);
                }
                continue;
            }
            if is_ignored(&rel, self.ignore) {
                if self.observe.is_some() {
                    self.out.ignored.push(PrunedRow {
                        path: rel,
                        kind: info.kind,
                    });
                }
                continue;
            }
            // A capture checks the name only AFTER the ignore rules, so a
            // path `.ckptignore` leaves out is never refused for its name —
            // the refusal's own remedy is that ignore line.
            if self.observe.is_none() {
                self.check_name(&rel, name, depth)?;
            }
            // A mount point of any kind (a file bind-mounted over a file
            // included) is somebody else's data: named, never entered or read.
            if !self.mounts.is_empty() && self.mounts.contains(&rel) {
                self.out.walk.mounts.push(rel);
                continue;
            }
            self.path_bytes += rel.len() as u64;
            if self.path_bytes > MAX_PATH_BYTES {
                return Err(self.path_bytes_refusal(prefix));
            }
            self.classify(dir, rel, name_at, info.kind, depth)?;
        }
        Ok(())
    }

    fn classify(
        &mut self,
        dir: &D,
        rel: String,
        name_at: usize,
        dirent_kind: EntryKind,
        depth: usize,
    ) -> Result<(), CheckpointError> {
        match dirent_kind {
            EntryKind::Symlink => self.record_link(dir, rel, name_at)?,
            EntryKind::Dir => self.descend(dir, &rel, name_at, depth)?,
            EntryKind::File => {
                // ONE statx relative to the directory handle: the size,
                // mode and stat-cache tuple of the file, no open.
                match self.root.walk_metadata(dir, &rel[name_at..], &rel) {
                    Ok(Some(meta)) => self.push_file(rel, meta),
                    Ok(None) => {
                        let err = self.absent_race(&rel);
                        return self.tolerate(&rel, err);
                    }
                    Err(err) => return self.tolerate(&rel, err),
                }
            }
            EntryKind::Unknown | EntryKind::Other => {
                // Refine through lstat for DT_UNKNOWN dirents: the cheap
                // type may be a lie or a guess; lstat decides, and races
                // surface as ENOENT-shaped typed errors.
                let meta = match self.root.walk_metadata(dir, &rel[name_at..], &rel) {
                    Ok(Some(meta)) => meta,
                    Ok(None) => {
                        let err = self.absent_race(&rel);
                        return self.tolerate(&rel, err);
                    }
                    Err(err) => return self.tolerate(&rel, err),
                };
                match meta.kind {
                    EntryKind::File => self.push_file(rel, meta),
                    EntryKind::Symlink => self.record_link(dir, rel, name_at)?,
                    EntryKind::Dir => self.descend(dir, &rel, name_at, depth)?,
                    EntryKind::Other => self.out.walk.skipped.push(SkippedRow {
                        path: rel,
                        kind: meta
                            .special
                            .map(|k| k.describe())
                            .unwrap_or("unknown")
                            .to_string(),
                    }),
                    EntryKind::Unknown => self.out.walk.skipped.push(SkippedRow {
                        path: rel,
                        kind: "unknown".to_string(),
                    }),
                }
            }
        }
        Ok(())
    }

    /// Links FIRST, never followed. A target
    /// escaping the root is recorded verbatim as data.
    fn record_link(&mut self, dir: &D, rel: String, name_at: usize) -> Result<(), CheckpointError> {
        let target = match self.root.walk_read_link(dir, &rel[name_at..], &rel) {
            Ok(Some(target)) => target,
            Ok(None) => {
                let err = self.absent_race(&rel);
                return self.tolerate(&rel, err);
            }
            Err(err) => return self.tolerate(&rel, err),
        };
        self.out.walk.entries.push(WalkedEntry {
            path: rel,
            kind: WalkEntryKind::Link { target },
            stamp: None,
        });
        Ok(())
    }

    fn push_file(&mut self, rel: String, meta: checkpoint_fs::EntryMeta) {
        // Reuse THIS lstat as a metadata observation; content readers still
        // inspect and hash files through the rooted authority.
        let stamp = meta
            .facts
            .and_then(|facts| StatStamp::from_facts(meta.len, &facts));
        self.out.walk.entries.push(WalkedEntry {
            path: rel,
            kind: WalkEntryKind::File {
                size: meta.len,
                mode: meta.mode.map(|m| m & checkpoint_fs::MODE_MASK),
            },
            stamp,
        });
    }

    fn descend(
        &mut self,
        dir: &D,
        rel: &str,
        name_at: usize,
        depth: usize,
    ) -> Result<(), CheckpointError> {
        if depth >= self.budgets.max_depth {
            return Err(refusal(
                "files/walk-budget-exceeded",
                format!(
                    "the walk descended past {} directories deep (at {rel:?}) and refuses \
                     rather than recursing without bound; exclude deep subtrees in {REMEDY}",
                    self.budgets.max_depth
                ),
                JsonObject::from([
                    ("resource", JsonValue::from("depth")),
                    ("path", JsonValue::from(rel)),
                    ("limit", JsonValue::from(self.budgets.max_depth as i64)),
                    ("remedy", JsonValue::from(REMEDY)),
                ]),
            ));
        }
        let child = match self.root.walk_open_dir_no_xdev(dir, &rel[name_at..], rel) {
            Ok(Some(child)) => child,
            // The authority forbids this identity: the caller's store (a save
            // forbids it), met under another name. Never data.
            Err(e) if e.code == "fs/forbidden-identity" => {
                if self.observe.is_some() {
                    self.out.protected.push(rel.to_string());
                }
                return Ok(());
            }
            // The kernel refused to cross into a mount that the table did
            // not list (it appeared after the table was read).
            Err(e) if e.code == "fs/mount-boundary" => {
                self.out.walk.mounts.push(rel.to_string());
                return Ok(());
            }
            // The directory vanished between its parent's listing and this
            // open: this is a typed IO error, not a raw ENOENT.
            Ok(None) => {
                let err = self.absent_race(rel);
                return self.tolerate(rel, err);
            }
            Err(e) => {
                let err = self.map_list_error(Some(rel), e);
                return self.tolerate(rel, err);
            }
        };
        // The store under another name (another case on a volume that folds
        // case, a link, a bind mount) is still the store: never data.
        if let Some(store) = self.boundary.store_identity {
            if child.identity().ok() == Some(store) {
                if self.observe.is_some() {
                    self.out.protected.push(rel.to_string());
                }
                return Ok(());
            }
        }
        if self.table_unreadable {
            // Without the table, ask each directory: the kernel's mount-root
            // attribute, then the device against its parent's.
            let name = &rel[name_at..];
            let attr = dir
                .child_is_mount_root(std::ffi::OsStr::new(name))
                .ok()
                .flatten();
            let other_device = match (dir.identity(), child.identity()) {
                (Ok(parent), Ok(here)) => parent.device != here.device,
                _ => false,
            };
            if attr == Some(true) || other_device {
                self.out.walk.mounts.push(rel.to_string());
                return Ok(());
            }
        }
        self.walk_dir(&child, Some(rel), depth + 1)
    }
}

/// A name that is not valid UTF-8, as text: valid runs kept, each invalid
/// byte written `\xNN` (lowercase hex). On Windows the bytes are the
/// platform's WTF-8 spelling, so an unpaired surrogate shows as three.
fn escape_name(name: &std::ffi::OsStr) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for chunk in name.as_encoded_bytes().utf8_chunks() {
        out.push_str(chunk.valid());
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    out
}

/// The refusal for an entry whose name a checkpoint cannot record: it names
/// the exact path and the `.ckptignore` line that leaves it out.
fn invalid_name(path: &str, cause: String) -> CheckpointError {
    let line = crate::ignore::exact_ignore_line(path);
    refusal(
        "files/unreadable-directory",
        format!(
            "cannot capture \"{path}\" (invalid-name): {cause}; a capture must see the whole \
             tree to claim authority over it, so it refuses rather than recording a manifest \
             it knows is short — add the line \"{line}\" to {REMEDY} if it does not belong \
             in the checkpoint, or rename it"
        ),
        JsonObject::from([
            ("path", JsonValue::from(path)),
            ("code", JsonValue::from("invalid-name")),
            ("remedy", JsonValue::from(REMEDY)),
            ("pattern", JsonValue::from(line)),
            ("cause", JsonValue::from(cause)),
        ]),
    )
}
