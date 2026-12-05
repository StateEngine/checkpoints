use std::ffi::OsStr;
use std::io::{self};

use checkpoint_format::CheckpointError;

use crate::backend::DirHandle;
use crate::error::io as io_err;
use crate::path::validate_rel_path;

use super::super::{is_absent, no_xdev_err, open_subdir_err, RootedDir};

impl<D: DirHandle> RootedDir<D> {
    /// Exclusively create a direct child directory and bind it no-follow.
    /// Any existing name, including an empty directory or symlink, refuses
    /// at the creation syscall. A failure never removes the child: it may
    /// have been populated or replaced by another process. The returned
    /// authority inherits the parent's traversal restrictions.
    ///
    /// Creation and opening are separate syscalls. This does not isolate the
    /// child from an actor allowed to rename entries in its parent; callers
    /// requiring non-clobbering writes must also publish leaves no-replace.
    pub fn create_child_root_exclusive(&self, name: &str) -> Result<RootedDir<D>, CheckpointError> {
        self.create_child_root_exclusive_with_mode(name, 0o777)
    }

    /// [`Self::create_child_root_exclusive`] with the permission bits given
    /// to the creating call (minus the umask; Windows ignores them).
    pub(in crate::rooted) fn create_child_root_exclusive_with_mode(
        &self,
        name: &str,
        mode: u32,
    ) -> Result<RootedDir<D>, CheckpointError> {
        let components = validate_rel_path(name)?;
        if components.len() != 1 {
            return Err(checkpoint_format::error::refusal(
                "fs/path-invalid",
                "exclusive child root name must be a single component",
                checkpoint_format::JsonObject::new(),
            ));
        }
        self.check_not_forbidden(&self.root, name)?;
        self.root
            .create_dir_with_mode(OsStr::new(&components[0]), mode)
            .map_err(|error| io_err(error, "create exclusive child directory", name))?;
        let mut child = if self.no_cross_mounts {
            self.open_child_root_no_xdev(name)?
        } else {
            self.open_child_root(name)?
        };
        self.check_not_forbidden(&child.root, name)?;
        child.forbidden = self.forbidden.clone();
        child.no_cross_mounts = self.no_cross_mounts;
        Ok(child)
    }

    /// Create the directory chain for `rel` (every component a real
    /// directory, type-checked on open).
    /// Each opened or freshly created component is forbidden-identity
    /// checked before the walk descends through it.
    pub fn ensure_dir_all(&self, rel: &str) -> Result<(), CheckpointError> {
        self.ensure_dir_all_with(rel, |_, _| Ok(()), |_, _| {})
    }

    /// Create the directory chain with a check before each mkdir attempt and
    /// a notification after success. Both callbacks receive the held parent
    /// and the path components up to and including the child.
    pub fn ensure_dir_all_with(
        &self,
        rel: &str,
        mut before_create: impl FnMut(&D, &[String]) -> Result<(), CheckpointError>,
        mut created: impl FnMut(&D, &[String]),
    ) -> Result<(), CheckpointError> {
        let components = validate_rel_path(rel)?;
        // FAST START: find the DEEPEST EXISTING prefix with one no-follow
        // multi-component open per candidate (longest first), then run the
        // creating loop only over the missing tail. An existing chain costs
        // one open; a new leaf directory costs two. Only taken when no
        // identity is forbidden — forbidden-identity enforcement needs
        // every intermediate handle witnessed, which only the full
        // component loop provides. Any non-absent failure restarts the full
        // loop, which owns the typed error vocabulary.
        let mut start = 0;
        let mut dir = None;
        if self.forbidden.is_empty() && !self.no_cross_mounts {
            let names = as_names(&components);
            for k in (0..=names.len()).rev() {
                match self.root.open_path(&names[..k]) {
                    Ok(found) => {
                        start = k;
                        dir = Some(found);
                        break;
                    }
                    Err(e) if is_absent(&e) => continue,
                    Err(_) => break,
                }
            }
        }
        let mut dir = match dir {
            Some(dir) => dir,
            None => {
                start = 0;
                self.root_handle_clone()?
            }
        };
        for (index, component) in components.iter().enumerate().skip(start) {
            let name = OsStr::new(component);
            match self.open_dir_step(&dir, name) {
                Ok(child) => {
                    self.check_not_forbidden(&child, rel)?;
                    dir = child;
                }
                Err(e) if is_absent(&e) => {
                    let child_path = &components[..=index];
                    before_create(&dir, child_path)?;
                    match dir.create_dir(name) {
                        Ok(()) => created(&dir, child_path),
                        // Re-open and type-check the winner of a creation race.
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(io_err(e, "create_dir", rel)),
                    }
                    let child = self
                        .open_dir_step(&dir, name)
                        .map_err(|e| self.step_err(e, rel))?;
                    // A component swapped in under the creation race lands
                    // here too: the re-opened child is identity-checked
                    // before anything descends through it.
                    self.check_not_forbidden(&child, rel)?;
                    dir = child;
                }
                Err(e) => return Err(self.step_err(e, rel)),
            }
        }
        Ok(())
    }

    /// One directory open on a walk: plain no-follow, or also refusing to
    /// cross a mount when this authority was told to.
    pub(in crate::rooted) fn open_dir_step(&self, dir: &D, name: &OsStr) -> io::Result<D> {
        if self.no_cross_mounts {
            dir.open_subdir_no_xdev(name)
        } else {
            dir.open_subdir(name)
        }
    }

    /// The typed form of a failed [`Self::open_dir_step`].
    pub(in crate::rooted) fn step_err(&self, e: io::Error, rel: &str) -> CheckpointError {
        if self.no_cross_mounts {
            no_xdev_err(e, rel)
        } else {
            open_subdir_err(e, rel)
        }
    }

    /// Walk all `components` to a directory handle. `Ok(None)` = an
    /// intermediate is absent. Every opened component is checked against the
    /// forbidden-identity set BEFORE the walk descends through it
    /// (enforcement lives here, in the traversal every effect funnels
    /// through; no separate preflight walk exists anywhere).
    pub(in crate::rooted) fn walk(
        &self,
        components: &[String],
        rel: &str,
    ) -> Result<Option<D>, CheckpointError> {
        // One no-follow multi-component open when nothing is forbidden (see
        // `ensure_dir_all`): on Linux the kernel refuses any symlinked
        // component and any escape in the same syscall that walks. An absent
        // chain is the answer; any OTHER failure is re-derived by the
        // component loop below so its typed error is byte-identical.
        if self.forbidden.is_empty() && !self.no_cross_mounts {
            match self.root.open_path(&as_names(components)) {
                Ok(dir) => return Ok(Some(dir)),
                Err(e) if is_absent(&e) => return Ok(None),
                Err(_) => {}
            }
        }
        let mut dir = self.root_handle_clone()?;
        for component in components {
            match self.open_dir_step(&dir, OsStr::new(component)) {
                Ok(child) => {
                    self.check_not_forbidden(&child, rel)?;
                    dir = child;
                }
                Err(e) if is_absent(&e) => return Ok(None),
                Err(e) => return Err(self.step_err(e, rel)),
            }
        }
        Ok(Some(dir))
    }

    /// [`Self::walk_parent`] one component at a time with the kernel refusing
    /// to cross any mount (`RESOLVE_NO_XDEV`); the same forbidden-identity
    /// and no-follow rules apply.
    pub(in crate::rooted) fn walk_parent_no_xdev<'a>(
        &self,
        components: &'a [String],
        rel: &str,
    ) -> Result<Option<(D, &'a str)>, CheckpointError> {
        let (parent, last) = components.split_at(components.len() - 1);
        let mut dir = self.root_handle_clone()?;
        for component in parent {
            match dir.open_subdir_no_xdev(OsStr::new(component)) {
                Ok(child) => {
                    self.check_not_forbidden(&child, rel)?;
                    dir = child;
                }
                Err(e) if is_absent(&e) => return Ok(None),
                Err(e) => return Err(no_xdev_err(e, rel)),
            }
        }
        Ok(Some((dir, last[0].as_str())))
    }

    /// Walk to the parent of the last component, returning it and the final
    /// component name.
    pub(in crate::rooted) fn walk_parent<'a>(
        &self,
        components: &'a [String],
        rel: &str,
    ) -> Result<Option<(D, &'a str)>, CheckpointError> {
        let (parent, last) = components.split_at(components.len() - 1);
        match self.walk(parent, rel)? {
            Some(dir) => Ok(Some((dir, last[0].as_str()))),
            None => Ok(None),
        }
    }

    pub(in crate::rooted) fn root_handle_clone(&self) -> Result<D, CheckpointError> {
        self.root
            .try_clone()
            .map_err(|e| io_err(e, "clone root handle", "<root>"))
    }
}

/// Borrow validated path components as `&str` names for
/// [`DirHandle::open_path`].
fn as_names(components: &[String]) -> Vec<&str> {
    components.iter().map(String::as_str).collect()
}
