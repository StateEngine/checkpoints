//! Lexical capture boundaries and per-entry protection policy.

use checkpoint_fs::apfs::ApfsBoundaryPolicy;
use std::path::{Path, PathBuf};

/// The capture boundary: containment-computed, never string-prefixed, and
/// checked BEFORE the user's ignore set. All paths are normalized lexically at
/// construction — NOT symlink resolution (symlinks are never resolved here).
#[derive(Debug, Clone)]
pub struct Boundary {
    /// The capture root, lexically resolved.
    pub root: PathBuf,
    /// Another tool's store location, when one is declared. A capture that
    /// can swallow its own store contents is the sealing-key defect wearing
    /// different clothes; boundary name `"checkpoint-store"`.
    pub store_root: Option<PathBuf>,
    /// Declared state-lane floors living inside the root. DECLARED, never
    /// discovered; boundary name `"state-lane-floor"`.
    pub floor_paths: Vec<PathBuf>,
    /// The store directory's identity (device and inode), when the store
    /// could be opened. The walk skips any directory with this identity
    /// whatever it is called: a store named in another case on a volume that
    /// folds case (`.CHECKPOINTS` opening `.checkpoints`), or through a
    /// link or a bind mount, is still the store, while the path comparison
    /// above sees another name.
    pub store_identity: Option<checkpoint_fs::HandleIdentity>,
}

impl Boundary {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Boundary {
            root: lexical_resolve(&root.into()),
            store_root: None,
            floor_paths: Vec::new(),
            store_identity: None,
        }
    }

    /// The store at `store_root`: excluded by its lexical path and, when the
    /// directory can be opened now, by its identity
    /// ([`Boundary::store_identity`]). This one opens the store directory.
    pub fn with_store_root(mut self, store_root: impl Into<PathBuf>) -> Self {
        let store_root = store_root.into();
        self.store_identity = checkpoint_fs::PlatformRootedDir::open(&store_root)
            .ok()
            .map(|store| store.identity());
        self.store_root = Some(lexical_resolve(&store_root));
        self
    }

    pub fn with_floor_paths(mut self, floor_paths: Vec<PathBuf>) -> Self {
        self.floor_paths = floor_paths.iter().map(|p| lexical_resolve(p)).collect();
        self
    }
}

/// Lexically resolve a path: absolutize against cwd, collapse
/// `.`/`..`/duplicate separators. NEVER touches the filesystem (no symlink
/// resolution).
pub use checkpoint_fs::lexical_resolve;

/// Lexical containment: answers true for the path ITSELF,
/// which is the ordinary case — a floor is usually a file.
pub fn is_inside_dir(dir: &Path, candidate: &Path) -> bool {
    candidate.strip_prefix(dir).is_ok()
}

/// Which boundary protects this relative path, if any? Order:
/// store root first, then floors, then the VCS-metadata name scan
/// ([`VCS_METADATA_NAMES`]) over the RELATIVE components (so a directory
/// literally named `.git`, `.jj` or `.sl` anywhere in the tree is
/// protected, whatever its ancestors look like).
pub fn protected_boundary(boundary: &Boundary, rel: &str) -> Option<&'static str> {
    let candidate = join_rel(&boundary.root, rel);
    if let Some(store) = &boundary.store_root {
        if is_inside_dir(store, &candidate) {
            return Some("checkpoint-store");
        }
    }
    for floor in &boundary.floor_paths {
        if is_inside_dir(floor, &candidate) {
            return Some("state-lane-floor");
        }
    }
    checkpoint_format::layout::protected_metadata_name(rel)
}

pub use checkpoint_format::layout::{VCS_METADATA_NAMES, WORKSPACE_MARKER};

fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    for segment in rel.split('/') {
        p.push(segment);
    }
    p
}

/// The capture boundary answered for ONE new directory entry, without
/// rebuilding any path. A walk never descends into a protected directory, so
/// only the entry's own name can newly be protected; what remains is
/// whether the entry IS a declared store or floor. Equivalent, for every
/// entry a walk can meet, to [`protected_boundary`] on the same relative
/// path (a unit test pins the equivalence).
pub(super) struct Protection<'a> {
    /// The whole root lies inside the store or a floor: nothing is data.
    everything: bool,
    /// The store's / floors' paths relative to the root, `/`-joined, when
    /// they lie beneath it.
    store: Option<String>,
    floors: Vec<String>,
    extra_names: &'a [&'a str],
    apfs: Option<ApfsBoundaryPolicy>,
}

impl<'a> Protection<'a> {
    pub(super) fn new(
        boundary: &Boundary,
        extra_names: &'a [&'a str],
        apfs: Option<ApfsBoundaryPolicy>,
    ) -> Self {
        let inside = |dir: &Path, candidate: &Path| match apfs {
            Some(policy) => policy.strip_prefix(dir, candidate).is_some(),
            None => is_inside_dir(dir, candidate),
        };
        let relative = |dir: &Path| -> Option<String> {
            let rest = match apfs {
                Some(policy) => policy.strip_prefix(&boundary.root, dir)?,
                None => dir.strip_prefix(&boundary.root).ok()?,
            };
            let parts: Vec<_> = rest
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            Some(parts.join("/"))
        };
        let mut everything = false;
        let mut store = None;
        if let Some(path) = &boundary.store_root {
            if inside(path, &boundary.root) {
                everything = true;
            } else {
                store = relative(path);
            }
        }
        let mut floors = Vec::new();
        for path in &boundary.floor_paths {
            if inside(path, &boundary.root) {
                everything = true;
            } else if let Some(rel) = relative(path) {
                floors.push(rel);
            }
        }
        Protection {
            everything,
            store,
            floors,
            extra_names,
            apfs,
        }
    }

    fn covers(dir_rel: &str, rel: &str) -> bool {
        rel == dir_rel
            || (rel.len() > dir_rel.len()
                && rel.starts_with(dir_rel)
                && rel.as_bytes()[dir_rel.len()] == b'/')
    }

    /// Is the entry `name`, at relative path `rel`, protected?
    pub(super) fn protects(&self, name: &str, rel: &str) -> bool {
        if let Some(apfs) = self.apfs {
            return self.everything
                || apfs
                    .protected_boundary(rel, self.store.as_deref(), &self.floors)
                    .is_some()
                || self
                    .extra_names
                    .iter()
                    .any(|extra| apfs.names.same_component(extra, name));
        }
        self.everything
            || rel == WORKSPACE_MARKER
            || VCS_METADATA_NAMES.contains(&name)
            || self.extra_names.contains(&name)
            || self.store.as_deref().is_some_and(|s| Self::covers(s, rel))
            || self.floors.iter().any(|f| Self::covers(f, rel))
    }
}

#[cfg(test)]
mod tests {
    use super::{protected_boundary, Boundary, PathBuf, Protection};

    /// The per-entry matcher must say what the general function says for
    /// every entry a walk can meet (one whose ancestors were not protected).
    #[test]
    fn per_entry_protection_agrees_with_the_boundary_function() {
        let root = if cfg!(windows) {
            "C:\\work\\proj"
        } else {
            "/work/proj"
        };
        let join = |parts: &[&str]| -> PathBuf {
            let mut p = PathBuf::from(root);
            p.extend(parts);
            p
        };
        let parent = PathBuf::from(root).parent().unwrap().to_path_buf();
        let boundaries = vec![
            Boundary::new(root),
            Boundary::new(root).with_store_root(join(&[".checkpoints"])),
            Boundary::new(root).with_store_root(join(&["deep", "store"])),
            Boundary::new(root).with_store_root(parent.join("elsewhere")),
            Boundary::new(root).with_store_root(parent),
            Boundary::new(root).with_store_root(PathBuf::from(root)),
            Boundary::new(root).with_floor_paths(vec![join(&["floor.json"]), join(&["a", "fl"])]),
            Boundary::new(root)
                .with_store_root(join(&[".checkpoints"]))
                .with_floor_paths(vec![join(&["state"])]),
        ];
        let rels = [
            "a",
            "a/fl",
            "a/b",
            ".checkpoints",
            "deep",
            "deep/store",
            "deep/store2",
            "deep/other",
            "floor.json",
            "floor.json2",
            "state",
            "states",
            "x/.git",
            "x/.jj",
            ".sl",
            ".checkpoint-workspace",
            "x/.checkpoint-workspace",
            "x/y/.sl",
            "plain/file.txt",
        ];
        for boundary in &boundaries {
            let protection = Protection::new(boundary, &[], None);
            for rel in rels {
                // Only entries whose ancestors are unprotected are ever met.
                let mut ancestors_clear = true;
                let mut at = String::new();
                for (i, segment) in rel.split('/').enumerate() {
                    if i > 0 {
                        at.push('/');
                    }
                    at.push_str(segment);
                    let general = protected_boundary(boundary, &at).is_some();
                    if at.len() == rel.len() {
                        if ancestors_clear {
                            assert_eq!(
                                protection.protects(segment, &at),
                                general,
                                "{rel} under {boundary:?}"
                            );
                        }
                    } else if general {
                        ancestors_clear = false;
                    }
                }
            }
        }
    }
}
