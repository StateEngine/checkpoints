//! Component indexes shared by pure planning and live APFS preflight.

use std::collections::{HashMap, HashSet};

use checkpoint_format::{error::refusal, CheckpointError, JsonObject, JsonValue};
use checkpoint_fs::apfs::ApfsNamePolicy;

enum Spellings {
    One(String),
    Many(HashSet<String>),
}

impl Spellings {
    fn insert(&mut self, name: &str) {
        match self {
            Self::One(existing) if existing != name => {
                *self = Self::Many(HashSet::from([std::mem::take(existing), name.to_string()]));
            }
            Self::Many(names) => {
                names.insert(name.to_string());
            }
            Self::One(_) => {}
        }
    }

    /// Returns whether the key has no spellings left.
    fn remove(&mut self, name: &str) -> bool {
        match self {
            Self::One(existing) => existing == name,
            Self::Many(names) => {
                names.remove(name);
                if names.len() == 1 {
                    *self = Self::One(names.iter().next().unwrap().clone());
                }
                false
            }
        }
    }

    fn unique(&self) -> Result<&str, ()> {
        match self {
            Self::One(name) => Ok(name),
            Self::Many(_) => Err(()),
        }
    }
}

#[derive(Default)]
pub(crate) struct Names {
    primary: HashMap<String, Spellings>,
    uppercase: HashMap<String, Spellings>,
}

impl Names {
    pub(crate) fn insert(&mut self, policy: ApfsNamePolicy, name: &str) {
        fn add(index: &mut HashMap<String, Spellings>, key: &str, name: &str) {
            index
                .entry(key.to_string())
                .and_modify(|spellings| spellings.insert(name))
                .or_insert_with(|| Spellings::One(name.to_string()));
        }
        let key = policy.comparison_key(name);
        add(&mut self.primary, key.primary(), name);
        if let Some(upper) = key.uppercase() {
            add(&mut self.uppercase, upper, name);
        }
    }

    pub(crate) fn remove(&mut self, policy: ApfsNamePolicy, name: &str) {
        fn remove(index: &mut HashMap<String, Spellings>, key: &str, name: &str) {
            if index
                .get_mut(key)
                .is_some_and(|spellings| spellings.remove(name))
            {
                index.remove(key);
            }
        }
        let key = policy.comparison_key(name);
        remove(&mut self.primary, key.primary(), name);
        if let Some(upper) = key.uppercase() {
            remove(&mut self.uppercase, upper, name);
        }
    }

    /// A unique spelling among the siblings under both comparison keys.
    pub(crate) fn find(&self, policy: ApfsNamePolicy, name: &str) -> Result<Option<&str>, ()> {
        let key = policy.comparison_key(name);
        let primary = self
            .primary
            .get(key.primary())
            .map(Spellings::unique)
            .transpose()?;
        let uppercase = key
            .uppercase()
            .and_then(|key| self.uppercase.get(key))
            .map(Spellings::unique)
            .transpose()?;
        match (primary, uppercase) {
            (Some(a), Some(b)) if a != b => Err(()),
            (Some(found), _) | (_, Some(found)) => Ok(Some(found)),
            (None, None) => Ok(None),
        }
    }
}

pub(crate) fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

pub(crate) fn collision(path: &str, other: &str) -> CheckpointError {
    refusal(
        "files/apfs-name-collision",
        format!("APFS names at {path:?} and {other:?} collide, so nothing was changed"),
        JsonObject::from([
            ("path", JsonValue::from(path)),
            ("other", JsonValue::from(other)),
        ]),
    )
}

pub(crate) fn unproven(path: &str) -> CheckpointError {
    refusal(
        "restore/apfs-name-unproven",
        format!("could not prove the APFS name binding for {path:?}"),
        JsonObject::from([("path", JsonValue::from(path))]),
    )
}

pub(crate) fn validate_path(policy: ApfsNamePolicy, path: &str) -> Result<(), CheckpointError> {
    for part in path.split('/') {
        policy.validate_component(part)?;
    }
    checkpoint_fs::validate_rel_path(path)?;
    Ok(())
}

pub(crate) fn validate_paths<'a>(
    policy: ApfsNamePolicy,
    paths: impl IntoIterator<Item = &'a str>,
) -> Result<(), CheckpointError> {
    let mut siblings = HashMap::<&str, Names>::new();
    let mut leaves = HashSet::new();
    let mut dirs = HashSet::new();
    for path in paths {
        validate_path(policy, path)?;
        if !leaves.insert(path) || dirs.contains(path) {
            return Err(collision(path, path));
        }
        let mut parent = "";
        for (at, _) in path
            .match_indices('/')
            .chain(std::iter::once((path.len(), "")))
        {
            let here = &path[..at];
            if at < path.len() {
                if leaves.contains(here) {
                    return Err(collision(path, here));
                }
                if !dirs.insert(here) {
                    parent = here;
                    continue;
                }
            }
            let start = if parent.is_empty() {
                0
            } else {
                parent.len() + 1
            };
            let name = &path[start..at];
            let names = siblings.entry(parent).or_default();
            if let Some(other) = names.find(policy, name).map_err(|()| unproven(here))? {
                return Err(collision(here, &join(parent, other)));
            }
            names.insert(policy, name);
            parent = here;
        }
    }
    Ok(())
}

/// Every observed component, including implicit directories and special
/// entries. A path is matched by descending each uniquely named directory.
pub(crate) struct ObservedPaths {
    policy: ApfsNamePolicy,
    siblings: HashMap<String, Names>,
}

impl ObservedPaths {
    pub(crate) fn new<'a>(policy: ApfsNamePolicy, paths: impl Iterator<Item = &'a str>) -> Self {
        let mut siblings = HashMap::<String, Names>::new();
        let mut seen = HashSet::new();
        for path in paths {
            let mut parent = "";
            for (at, _) in path
                .match_indices('/')
                .chain(std::iter::once((path.len(), "")))
            {
                let here = &path[..at];
                if seen.insert(here) {
                    let start = if parent.is_empty() {
                        0
                    } else {
                        parent.len() + 1
                    };
                    siblings
                        .entry(parent.to_string())
                        .or_default()
                        .insert(policy, &path[start..at]);
                }
                parent = here;
            }
        }
        Self { policy, siblings }
    }

    pub(crate) fn find(&self, path: &str) -> Result<Option<String>, CheckpointError> {
        let mut parent = String::new();
        for part in path.split('/') {
            let Some(names) = self.siblings.get(&parent) else {
                return Ok(None);
            };
            let Some(found) = names.find(self.policy, part).map_err(|()| unproven(path))? else {
                return Ok(None);
            };
            parent = join(&parent, found);
        }
        Ok(Some(parent))
    }

    /// A proper ancestor implied by at least one of the indexed paths.
    pub(crate) fn contains_directory(&self, path: &str) -> bool {
        self.find(path)
            .is_ok_and(|found| found.is_some_and(|listed| self.siblings.contains_key(&listed)))
    }
}
