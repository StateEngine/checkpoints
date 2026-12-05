#![cfg(test)]

mod write_tests {
    use std::path::{Path, PathBuf};

    use crate::write::WriteResolution;
    use crate::LiveTreeAuthority;

    struct TempRoot(PathBuf);
    impl TempRoot {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir()
                .join(format!("ckpt-restore-write-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            TempRoot(p)
        }
    }
    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn authority(root: &Path) -> LiveTreeAuthority {
        let rooted = checkpoint_fs::PlatformRootedDir::open(root).unwrap();
        LiveTreeAuthority::from_rooted(rooted, root).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn create_through_link_to_absent_target_escapes_at_ancestor() {
        // THE LAW THIS EXISTS FOR: mkdir -p through a link pointing at a
        // not-yet-existing directory CREATES it outside the root. The
        // ancestor check must speak BEFORE any mkdir runs.
        let t = TempRoot::new("ancestor-escape");
        let outside =
            std::env::temp_dir().join(format!("ckpt-restore-write-outside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&outside);
        // inner -> outside (an EXISTING outside directory; the swap IS the
        // scenario). Parent inner/deep is absent, so creation is needed and
        // the deepest-existing-ancestor check must speak FIRST.
        let _ = std::fs::remove_dir_all(t.0.join("inner"));
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, t.0.join("inner")).unwrap();

        let auth = authority(&t.0);
        // PHASE 1 — OBSERVE (dry-run safe): reports NeedsCreate, touches
        // nothing, refuses nothing on absent chains.
        // R-G4-1: observation REFUSES too — the handle walk sees the
        // swapped parent immediately; nothing is created, ever.
        match crate::write::observe_for_write(&auth, "inner/deep/file.txt", None, &[]).unwrap() {
            WriteResolution::Refused { error } => {
                assert_eq!(error.code, "fs/type-mismatch")
            }
            other => panic!("expected refused at observation, got {other:?}"),
        }
        // PHASE 2 — CREATE (post-consent): resolve_for_write's mutating arm
        // (crate-private; reachable only via the executor) re-witnesses every
        // component on descent and creates through THE HANDLE — here driven
        // directly because this test lives INSIDE the crate. The link swap
        // is a TYPED refusal; typed-law assertion: CODE EQUALITY, not
        // substring.
        match crate::write::resolve_for_write(&auth, "inner/deep/file.txt", None, &[], &|parent| {
            auth.rooted().ensure_dir_all(parent)
        }) {
            Ok(crate::write::WriteResolution::Refused { error }) => {
                assert_eq!(error.code, "fs/type-mismatch")
            }
            other => panic!("creation through a swapped parent must refuse: {other:?}"),
        }
        // AND nothing was created through the link.
        assert!(
            std::fs::read_dir(&outside).unwrap().count() == 0,
            "the guard must run before mkdir creates through the link"
        );
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn ordinary_create_inside_root_is_ok_and_creates_parents() {
        let t = TempRoot::new("create-ok");
        let auth = authority(&t.0);
        let resolved =
            match crate::write::resolve_for_write(&auth, "a/b/c.txt", None, &[], &|parent| {
                auth.rooted().ensure_dir_all(parent)
            })
            .unwrap()
            {
                WriteResolution::Ok { resolved, .. } => resolved,
                other => panic!("expected ok, got {other:?}"),
            };
        // The authority resolves through the real path (on Windows the
        // verbatim \?\ form); compare against it, not the spelled path.
        assert_eq!(
            resolved,
            std::fs::canonicalize(&t.0).unwrap().join("a/b/c.txt")
        );
        // The parent chain now REALLY exists and resolves inside.
        assert!(t.0.join("a/b").is_dir());
        assert!(resolved.starts_with(std::fs::canonicalize(&t.0).unwrap()));
    }

    #[test]
    fn boundaries_hold_for_writes() {
        let t = TempRoot::new("write-boundaries");
        let auth = authority(&t.0);
        std::fs::create_dir_all(t.0.join(".git/hooks")).unwrap();
        assert!(matches!(
            crate::write::resolve_for_write(&auth, ".git/hooks/pre-commit", None, &[], &|parent| {
                auth.rooted().ensure_dir_all(parent)
            }).unwrap(),
            WriteResolution::Protected { boundary, .. } if boundary == ".git"
        ));
        // Escaped via an existing sibling link at a parent name.
        #[cfg(unix)]
        {
            let outside =
                std::env::temp_dir().join(format!("ckpt-restore-wb-out-{}", std::process::id()));
            std::fs::create_dir_all(&outside).unwrap();
            std::os::unix::fs::symlink(&outside, t.0.join("leak")).unwrap();
            match crate::write::observe_for_write(&auth, "leak/x.txt", None, &[]).unwrap() {
                // R-G4-1: symlink descent is a TYPED refusal, not an
                // escaped classification (the handle never reveals where
                // the link lands; refusing is stronger than classifying).
                WriteResolution::Refused { error } => {
                    assert_eq!(error.code, "fs/type-mismatch");
                }
                other => panic!("expected refused, got {other:?}"),
            }
            let _ = std::fs::remove_dir_all(&outside);
        }
    }
}
