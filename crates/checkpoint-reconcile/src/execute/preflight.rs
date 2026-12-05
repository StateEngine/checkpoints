//! PREFLIGHT (Windows): ask the OS, before the first effect, whether the files
//! a restore must delete or overwrite can be.
//!
//! Windows refuses to delete or replace a file whose read-only attribute is
//! set, and one another program holds open without `FILE_SHARE_DELETE`. Found
//! only at the moment of the delete or the replace, either one stops the
//! restore part way: some files already switched, an interrupted restore on
//! record, the store blocked (docs/HAZARDS.md W4; PR #3 review, F1). Both are
//! facts the OS can state in advance, so the plan is refused up front, naming
//! the files, and nothing has changed.
//!
//! Read-only is stable until someone clears it. Held-open is not: a program can
//! open a file a moment after this ran. So the check runs three times, each a
//! cheap open-and-close that changes nothing: by the dry run, by the real run
//! before it asks for consent, and once more right after the rescue (which can
//! take long) and BEFORE the intent is recorded, so a file that became held
//! during the rescue still stops the restore with no record of an interruption.
//! What can still happen is a holder arriving between that last check and the
//! file's own delete: then the restore stops as before and the interrupted
//! restore is recorded and explained (`interrupted_restore_advice`).
//!
//! On Linux (and any backend with nothing to say) every probe answers `None`
//! and this module does nothing.

use checkpoint_format::{CheckpointError, ErrorKind, JsonObject, JsonValue};
use checkpoint_fs::ReplaceProbe;

use super::refuse;
use crate::announce::{Announcement, RefusalKind};
use crate::LiveTreeAuthority;

/// One file that cannot be deleted or replaced now, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BlockedFile {
    pub path: String,
    pub why: ReplaceProbe,
}

/// Ask the OS about every file the announcement says will be deleted or
/// overwritten. An entry that is gone or that this platform has no question
/// about is not blocked.
pub(crate) fn blocked_files(
    authority: &LiveTreeAuthority,
    announcement: &Announcement,
) -> Result<Vec<BlockedFile>, CheckpointError> {
    let mut paths: Vec<&str> = announcement
        .deletes
        .iter()
        .filter(|row| !row.is_link)
        .map(|row| row.path.as_str())
        .chain(
            announcement
                .overwrites
                .iter()
                .filter(|row| !row.is_link)
                .map(|row| row.path.as_str()),
        )
        .collect();
    paths.sort_unstable();
    paths.dedup();
    let mut blocked = Vec::new();
    for path in paths {
        match authority.rooted().probe_replace(path)? {
            None | Some(ReplaceProbe::Free) => {}
            Some(why) => blocked.push(BlockedFile {
                path: path.to_string(),
                why,
            }),
        }
    }
    Ok(blocked)
}

/// One thing the announcement already says the restore will refuse.
#[derive(Debug, Clone)]
pub(crate) struct KnownRefusal {
    pub path: String,
    pub kind: ErrorKind,
    pub code: &'static str,
    pub why: String,
}

/// Every refusal the announcement already knows about, in the order the
/// executor would meet them. The executor used to act on these one at a time,
/// in the middle of the run: the delete pass had already removed the unsaved
/// files under a directory when the write pass found that directory where the
/// checkpoint records a file, and refused, with an interrupted restore on
/// record (docs/HAZARDS.md H73). A refusal that is known before the first
/// effect is raised before the first effect, on every platform.
///
/// Not a refusal: a path that could not be measured but will be written
/// (`ContentUnmeasurableButWritable`), and a write whose parent is a file that
/// this same restore deletes (the parent is gone by the time the write runs).
pub(crate) fn known_refusals(
    announcement: &Announcement,
    case_insensitive: bool,
    apfs: Option<checkpoint_fs::apfs::ApfsNamePolicy>,
) -> Vec<KnownRefusal> {
    let mut out = Vec::new();
    let mut push = |path: &str, kind: ErrorKind, code: &'static str, why: String| {
        out.push(KnownRefusal {
            path: path.to_string(),
            kind,
            code,
            why,
        })
    };
    for (path, err) in &announcement.cannot_tell_deletes {
        push(
            path,
            err.kind,
            err.code,
            format!("could not be measured: {}", err.message),
        );
    }
    for (path, resolved) in &announcement.escaped_deletes {
        push(
            path,
            ErrorKind::Refusal,
            "restore/link-escape",
            format!(
                "resolves outside the restore root ({}), so it will not be deleted",
                resolved.display()
            ),
        );
    }
    for (path, boundary, resolved) in &announcement.boundary_escaped_deletes {
        push(
            path,
            ErrorKind::Refusal,
            "restore/boundary-escape",
            format!(
                "resolves inside a protected boundary ({boundary}: {}), so it will not be deleted",
                resolved.display()
            ),
        );
    }
    for path in &announcement.directory_collisions {
        push(
            path,
            ErrorKind::Refusal,
            "restore/unexpected-directory",
            "is a directory where the delete list expects a file; ckpt never removes a tree"
                .to_string(),
        );
    }
    for row in &announcement.blocked_writes {
        push(
            &row.path,
            ErrorKind::Refusal,
            "restore/directory-in-the-way",
            "is a directory where the checkpoint records a file; ckpt never removes a directory \
             tree to make room (move or remove that directory yourself)"
                .to_string(),
        );
    }
    // On a case-insensitive destination `README` on the delete list clears the
    // blocker of `readme/x`: the names are compared under NTFS's fold.
    let key = |path: &str| -> String {
        if case_insensitive {
            checkpoint_fs::ntfs::fold_for_ntfs(path)
        } else {
            path.to_string()
        }
    };
    let deleted_paths = || announcement.deletes.iter().map(|row| row.path.as_str());
    let deleted: std::collections::HashSet<String> = if apfs.is_none() {
        deleted_paths().map(key).collect()
    } else {
        deleted_paths().map(str::to_string).collect()
    };
    let apfs_deletes = apfs.map(|policy| crate::apfs::ObservedPaths::new(policy, deleted_paths()));
    for row in &announcement.write_refused {
        match &row.kind {
            RefusalKind::OutsideRoot(resolved) => push(
                &row.path,
                ErrorKind::Refusal,
                "restore/write-link-escape",
                format!(
                    "resolves outside the restore root ({}), so it will not be written",
                    resolved.display()
                ),
            ),
            RefusalKind::Boundary { boundary, resolved } => push(
                &row.path,
                ErrorKind::Refusal,
                "restore/write-boundary-escape",
                format!(
                    "resolves inside a protected boundary ({boundary}: {}), so it will not be written",
                    resolved.display()
                ),
            ),
            RefusalKind::ContentUnmeasurableButWritable(_) => {}
            RefusalKind::StructuralRefusal(err) => {
                // A file standing where a parent directory belongs is removed
                // by this restore when it is on the delete list; the write
                // that follows then succeeds. Only a refusal no delete clears
                // is raised here.
                let cleared = row
                    .path
                    .match_indices('/')
                    .any(|(at, _)| {
                        let parent = &row.path[..at];
                        if let Some(paths) = &apfs_deletes {
                            paths.find(parent).ok().flatten().is_some_and(|matched| {
                                deleted.contains(&matched)
                            })
                        } else {
                            deleted.contains(&key(parent))
                        }
                    });
                if !cleared {
                    push(
                        &row.path,
                        err.kind,
                        err.code,
                        format!("cannot be written: {}", err.message),
                    );
                }
            }
        }
    }
    out
}

/// The refusal for a non-empty [`known_refusals`], pure so it is tested on
/// every platform. Names every path and says nothing was changed.
pub(crate) fn known_refusal_error(rows: &[KnownRefusal]) -> CheckpointError {
    const SHOWN: usize = 20;
    let mut lines: Vec<String> = rows
        .iter()
        .take(SHOWN)
        .map(|row| format!("  {}  ({})", row.path.escape_debug(), row.why))
        .collect();
    if rows.len() > SHOWN {
        lines.push(format!(
            "  ...and {} more (all are in --json)",
            rows.len() - SHOWN
        ));
    }
    let detail_rows: Vec<JsonValue> = rows
        .iter()
        .map(|row| {
            JsonValue::Object(JsonObject::from([
                ("path", JsonValue::from(row.path.as_str())),
                ("code", JsonValue::from(row.code)),
                ("why", JsonValue::from(row.why.as_str())),
            ]))
        })
        .collect();
    let first = &rows[0];
    CheckpointError::new(
        first.kind,
        first.code,
        format!(
            "this restore would stop part way: {} path(s) cannot be handled, so nothing was \
             changed:\n{}\nfix these and run the restore again",
            rows.len(),
            lines.join("\n"),
        ),
        JsonObject::from([("paths", JsonValue::Array(detail_rows))]),
    )
}

/// Refuse when any file the restore must replace or delete cannot be, or when
/// the announcement already holds a refusal. Nothing has changed when this
/// returns an error.
pub(super) fn refuse_if_blocked(
    authority: &LiveTreeAuthority,
    announcement: &Announcement,
) -> Result<(), CheckpointError> {
    // Case-insensitive where the destination filesystem says so (NTFS on
    // Windows; FAT, exFAT, SMB, NTFS or a casefold root on Linux: W24).
    let known = known_refusals(
        announcement,
        authority.name_semantics().case_insensitive,
        authority.apfs_names(),
    );
    if !known.is_empty() {
        return Err(known_refusal_error(&known));
    }
    let blocked = blocked_files(authority, announcement)?;
    if blocked.is_empty() {
        Ok(())
    } else {
        Err(blocked_refusal(&blocked))
    }
}

fn why_text(why: ReplaceProbe) -> &'static str {
    match why {
        ReplaceProbe::ReadOnly => "read-only: clear the attribute with `attrib -R` on it",
        ReplaceProbe::HeldOpen => {
            "held open by another program (one that is writing to it, or that does not allow it to be replaced): close that program"
        }
        ReplaceProbe::Denied => {
            "this account is denied delete or write access to it (check its permissions); ckpt asks for both before it replaces a file"
        }
        ReplaceProbe::Free => "free",
    }
}

fn why_code(why: ReplaceProbe) -> &'static str {
    match why {
        ReplaceProbe::ReadOnly => "read-only",
        ReplaceProbe::HeldOpen => "held-open",
        ReplaceProbe::Denied => "denied",
        ReplaceProbe::Free => "free",
    }
}

/// The refusal, pure so it is tested on every platform. Names every file and
/// what to do about each; the restore has not started.
pub(crate) fn blocked_refusal(blocked: &[BlockedFile]) -> CheckpointError {
    const SHOWN: usize = 20;
    let mut lines: Vec<String> = blocked
        .iter()
        .take(SHOWN)
        .map(|file| format!("  {}  ({})", file.path.escape_debug(), why_text(file.why)))
        .collect();
    if blocked.len() > SHOWN {
        lines.push(format!(
            "  ...and {} more (all are in --json)",
            blocked.len() - SHOWN
        ));
    }
    let rows: Vec<JsonValue> = blocked
        .iter()
        .map(|file| {
            JsonValue::Object(JsonObject::from([
                ("path", JsonValue::from(file.path.as_str())),
                ("why", JsonValue::from(why_code(file.why))),
            ]))
        })
        .collect();
    refuse(
        "restore/files-blocked",
        format!(
            "{} file(s) this restore must replace or delete cannot be changed right now, so \
             nothing was changed:\n{}\nfix these and run the restore again. ckpt does not clear \
             attributes or close programs for you. A program can still open a file after this \
             check; if that happens the restore stops part way and the refusal then says how to \
             go on",
            blocked.len(),
            lines.join("\n"),
        ),
        JsonObject::from([("files", JsonValue::Array(rows))]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusal_names_every_file_and_what_to_do_and_changes_nothing() {
        let blocked = vec![
            BlockedFile {
                path: "a/ro.txt".into(),
                why: ReplaceProbe::ReadOnly,
            },
            BlockedFile {
                path: "held.txt".into(),
                why: ReplaceProbe::HeldOpen,
            },
        ];
        let error = blocked_refusal(&blocked);
        assert_eq!(error.code, "restore/files-blocked");
        assert!(error.message.contains("a/ro.txt"), "{}", error.message);
        assert!(error.message.contains("attrib -R"), "{}", error.message);
        assert!(error.message.contains("held.txt"), "{}", error.message);
        assert!(
            error.message.contains("close that program"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("nothing was changed"),
            "{}",
            error.message
        );
        let rows = error
            .detail
            .get("files")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn a_long_list_is_cut_in_the_text_and_whole_in_the_detail() {
        let blocked: Vec<BlockedFile> = (0..25)
            .map(|i| BlockedFile {
                path: format!("f{i:02}.txt"),
                why: ReplaceProbe::ReadOnly,
            })
            .collect();
        let error = blocked_refusal(&blocked);
        assert!(error.message.contains("and 5 more"), "{}", error.message);
        assert!(!error.message.contains("f24.txt"));
        let rows = error
            .detail
            .get("files")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(rows.len(), 25);
    }

    // ---- known refusals (docs/HAZARDS.md H73) ----

    use crate::announce::{BlockedWrite, DeleteRow, RefusedWrite};
    use std::path::PathBuf;

    fn structural(path: &str) -> RefusedWrite {
        RefusedWrite {
            path: path.into(),
            kind: RefusalKind::StructuralRefusal(checkpoint_format::error::refusal(
                "fs/type-mismatch",
                "expected directory, found non-directory component",
                JsonObject::new(),
            )),
        }
    }

    fn delete_row(path: &str) -> DeleteRow {
        DeleteRow {
            path: path.into(),
            resolved: PathBuf::from(path),
            size: 1,
            is_link: false,
        }
    }

    fn only(announcement: &Announcement) -> KnownRefusal {
        let mut rows = known_refusals(announcement, false, None);
        assert_eq!(rows.len(), 1, "{rows:?}");
        rows.remove(0)
    }

    #[test]
    fn a_clean_announcement_holds_no_refusal() {
        assert!(known_refusals(&Announcement::default(), false, None).is_empty());
    }

    #[test]
    fn every_refusal_the_announcement_names_is_found_with_the_code_the_executor_used() {
        let mut a = Announcement::default();
        a.blocked_writes.push(BlockedWrite {
            path: "README".into(),
            resolved: PathBuf::from("/r/README"),
        });
        let row = only(&a);
        assert_eq!(
            (row.path.as_str(), row.code),
            ("README", "restore/directory-in-the-way")
        );

        let mut a = Announcement::default();
        a.directory_collisions.push("d".into());
        assert_eq!(only(&a).code, "restore/unexpected-directory");

        let mut a = Announcement::default();
        a.escaped_deletes.push(("e".into(), PathBuf::from("/out")));
        assert_eq!(only(&a).code, "restore/link-escape");

        let mut a = Announcement::default();
        a.boundary_escaped_deletes
            .push(("b".into(), ".git".into(), PathBuf::from("/r/.git")));
        assert_eq!(only(&a).code, "restore/boundary-escape");

        let mut a = Announcement::default();
        a.write_refused.push(RefusedWrite {
            path: "o".into(),
            kind: RefusalKind::OutsideRoot(PathBuf::from("/out")),
        });
        assert_eq!(only(&a).code, "restore/write-link-escape");

        let mut a = Announcement::default();
        a.write_refused.push(RefusedWrite {
            path: "w".into(),
            kind: RefusalKind::Boundary {
                boundary: ".git".into(),
                resolved: PathBuf::from("/r/.git/w"),
            },
        });
        assert_eq!(only(&a).code, "restore/write-boundary-escape");

        let mut a = Announcement::default();
        a.cannot_tell_deletes.push((
            "c".into(),
            checkpoint_format::error::refusal("EACCES", "denied", JsonObject::new()),
        ));
        let row = only(&a);
        assert_eq!(row.code, "EACCES", "the raw error passes through");
        assert!(row.why.contains("denied"), "{}", row.why);

        let mut a = Announcement::default();
        a.write_refused.push(structural("s/f"));
        assert_eq!(only(&a).code, "fs/type-mismatch");
    }

    #[test]
    fn an_unmeasurable_file_that_will_be_written_is_not_a_refusal() {
        let mut a = Announcement::default();
        a.write_refused.push(RefusedWrite {
            path: "unreadable".into(),
            kind: RefusalKind::ContentUnmeasurableButWritable(checkpoint_format::error::refusal(
                "EACCES",
                "no read",
                JsonObject::new(),
            )),
        });
        assert!(known_refusals(&a, false, None).is_empty());
    }

    /// A file where a parent directory belongs is removed by this very restore
    /// when it is on the delete list: the write that follows succeeds (real
    /// run measured), so the announcement's "will NOT be written" is not a
    /// refusal. When no delete clears it, it is.
    #[test]
    fn a_blocking_parent_that_this_restore_deletes_is_not_a_refusal() {
        let mut a = Announcement::default();
        a.write_refused.push(structural("a/b"));
        a.deletes.push(delete_row("a"));
        assert!(known_refusals(&a, false, None).is_empty());

        // deeper path, the file two levels up
        let mut a = Announcement::default();
        a.write_refused.push(structural("a/b/c"));
        a.deletes.push(delete_row("a"));
        assert!(known_refusals(&a, false, None).is_empty());

        // an unrelated delete clears nothing
        let mut a = Announcement::default();
        a.write_refused.push(structural("a/b"));
        a.deletes.push(delete_row("x"));
        assert_eq!(known_refusals(&a, false, None).len(), 1);

        // the path itself on the delete list is no parent
        let mut a = Announcement::default();
        a.write_refused.push(structural("a/b"));
        a.deletes.push(delete_row("a/b"));
        assert_eq!(known_refusals(&a, false, None).len(), 1);

        // a different directory that merely starts with the same letters
        let mut a = Announcement::default();
        a.write_refused.push(structural("ab/c"));
        a.deletes.push(delete_row("a"));
        assert_eq!(known_refusals(&a, false, None).len(), 1);
    }

    /// On a case-insensitive destination (Windows) `README` on the delete list
    /// clears the blocker of `readme/x`: it is the same name. Measured end to
    /// end by `windows_destructive` and `restore_type_conflict` (the restore
    /// deletes `README`, then writes `readme/x`). Where names are case
    /// sensitive the two are different entries and nothing is cleared.
    #[test]
    fn the_parent_exception_folds_case_only_on_a_case_insensitive_destination() {
        let mut a = Announcement::default();
        a.write_refused.push(structural("readme/x"));
        a.deletes.push(delete_row("README"));
        assert!(known_refusals(&a, true, None).is_empty());
        assert_eq!(known_refusals(&a, false, None).len(), 1);
        // the fold is the one the planner uses: a final sigma pairs with sigma
        let mut a = Announcement::default();
        a.write_refused.push(structural("\u{3b1}\u{3c3}/x"));
        a.deletes.push(delete_row("\u{391}\u{3a3}"));
        assert!(known_refusals(&a, true, None).is_empty());
        assert_eq!(known_refusals(&a, false, None).len(), 1);
    }

    #[test]
    fn the_refusal_names_every_path_says_nothing_changed_and_takes_the_first_code() {
        let mut a = Announcement::default();
        a.cannot_tell_deletes.push((
            "c.txt".into(),
            checkpoint_format::error::refusal("EACCES", "denied", JsonObject::new()),
        ));
        a.blocked_writes.push(BlockedWrite {
            path: "README".into(),
            resolved: PathBuf::from("/r/README"),
        });
        let rows = known_refusals(&a, false, None);
        assert_eq!(rows.len(), 2);
        let error = known_refusal_error(&rows);
        assert_eq!(error.code, "EACCES", "the first row decides the code");
        assert!(error.message.contains("c.txt"), "{}", error.message);
        assert!(error.message.contains("README"), "{}", error.message);
        assert!(
            error.message.contains("nothing was changed"),
            "{}",
            error.message
        );
        let detail = error
            .detail
            .get("paths")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(detail.len(), 2);
    }

    #[test]
    fn a_long_list_of_refusals_is_cut_in_the_text_and_whole_in_the_detail() {
        let rows: Vec<KnownRefusal> = (0..21)
            .map(|i| KnownRefusal {
                path: format!("d{i:02}"),
                kind: ErrorKind::Refusal,
                code: "restore/directory-in-the-way",
                why: "x".into(),
            })
            .collect();
        let error = known_refusal_error(&rows);
        assert!(error.message.contains("d19"), "{}", error.message);
        assert!(!error.message.contains("d20"), "{}", error.message);
        assert!(error.message.contains("and 1 more"), "{}", error.message);
        let detail = error
            .detail
            .get("paths")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(detail.len(), 21);

        // Exactly the cut: all twenty are shown and no "more" line is added.
        let error = known_refusal_error(&rows[..20]);
        assert!(error.message.contains("d19"), "{}", error.message);
        assert!(!error.message.contains("more"), "{}", error.message);
    }
}
