//! The case rule of an APFS volume.
//!
//! Looking names up cannot prove that a volume distinguishes case: any
//! sequence of lookups can be matched by ordinary concurrent activity (an
//! atomic save, an entry renamed away and back, an update rolled back).
//! `fstatfs().f_fssubtype` is not proof either: case-sensitive APFS reports
//! 0, but XNU zero-fills the statistics and leaves 0 whenever a mount does
//! not supply a subtype, so a folding volume can read 0 too. The documented
//! answer (`VOL_CAP_FMT_CASE_SENSITIVE`, `_PC_CASE_SENSITIVE`) needs a raw
//! libc call, which this crate's unsafe policy (FS-THREAT-MODEL §6 U2) does
//! not admit outside the Windows backend. Until it does, every APFS volume
//! folds case: on a case-sensitive volume that refuses names differing
//! only in case rather than risking a collision on a folding one.

use super::StdDir;
use crate::apfs::ApfsNamePolicy;

impl StdDir {
    /// The APFS comparison policy for this held directory, or `None` when
    /// the directory is not on APFS.
    pub(crate) fn apfs_name_policy(&self) -> Option<ApfsNamePolicy> {
        let stat = rustix::fs::fstatfs(&self.file).ok()?;
        if !stat
            .f_fstypename
            .starts_with(&[b'a' as _, b'p' as _, b'f' as _, b's' as _, 0])
        {
            return None;
        }
        Some(ApfsNamePolicy::CONSERVATIVE)
    }
}
