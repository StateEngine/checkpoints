//! checkpoint-capture — stable FILES capture.
//!
//! Walks a project root through [`checkpoint_fs::RootedDir`] rooted
//! authority and produces the FILES lane payload envelope.
//!
//! Guarantees:
//! - `.ckptignore` parse + match semantics (`ignore` module; NOT gitignore).
//! - boundary-before-ignore precedence: store-root containment, declared
//!   floor paths and any `.git` path segment are excluded BEFORE the user's
//!   ignore set is consulted, so an ignore negation can never pull a
//!   protected path back into a capture.
//! - links captured as `{path, kind:"link", target}` never followed; special
//!   files named in `skipped` with their WHAT (`fifo`/`socket`/…); no
//!   directory entries anywhere.
//! - mode captured only where observable, masked `0o7777`
//!   ([`checkpoint_fs::MODE_MASK`]), NEVER folded into any digest; NO mtime.
//! - 256 MiB per-file cap checked against the FRESH handle stat before read
//!   (`files/file-too-large`, detail `{path,size,limit,remedy}`) — a FILES
//!   cap, never a global CAS cap.
//! - envelope shape `{root_id, captured_at, ignore:{source,patterns},
//!   scope? (omitted entirely when whole-root), entries, skipped}` with
//!   entries/skipped sorted by path.
//!
//! Safety properties beyond the basic walk:
//! - **stable capture** ([`stable_read`]): open through rooted authority →
//!   inspect handle identity/type/size → stream-hash under the ceiling →
//!   re-inspect THE SAME HANDLE → retry up to 3 times → refuse
//!   `files/changed-during-capture`. The recorded size is the length
//!   actually hashed, never the walk-time size. Unreachable on quiescent
//!   inputs.
//! - **fresh content**: capture and hash APIs read every selected file.
//!   Matching metadata never supplies a digest; blob reuse follows hashing.
//! - **bounded walk** ([`walk`]): explicit depth/count budgets whose breach
//!   refuses `files/walk-budget-exceeded`.
//! - **UTF-16 sort order**, independent of any locale: both
//!   `entries` and `skipped` sort by UTF-16 code-unit order
//!   ([`utf16_code_unit_cmp`]).

#![forbid(unsafe_code)]

pub mod ignore;
pub mod payload;
mod pipeline;
mod size_report;
pub mod stable_read;
pub mod stat_cache;
pub mod state;
pub use state::{
    capture_floor_cursors, plan_floor_capture, BARRIER_ASSEMBLAGE, BARRIER_SNAPSHOT, FLOOR_READ,
    FLOOR_UNREADABLE, STATE_CODEC_VERSION, STATE_LANE, STATE_REPORT_ONLY, STATE_RESTORABLE,
};
pub mod walk;

pub use ignore::{
    ignore_matches, in_selection, in_selection_for, is_ignored, parse_ignore, read_ignore,
    IgnoreSet, IGNORE_FILE,
};
pub use payload::{
    capture_files, capture_files_cached, capture_notices, is_legacy_root_identity, iso8601_utc,
    legacy_root_identity, normalize_scope_selectors, root_identity, CaptureOutcome, CaptureRequest,
    CaptureSink, MemorySink, Notice, NoticeRow,
};
pub use size_report::{size_report, SizeCategory, SizeReport, SizeReportRequest, SizeSuggestion};
pub use stable_read::{
    read_for_capture, RaceProbe, MAX_CAPTURE_FILE_BYTES, MAX_STABILITY_ATTEMPTS,
};
pub use stat_cache::{
    cache_file_for, hash_files_cached, hash_files_cached_stamped, StatCache, StatCacheOptions,
    StatStamp, DEFAULT_RACY_MARGIN,
};
pub use walk::{
    observe_tree, walk_tree, walk_tree_strict, Boundary, ObserveOptions, ObservedWalk, PrunedRow,
    SkippedRow, UnreadableRow, WalkBudgets, WalkEntryKind, WalkOutput, WalkedEntry,
};

/// Sort two paths by UTF-16 code-unit order, independent of any locale. It
/// is also the order every JSON consumer comparing
/// byte-wise canonical encodings sees. Non-ASCII names therefore sort by
/// code point, not by collation ("Z" < "a" < "ä" < "文").
pub fn utf16_code_unit_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    // For ASCII the two orders coincide, and almost every path is ASCII:
    // compare bytes (a vectorized memcmp) instead of re-encoding.
    if a.is_ascii() && b.is_ascii() {
        return a.as_bytes().cmp(b.as_bytes());
    }
    a.encode_utf16().cmp(b.encode_utf16())
}
