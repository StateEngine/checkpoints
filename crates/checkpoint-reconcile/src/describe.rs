//! Live restore description, durable intent, and stable measurement.

mod husks;
mod intent;
mod measurement;
mod observation;

pub use husks::{apply_emptied_report, derive_emptied_directories, EmptiedReport};
pub use intent::{
    inspect_intent, inspect_intent_at, inspect_intent_in_store, inspect_intent_no_follow,
    interrupted_restore_advice, record_intent, record_intent_at, release_record_by_hand,
    unreadable_intent_advice, AnnouncedTotals, BlockedAdvice, Lineage, RescueNote,
    RestoreInspection, RestoreIntent, RestorePhase, RestoreTarget, RECORD_TYPE,
    RESTORE_INTENT_FILE, VERB_LOAD, VERB_RESTORE_FILES, VERB_TAKE,
};
pub use measurement::{measure_content, MeasurementFailure};
pub(crate) use observation::skipped_write_paths;
pub use observation::{describe_delete_set, describe_write_set, WriteDescription};
