//! Private compatibility names for capture-owned ignore and selection policy.

pub(crate) fn is_ignored(rel_path: &str, patterns: &[String]) -> bool {
    patterns
        .iter()
        .any(|pattern| checkpoint_capture::ignore_matches(rel_path, pattern))
}
