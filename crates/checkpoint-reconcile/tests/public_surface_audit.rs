//! PUBLIC-SURFACE AUDIT: a MECHANICAL gate
//! that fails when any `pub fn` in this crate's live-chain modules calls a
//! filesystem mutation primitive through `rooted()` — so a future helper can
//! never quietly re-open the bypass.
//!
//! The audit reads THIS crate's own sources at test time and rejects:
//!   pub fn ...  { ... rooted() . <MUTATING_PRIMITIVE> ... }
//! for every mutation primitive in the list below. Sanctioned holders are
//! enumerated BY NAME — everything else fails. Pure readers (metadata,
//! walk, hash) are not primitives and stay legal anywhere.
#![cfg(test)]

use std::path::Path;

const MUTATION_PRIMITIVES: &[&str] = &[
    "ensure_dir_all",
    "ensure_dir_all_with",
    "durable_write",
    "durable_write_with_mode",
    "durable_write_replacing_with_staging_check",
    "create_symlink",
    "remove_entry",
    "remove_empty_dir",
];

/// EXEMPTIONS ARE EXACT (file, function) SITES: a name in
/// another file earns no exemption — a future `publish_effect` or
/// `resolve_for_write` in an unrelated module fails the audit like anything
/// else. NOTE: the scanner only examines `pub` functions; pub(crate)/private
/// helpers need no entry here at all. Each exemption below is a judged
/// exception with its capability note in source.
const SANCTIONED_SITES: &[(&str, &str)] = &[
    // lib.rs — LiveTreeAuthority impl: the engine door is pub(crate), the
    // identity-proof/witness fns have no tree effect.
    ("lib.rs", "from_rooted"),
    ("lib.rs", "revalidate_binding"),
    // execute/execute_restore — THE one sanctioned public live operation.
    ("execute/mod.rs", "execute_restore"),
    // execute/* phase internals are pub(crate): no entry needed. confirm_plan
    // is public but observation-only (derives announcement/assessment).
    ("execute/mod.rs", "confirm_plan"),
    // describe/intent/mod.rs — control-dir bookkeeping (handle over the CONTROL dir,
    // one pinned file; capability note in source).
    ("describe/intent/mod.rs", "record_intent"),
];

#[test]
fn no_public_function_reaches_a_mutation_primitive_unsanctioned() {
    let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut offenders: Vec<String> = Vec::new();

    for entry in [
        "lib.rs",
        "write.rs",
        "resolve.rs",
        "describe.rs",
        "describe/observation.rs",
        "describe/husks.rs",
        "describe/intent/mod.rs",
        "describe/intent/advice.rs",
        "describe/measurement.rs",
        "announce.rs",
    ] {
        let path = src_root.join(entry);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("audit: cannot read {}: {e}", path.display()));
        audit_text(
            entry,
            &text,
            MUTATION_PRIMITIVES,
            SANCTIONED_SITES,
            &mut offenders,
        );
    }
    for phase in std::fs::read_dir(src_root.join("execute")).unwrap() {
        let path = phase.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        audit_text(
            &format!("execute/{}", path.file_name().unwrap().to_string_lossy()),
            &text,
            MUTATION_PRIMITIVES,
            SANCTIONED_SITES,
            &mut offenders,
        );
    }

    assert!(
        offenders.is_empty(),
        "PUBLIC-SURFACE AUDIT FAILED — these functions reach a mutation \
         primitive through the owned handle but are neither pub(crate) nor \
         on the sanctioned executor list:\n  {}",
        offenders.join("\n  ")
    );
}

fn audit_text(
    file: &str,
    text: &str,
    primitives: &[&str],
    sanctioned_sites: &[(&str, &str)],
    offenders: &mut Vec<String>,
) {
    // Strip comments so doc mentions never trip the scan.
    let stripped = strip_comments(text);
    // Walk top-level-ish fn bodies: name captured from the signature line(s).
    let bytes = stripped.as_bytes();
    let mut i = 0usize;
    while let Some(pos) = stripped[i..].find("fn ") {
        let sig_start = i + pos;
        // Only function ITEMS with a visibility marker before them.
        let line_start = stripped[..sig_start]
            .rfind('\n')
            .map(|p| p + 1)
            .unwrap_or(0);
        let prefix = &stripped[line_start..sig_start];
        // PUBLIC only when the bare `pub` (or pub(crate) does NOT follow):
        // `pub fn` = public; `pub(crate) fn` = crate-private; anything else
        // (no marker, `fn`) = private by Rust default.
        let is_public = prefix.trim_end().ends_with("pub")
            || prefix.contains("pub\n")
            || prefix.contains("pub ")
                && !prefix[prefix.rfind("pub").unwrap()..].contains("(crate)");
        if !is_public {
            i = sig_start + 3;
            continue;
        }
        // Function name = first identifier after `fn `.
        let after_fn = &stripped[sig_start + 3..];
        let name: String = after_fn
            .chars()
            .skip_while(|c| c.is_whitespace())
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        // Body span = next balanced braces from the signature's opening brace.
        let Some(open_rel) = stripped[sig_start..].find('{') else {
            break;
        };
        let open = sig_start + open_rel;
        let mut depth = 0usize;
        let mut close = open;
        while close < bytes.len() {
            match bytes[close] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            close += 1;
        }
        let body = &stripped[open..=close.min(bytes.len() - 1)];

        // Does it touch the authority handle at all?
        let touches_handle = body.contains("rooted(") || body.contains(".rooted()");
        if touches_handle {
            for prim in primitives {
                let exempt = sanctioned_sites
                    .iter()
                    .any(|(f, n)| *f == file && *n == name);
                if body.contains(prim) && !exempt {
                    offenders.push(format!(
                        "{file}:{name} -> uses {prim} but is publicly visible \
                         (make it pub(crate) or add an exact (file, fn) entry \
                         to SANCTIONED_SITES)"
                    ));
                }
            }
        }
        i = close + 1;
    }
}

fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '/' if chars.peek() == Some(&'/') => {
                for d in chars.by_ref() {
                    if d == '\n' {
                        out.push(d);
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut depth = 1u32;
                while let Some(d) = chars.next() {
                    if d == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    } else if d == '/' && chars.peek() == Some(&'*') {
                        chars.next();
                        depth += 1;
                    }
                }
            }
            '"' => {
                out.push('"');
                let mut escaped = false;
                for d in chars.by_ref() {
                    out.push(d);
                    if escaped {
                        escaped = false;
                    } else if d == '\\' {
                        escaped = true;
                    } else if d == '"' {
                        break;
                    }
                }
            }
            other => out.push(other),
        }
    }
    out
}

// SELF-CHECK of the auditor itself (the auditor is evidence too):
#[test]
fn auditor_catches_an_offending_public_helper() {
    let text = r#"
pub fn sneaky(authority: &crate::LiveTreeAuthority) {
    authority.rooted().ensure_dir_all("x");
}
"#;
    let mut offenders = Vec::new();
    audit_text(
        "selfcheck",
        text,
        &["ensure_dir_all"],
        &[("selfcheck", "other_fn")], // no exemption for `sneaky`
        &mut offenders,
    );
    assert_eq!(offenders.len(), 1, "auditor must catch the offender");
    assert!(offenders[0].contains("sneaky"));
}

#[test]
fn auditor_ignores_pubcrate_and_exact_site_exemptions() {
    let text = r#"
pub(crate) fn fine_but_private(a: &LiveTreeAuthority) {
    a.rooted().ensure_dir_all("x");
}

pub fn sanctioned_executor(p: &Plan) {
    let r = p.authority.rooted();
    r.ensure_dir_all("y");
}
"#;
    let mut offenders = Vec::new();
    audit_text(
        "selfcheck2.rs",
        text,
        &["ensure_dir_all"],
        &[("selfcheck2.rs", "sanctioned_executor")],
        &mut offenders,
    );
    assert!(offenders.is_empty(), "{offenders:?}");
}

/// EXACT-SITE law self-check: the same NAME in a DIFFERENT file gains
/// nothing from another file's exemption.
#[test]
fn auditor_does_not_exempt_by_name_alone() {
    let text = r#"
pub fn publish_effect(p: &Plan) {
    p.authority.rooted().ensure_dir_all("z");
}
"#;
    let mut offenders = Vec::new();
    audit_text(
        "elsewhere.rs",
        text,
        &["ensure_dir_all"],
        &[("lib.rs", "publish_effect")], // exemption names a DIFFERENT file
        &mut offenders,
    );
    assert_eq!(offenders.len(), 1, "name-only reuse must be caught");
    assert!(offenders[0].contains("elsewhere.rs:publish_effect"));
}
