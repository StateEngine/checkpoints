//! Compiled literal and wildcard matching with bounded reusable scratch.

use checkpoint_fs::apfs::ApfsNamePolicy;

pub(super) fn apfs_text(policy: ApfsNamePolicy, text: &str) -> String {
    let key = policy.comparison_key(text);
    key.uppercase().unwrap_or_else(|| key.primary()).to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    Lit(char),
    Star,
    Globstar,
}

/// One pattern, compiled. The leading/trailing `/` strip happens here, once.
#[derive(Debug, Clone)]
pub(super) struct Compiled {
    anchored: bool,
    all_descendants: bool,
    kind: Kind,
}

#[derive(Debug, Clone)]
enum Kind {
    /// A degenerate body (`""`, `/`, `//`): matches nothing.
    Never,
    /// No `*` at all: matched by name/segment on the raw bytes, with no
    /// allocation and no automaton.
    Literal(String),
    /// Contains `*`: the canonical token stream. `needle` is its longest run
    /// of adjacent literals (empty if none); every match must contain it as a
    /// substring, so a path without it is rejected before any automaton runs.
    Wild {
        toks: Vec<Tok>,
        lit_count: usize,
        needle: String,
    },
}

impl Compiled {
    pub(super) fn new(pattern: &str) -> Self {
        Self::compile(pattern, None)
    }

    pub(super) fn for_apfs(pattern: &str, policy: ApfsNamePolicy) -> Self {
        Self::compile(pattern, Some(policy))
    }

    fn compile(pattern: &str, apfs: Option<ApfsNamePolicy>) -> Self {
        let anchored = pattern.starts_with('/');
        // One leading `/` and one trailing `/` stripped, each AT MOST once —
        // `replace(/^\//u)` / `replace(/\/$/u)` semantics, not `trim_matches`.
        let body = pattern.strip_prefix('/').unwrap_or(pattern);
        let body = body.strip_suffix('/').unwrap_or(body);
        let kind = if body.is_empty() {
            Kind::Never
        } else if !body.contains('*') {
            let literal = match apfs {
                Some(policy) => body
                    .split('/')
                    .map(|part| apfs_text(policy, part))
                    .collect::<Vec<_>>()
                    .join("/"),
                None => body.to_string(),
            };
            Kind::Literal(literal)
        } else {
            let mut toks = compile_body(body);
            if let Some(policy) = apfs {
                // Normalize literal runs after parsing the glob operators.
                // An ignored Unicode character between stars cannot turn
                // two component-local stars into a globstar.
                let mut literal = String::new();
                let mut normalized = Vec::new();
                for token in toks {
                    if let Tok::Lit(ch) = token {
                        if ch != '/' {
                            literal.push(ch);
                            continue;
                        }
                    }
                    normalized.extend(apfs_text(policy, &literal).chars().map(Tok::Lit));
                    literal.clear();
                    normalized.push(token);
                }
                normalized.extend(apfs_text(policy, &literal).chars().map(Tok::Lit));
                toks = normalized;
            }
            let lit_count = toks.iter().filter(|t| matches!(t, Tok::Lit(_))).count();
            let (mut best, mut run) = (String::new(), String::new());
            for tok in &toks {
                match tok {
                    Tok::Lit(c) => run.push(*c),
                    _ => {
                        if run.len() > best.len() {
                            best = std::mem::take(&mut run);
                        }
                        run.clear();
                    }
                }
            }
            if run.len() > best.len() {
                best = run;
            }
            Kind::Wild {
                toks,
                lit_count,
                needle: best,
            }
        };
        // In restore mode a matched directory protects its entire subtree.
        // Exact capture keeps the legacy regexp descendant tail.
        Compiled {
            anchored,
            all_descendants: apfs.is_some(),
            kind,
        }
    }

    pub(super) fn matches(&self, rel_path: &str) -> bool {
        match &self.kind {
            Kind::Never => false,
            Kind::Literal(lit) => {
                literal_matches(rel_path, lit, self.anchored, self.all_descendants)
            }
            Kind::Wild {
                toks,
                lit_count,
                needle,
            } => {
                if !needle.is_empty() && !rel_path.contains(needle.as_str()) {
                    return false;
                }
                WILD_SCRATCH.with(|cell| {
                    let mut guard = cell.borrow_mut();
                    let Scratch { chars, cur, next } = &mut *guard;
                    if rel_path.is_ascii() {
                        wild_matches(
                            toks,
                            *lit_count,
                            rel_path.as_bytes(),
                            self.anchored,
                            self.all_descendants,
                            cur,
                            next,
                        )
                    } else {
                        chars.clear();
                        chars.extend(rel_path.chars());
                        wild_matches(
                            toks,
                            *lit_count,
                            chars,
                            self.anchored,
                            self.all_descendants,
                            cur,
                            next,
                        )
                    }
                })
            }
        }
    }
}

/// Reusable buffers for the wildcard automaton, so the hot loop allocates
/// only while a thread's buffers are still growing to the longest path.
#[derive(Default)]
struct Scratch {
    chars: Vec<char>,
    cur: Vec<bool>,
    next: Vec<bool>,
}

thread_local! {
    static WILD_SCRATCH: std::cell::RefCell<Scratch> = std::cell::RefCell::new(Scratch::default());
}

fn is_line_terminator(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

/// Does a line terminator START at byte `i`? `bytes` begins on a char
/// boundary, so an `0xE2` is always a lead byte: U+2028/U+2029 are exactly
/// `E2 80 A8` / `E2 80 A9`.
fn line_terminator_at(bytes: &[u8], i: usize) -> bool {
    match bytes[i] {
        b'\n' | b'\r' => true,
        0xE2 => bytes.get(i + 1) == Some(&0x80) && matches!(bytes.get(i + 2), Some(0xA8 | 0xA9)),
        _ => false,
    }
}

fn has_line_terminator(bytes: &[u8]) -> bool {
    (0..bytes.len()).any(|i| line_terminator_at(bytes, i))
}

/// A pattern with no `*`: the thing named by `lit` (plus everything below
/// it). Unanchored, it may begin at the start of the path or after any `/`
/// that is not preceded by a line terminator (the `(?:.*/)?` prefix
/// cannot cross one). It must end at the end of the path or at a `/`.
/// APFS restore's walker prunes the whole matched subtree, so its full-path
/// matcher accepts every descendant. Exact mode keeps the `(?:/.*)?` tail.
fn literal_matches(path: &str, lit: &str, anchored: bool, all_descendants: bool) -> bool {
    let (p, l) = (path.as_bytes(), lit.as_bytes());
    if l.len() > p.len() {
        return false;
    }
    let mut start = 0;
    loop {
        if p[start..].starts_with(l) {
            let end = start + l.len();
            if end == p.len()
                || (p[end] == b'/' && (all_descendants || !has_line_terminator(&p[end + 1..])))
            {
                return true;
            }
        }
        if anchored {
            return false;
        }
        // Next legal start: just after the next `/`, unless a line
        // terminator comes first (then no later start is legal).
        let mut i = start;
        start = loop {
            if i >= p.len() {
                return false;
            }
            if p[i] == b'/' {
                break i + 1;
            }
            if line_terminator_at(p, i) {
                return false;
            }
            i += 1;
        };
        if l.len() > p.len() - start {
            return false;
        }
    }
}

fn compile_body(body: &str) -> Vec<Tok> {
    let mut toks = Vec::new();
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '*' {
            let mut run = 1usize;
            while chars.peek() == Some(&'*') {
                chars.next();
                run += 1;
            }
            if run == 1 {
                toks.push(Tok::Star);
            } else {
                // Pairs tokenize as `.*`; adjacent `.*` pieces are
                // identical to one. An odd run leaves one final `[^/]*`,
                // whose line-terminator behavior remains significant.
                toks.push(Tok::Globstar);
                if run % 2 == 1 {
                    toks.push(Tok::Star);
                }
            }
        } else {
            toks.push(Tok::Lit(c));
        }
    }
    toks
}

/// One subject unit: a byte (ASCII path) or a char (anything else).
trait Unit: Copy {
    fn is_slash(self) -> bool;
    fn is_terminator(self) -> bool;
    fn is_char(self, c: char) -> bool;
}

impl Unit for u8 {
    fn is_slash(self) -> bool {
        self == b'/'
    }
    fn is_terminator(self) -> bool {
        matches!(self, b'\n' | b'\r')
    }
    fn is_char(self, c: char) -> bool {
        u32::from(self) == u32::from(c)
    }
}

impl Unit for char {
    fn is_slash(self) -> bool {
        self == '/'
    }
    fn is_terminator(self) -> bool {
        is_line_terminator(self)
    }
    fn is_char(self, c: char) -> bool {
        self == c
    }
}

/// The NFA over the canonical tokens, exactly as before but over reusable
/// buffers. Every literal consumes one unit, so a path shorter than the
/// literal count cannot match; after star-run canonicalization the work is
/// `tokens * len`, independent of the accepted ignore-file byte ceiling.
fn wild_matches<U: Unit>(
    toks: &[Tok],
    lit_count: usize,
    text: &[U],
    anchored: bool,
    all_descendants: bool,
    cur: &mut Vec<bool>,
    next: &mut Vec<bool>,
) -> bool {
    let len = text.len();
    if lit_count > len {
        return false;
    }
    // Unanchored patterns get the `(?:.*/)?` prefix: they may start after any
    // `/` that no line terminator precedes. Anchored ones start at the root.
    // The union of all legal starts is one NFA initial state.
    cur.clear();
    cur.resize(len + 1, false);
    cur[0] = true;
    if !anchored {
        for j in 1..=len {
            let prev = text[j - 1];
            if prev.is_terminator() {
                break;
            }
            if prev.is_slash() {
                cur[j] = true;
            }
        }
    }
    for token in toks {
        next.clear();
        next.resize(len + 1, false);
        match token {
            Tok::Lit(want) => {
                for index in 0..len {
                    if cur[index] && text[index].is_char(*want) {
                        next[index + 1] = true;
                    }
                }
            }
            Tok::Star | Tok::Globstar => {
                let star = matches!(token, Tok::Star);
                let mut open = false;
                for index in 0..=len {
                    if cur[index] {
                        open = true;
                    }
                    if open {
                        next[index] = true;
                    }
                    if index < len {
                        let c = text[index];
                        if (star && c.is_slash()) || (!star && c.is_terminator()) {
                            open = false;
                        }
                    }
                }
            }
        }
        std::mem::swap(cur, next);
        if !cur.iter().any(|&reachable| reachable) {
            return false;
        }
    }
    // In exact capture the legacy `(?:/.*)?` tail stops at a line terminator.
    let last_terminator = if all_descendants {
        None
    } else {
        text.iter().rposition(|c| c.is_terminator())
    };
    (0..=len).any(|end| {
        cur[end]
            && (end == len
                || (text[end].is_slash() && last_terminator.is_none_or(|last| last <= end)))
    })
}
