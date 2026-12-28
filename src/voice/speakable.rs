//! Streaming Markdown-to-speakable prose segmenter for TTS vocalization
//! (`RFC-0002 CS-35, CS-36, CS-37`).
//!
//! Drops fenced code blocks, Markdown table rows, horizontal rules, and HTML tags, collapses
//! Markdown links to their labels and bare URLs to their hostnames, and splits natural speech
//! chunks at sentence/clause boundaries without exceeding per-segment synthesis budgets.

use std::{borrow::Cow, sync::OnceLock};

use regex::Regex;

/// Minimum characters before the first segment cuts at a sentence boundary.
const FIRST_SEGMENT_MIN: usize = 12;
/// Buffer length past which the first segment may cut early at a clause boundary.
const FIRST_CLAUSE_MIN: usize = 40;
/// Hard cap for the first segment to maintain low time-to-first-audio.
const FIRST_FORCED_MAX: usize = 140;
/// Minimum segment length after speech has started.
const MIN_SEGMENT: usize = 24;
/// Soft clause-split threshold for long unpunctuated runs.
const SOFT_CLAUSE_LEN: usize = 160;
/// Hard maximum characters per emitted speakable segment.
const MAX_SEGMENT: usize = 280;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockMode {
    LineStart,
    Prose,
    Swallow,
    Code,
}

enum PrefixDecision {
    Undecided,
    Prose(String),
    Marker(String),
    Swallow,
    Fence(String),
}

struct InlineNormalizer {
    image: Option<Regex>,
    link: Option<Regex>,
    autolink: Option<Regex>,
    bare_url: Option<Regex>,
    inline_code: Option<Regex>,
    bold_strike: Option<Regex>,
    html_tag: Option<Regex>,
    path: Option<Regex>,
    whitespace: Option<Regex>,
}

static INLINE_NORMALIZER: OnceLock<InlineNormalizer> = OnceLock::new();

impl InlineNormalizer {
    fn shared() -> &'static Self {
        INLINE_NORMALIZER.get_or_init(Self::build)
    }

    fn build() -> Self {
        Self {
            image: Regex::new(r"!\[([^\]]*)\]\([^()]*\)").ok(),
            link: Regex::new(r"\[([^\]]+)\]\([^()]*\)").ok(),
            autolink: Regex::new(r"<(https?://[^\s>]+)>").ok(),
            bare_url: Regex::new(
                r"\bhttps?://[^\s<>()'\x22\]]+|\bwww\.[\w-]+(?:\.[\w-]+)+[^\s<>()'\x22\]]*",
            )
            .ok(),
            inline_code: Regex::new(r"`{1,2}([^`]+)`{1,2}").ok(),
            bold_strike: Regex::new(r"\*\*|__|~~").ok(),
            html_tag: Regex::new(r"</?[a-zA-Z][^<>]*>").ok(),
            path: Regex::new(r#"(^|[\s("'`])((?:~|\.{1,2})?/?[\w.@+-]+(?:/[\w.@+-]+){2,}/?)"#).ok(),
            whitespace: Regex::new(r"\s+").ok(),
        }
    }

    fn normalize(&self, raw: &str) -> String {
        let step1 = replace_opt(self.image.as_ref(), raw, "$1");
        let step2 = replace_opt(self.link.as_ref(), &step1, "$1");
        let step3 = replace_opt_with(self.autolink.as_ref(), &step2, |caps| {
            caps.get(1)
                .map_or_else(String::new, |url| speakable_url(url.as_str()))
        });
        let step4 = replace_opt_with(self.bare_url.as_ref(), &step3, |caps| {
            caps.get(0)
                .map_or_else(String::new, |url| speakable_url(url.as_str()))
        });
        let step5 = replace_opt(self.inline_code.as_ref(), &step4, "$1");
        let step6 = replace_opt(self.bold_strike.as_ref(), &step5, "");
        let step7 = strip_single_emphasis(&step6);
        let step8 = replace_opt(self.html_tag.as_ref(), &step7, " ");
        let step9 = replace_opt_with(self.path.as_ref(), &step8, |caps| {
            let lead = caps.get(1).map_or("", |matched| matched.as_str());
            let path = caps.get(2).map_or("", |matched| matched.as_str());
            let basename = path
                .split('/')
                .rfind(|part| !part.is_empty())
                .unwrap_or(path);
            format!("{lead}{basename}")
        });
        let collapsed = replace_opt(self.whitespace.as_ref(), &step9, " ");
        let trimmed = collapsed.trim();
        if trimmed.chars().any(char::is_alphanumeric) {
            trimmed.to_owned()
        } else {
            String::new()
        }
    }
}

fn replace_opt<'text>(
    regex: Option<&Regex>,
    text: &'text str,
    replacement: &str,
) -> Cow<'text, str> {
    match regex {
        Some(compiled) => compiled.replace_all(text, replacement),
        None => Cow::Borrowed(text),
    }
}

fn replace_opt_with<'text, Replacer>(
    regex: Option<&Regex>,
    text: &'text str,
    replacer: Replacer,
) -> Cow<'text, str>
where
    Replacer: FnMut(&regex::Captures<'_>) -> String,
{
    match regex {
        Some(compiled) => compiled.replace_all(text, replacer),
        None => Cow::Borrowed(text),
    }
}

/// Stateful Markdown-to-speakable segment splitter.
pub struct SpeakableSplitter {
    mode: BlockMode,
    prefix: String,
    fence: String,
    code_line: String,
    after_swallow: BlockMode,
    buf: String,
    spoke: bool,
}

impl Default for SpeakableSplitter {
    fn default() -> Self {
        Self::new()
    }
}

impl SpeakableSplitter {
    /// Construct a fresh streaming speakable-text splitter.
    pub fn new() -> Self {
        Self {
            mode: BlockMode::LineStart,
            prefix: String::new(),
            fence: String::new(),
            code_line: String::new(),
            after_swallow: BlockMode::LineStart,
            buf: String::new(),
            spoke: false,
        }
    }

    /// Feed a raw assistant text delta and return speakable segments ready for synthesis.
    pub fn push(&mut self, delta: &str) -> Vec<String> {
        let mut out = Vec::new();
        for ch in delta.chars() {
            self.consume_char(ch, &mut out);
        }
        self.extract_ready(&mut out);
        out
    }

    /// Flush buffered text during a generation stall (e.g., while a tool executes) only if the
    /// buffer holds a complete thought or at least 24 characters.
    pub fn flush_idle(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        let pending = self.buf.trim_end();
        let complete = is_sentence_ending(pending);
        if !complete && pending.chars().count() < MIN_SEGMENT {
            return out;
        }
        self.drain_buffer(&mut out);
        out
    }

    /// Flush all remaining buffered prose at the end of a message.
    pub fn flush(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        if self.mode == BlockMode::LineStart
            && !self.prefix.is_empty()
            && !is_horizontal_rule(&self.prefix)
        {
            self.buf.push_str(&self.prefix);
        }
        self.prefix.clear();
        self.mode = BlockMode::LineStart;
        self.drain_buffer(&mut out);
        out
    }

    fn consume_char(&mut self, ch: char, out: &mut Vec<String>) {
        match self.mode {
            BlockMode::LineStart => self.consume_line_start(ch, out),
            BlockMode::Prose => {
                if ch == '\n' {
                    self.hard_break(out);
                } else {
                    self.buf.push(ch);
                }
            }
            BlockMode::Swallow => {
                if ch == '\n' {
                    self.mode = self.after_swallow;
                }
            }
            BlockMode::Code => self.consume_code(ch),
        }
    }

    fn consume_line_start(&mut self, ch: char, out: &mut Vec<String>) {
        if ch == '\n' {
            let line = std::mem::take(&mut self.prefix);
            if !line.is_empty() && !is_horizontal_rule(&line) {
                self.buf.push_str(&line);
            }
            self.hard_break(out);
            return;
        }
        // Indentation carries no speech, and a fence or list marker inside a list is indented.
        if self.prefix.is_empty() && matches!(ch, ' ' | '\t') {
            return;
        }
        self.prefix.push(ch);
        match classify_prefix(&self.prefix) {
            PrefixDecision::Undecided => {
                if self.prefix.chars().count() > 8 {
                    self.buf.push_str(&self.prefix);
                    self.prefix.clear();
                    self.mode = BlockMode::Prose;
                }
            }
            PrefixDecision::Prose(text) => {
                self.prefix.clear();
                self.buf.push_str(&text);
                self.mode = BlockMode::Prose;
            }
            PrefixDecision::Marker(spoken) => {
                self.prefix.clear();
                self.buf.push_str(&spoken);
                self.mode = BlockMode::Prose;
            }
            PrefixDecision::Swallow => {
                self.prefix.clear();
                self.mode = BlockMode::Swallow;
                self.after_swallow = BlockMode::LineStart;
            }
            PrefixDecision::Fence(fence) => {
                self.prefix.clear();
                self.fence = fence;
                self.code_line.clear();
                self.mode = BlockMode::Swallow;
                self.after_swallow = BlockMode::Code;
            }
        }
    }

    fn consume_code(&mut self, ch: char) {
        if ch == '\n' {
            if self.code_line.trim() == self.fence {
                self.mode = BlockMode::LineStart;
                self.fence.clear();
            }
            self.code_line.clear();
            return;
        }
        let indentation = self.code_line.is_empty() && matches!(ch, ' ' | '\t');
        if !indentation && self.code_line.len() < 16 {
            self.code_line.push(ch);
        }
    }

    fn hard_break(&mut self, out: &mut Vec<String>) {
        self.mode = BlockMode::LineStart;
        self.drain_buffer(out);
    }

    fn extract_ready(&mut self, out: &mut Vec<String>) {
        loop {
            let trimmed_start = self.buf.trim_start();
            if trimmed_start.len() != self.buf.len() {
                self.buf = trimmed_start.to_owned();
            }
            let len = self.buf.chars().count();
            if len == 0 {
                break;
            }
            let min_sentence = if self.spoke {
                MIN_SEGMENT
            } else {
                FIRST_SEGMENT_MIN
            };
            if let Some(cut) = find_sentence_cut(&self.buf, min_sentence) {
                self.emit_prefix(cut, out);
                continue;
            }
            if !self.spoke && len >= FIRST_CLAUSE_MIN {
                if let Some(cut) = find_clause_cut(&self.buf, FIRST_SEGMENT_MIN) {
                    self.emit_prefix(cut, out);
                    continue;
                }
            }
            if !self.spoke && len >= FIRST_FORCED_MAX {
                let cut = find_forced_cut(&self.buf, FIRST_FORCED_MAX);
                self.emit_prefix(cut, out);
                continue;
            }
            if self.spoke && len >= SOFT_CLAUSE_LEN {
                if let Some(cut) = find_last_clause_cut(&self.buf, MIN_SEGMENT, MAX_SEGMENT) {
                    self.emit_prefix(cut, out);
                    continue;
                }
            }
            if len >= MAX_SEGMENT {
                let cut = find_forced_cut(&self.buf, MAX_SEGMENT);
                self.emit_prefix(cut, out);
                continue;
            }
            break;
        }
    }

    fn drain_buffer(&mut self, out: &mut Vec<String>) {
        while !self.buf.is_empty() {
            let trimmed = self.buf.trim_start();
            if trimmed.len() != self.buf.len() {
                self.buf = trimmed.to_owned();
            }
            if self.buf.is_empty() {
                break;
            }
            if self.buf.chars().count() <= MAX_SEGMENT {
                let remaining = std::mem::take(&mut self.buf);
                self.emit_normalized(&remaining, out);
                break;
            }
            let cut = find_last_clause_cut(&self.buf, MIN_SEGMENT, MAX_SEGMENT)
                .unwrap_or_else(|| find_forced_cut(&self.buf, MAX_SEGMENT));
            self.emit_prefix(cut, out);
        }
    }

    fn emit_prefix(&mut self, byte_cut: usize, out: &mut Vec<String>) {
        let clamped = clamp_to_char_boundary(&self.buf, byte_cut);
        if clamped == 0 {
            return;
        }
        let head = self.buf.get(..clamped).unwrap_or("").to_owned();
        let rest = self.buf.get(clamped..).unwrap_or("").to_owned();
        self.buf = rest;
        self.emit_normalized(&head, out);
    }

    fn emit_normalized(&mut self, raw: &str, out: &mut Vec<String>) {
        let normalized = InlineNormalizer::shared().normalize(raw);
        if !normalized.is_empty() {
            self.spoke = true;
            out.push(normalized);
        }
    }
}

fn speakable_url(url: &str) -> String {
    let without_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let without_www = without_scheme
        .strip_prefix("www.")
        .or_else(|| without_scheme.strip_prefix("WWW."))
        .unwrap_or(without_scheme);
    without_www
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_www)
        .to_owned()
}

fn strip_single_emphasis(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        let prev = idx
            .checked_sub(1)
            .and_then(|prev_idx| chars.get(prev_idx).copied());
        let next = chars.get(idx.saturating_add(1)).copied();
        if ch == '*'
            && (prev.is_some_and(|neighbor| !neighbor.is_whitespace())
                || next.is_some_and(|neighbor| !neighbor.is_whitespace()))
        {
            continue;
        }
        if ch == '_'
            && (prev.is_none_or(char::is_whitespace) || next.is_none_or(char::is_whitespace))
        {
            continue;
        }
        out.push(ch);
    }
    out
}

fn is_horizontal_rule(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.len() < 3 {
        return false;
    }
    trimmed.bytes().all(|byte| byte == b'-')
        || trimmed.bytes().all(|byte| byte == b'*')
        || trimmed.bytes().all(|byte| byte == b'_')
}

fn classify_prefix(prefix: &str) -> PrefixDecision {
    if prefix == "|" {
        return PrefixDecision::Swallow;
    }
    if prefix.starts_with("```") {
        return PrefixDecision::Fence("```".to_owned());
    }
    if prefix.starts_with("~~~") {
        return PrefixDecision::Fence("~~~".to_owned());
    }
    if let Some(last) = prefix.chars().last() {
        if last == ' ' || last == '\t' {
            let head = prefix.trim_end_matches([' ', '\t']);
            if !head.is_empty() && head.len() <= 6 && head.bytes().all(|byte| byte == b'#') {
                return PrefixDecision::Marker(String::new());
            }
            if matches!(head, "-" | "*" | "+") {
                return PrefixDecision::Marker(String::new());
            }
            if let Some(num) = head.strip_suffix('.').or_else(|| head.strip_suffix(')')) {
                if !num.is_empty()
                    && num.len() <= 3
                    && num.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return PrefixDecision::Marker(format!("{num}, "));
                }
            }
        }
    }
    if prefix.starts_with('>') && !prefix.bytes().all(|byte| byte == b'>') {
        let stripped = prefix
            .trim_start_matches('>')
            .trim_start_matches([' ', '\t']);
        return PrefixDecision::Prose(stripped.to_owned());
    }
    if is_undecided_prefix(prefix) {
        return PrefixDecision::Undecided;
    }
    PrefixDecision::Prose(prefix.to_owned())
}

fn is_undecided_prefix(prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    if prefix.len() <= 6 && prefix.bytes().all(|byte| byte == b'#') {
        return true;
    }
    if matches!(
        prefix,
        "-" | "*" | "+" | "--" | "**" | "__" | "`" | "``" | "~" | "~~"
    ) {
        return true;
    }
    if prefix.bytes().all(|byte| byte == b'>') {
        return true;
    }
    if prefix.len() <= 3 && prefix.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    if let Some(num) = prefix
        .strip_suffix('.')
        .or_else(|| prefix.strip_suffix(')'))
    {
        if !num.is_empty() && num.len() <= 3 && num.bytes().all(|byte| byte.is_ascii_digit()) {
            return true;
        }
    }
    false
}

fn is_sentence_ending(text: &str) -> bool {
    let stripped = text.trim_end_matches([')', ']', '"', '\'', '»', '”', '’']);
    stripped.ends_with(['.', '!', '?', '…'])
}

fn is_abbreviation(head: &str) -> bool {
    let trimmed = head.trim_end();
    let lower = trimmed.to_ascii_lowercase();
    for abbr in [
        "e.g.", "i.e.", "etc.", "vs.", "mr.", "mrs.", "ms.", "dr.", "st.", "no.",
    ] {
        if let Some(before) = lower.strip_suffix(abbr) {
            if before.is_empty() || before.ends_with(char::is_whitespace) {
                return true;
            }
        }
    }
    false
}

fn find_sentence_cut(text: &str, min_chars: usize) -> Option<usize> {
    let mut chars_seen = 0usize;
    let mut backticks = 0usize;
    let mut iter = text.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        chars_seen = chars_seen.saturating_add(1);
        if ch == '`' {
            backticks = backticks.saturating_add(1);
        }
        if !matches!(ch, '.' | '!' | '?' | '…') {
            continue;
        }
        let mut end = idx.saturating_add(ch.len_utf8());
        while let Some(&(next_idx, next_ch)) = iter.peek() {
            if matches!(
                next_ch,
                '.' | '!' | '?' | '…' | ')' | ']' | '"' | '\'' | '»' | '”' | '’'
            ) {
                iter.next();
                chars_seen = chars_seen.saturating_add(1);
                end = next_idx.saturating_add(next_ch.len_utf8());
            } else {
                break;
            }
        }
        let Some(&(ws_idx, ws_ch)) = iter.peek() else {
            continue;
        };
        if !ws_ch.is_whitespace() {
            continue;
        }
        let cut = ws_idx.saturating_add(ws_ch.len_utf8());
        if chars_seen < min_chars || !backticks.is_multiple_of(2) {
            continue;
        }
        if let Some(head) = text.get(..end) {
            if is_abbreviation(head) {
                continue;
            }
        }
        return Some(cut);
    }
    None
}

fn find_clause_cut(text: &str, min_chars: usize) -> Option<usize> {
    let mut chars_seen = 0usize;
    let mut iter = text.char_indices().peekable();
    while let Some((_, ch)) = iter.next() {
        chars_seen = chars_seen.saturating_add(1);
        if !matches!(ch, ',' | ';' | ':' | '—' | '–') {
            continue;
        }
        if let Some(&(ws_idx, ws_ch)) = iter.peek() {
            if ws_ch.is_whitespace() && chars_seen >= min_chars {
                return Some(ws_idx.saturating_add(ws_ch.len_utf8()));
            }
        }
    }
    None
}

fn find_last_clause_cut(text: &str, min_chars: usize, max_chars: usize) -> Option<usize> {
    let mut chars_seen = 0usize;
    let mut best = None;
    let mut iter = text.char_indices().peekable();
    while let Some((_, ch)) = iter.next() {
        chars_seen = chars_seen.saturating_add(1);
        if chars_seen > max_chars {
            break;
        }
        if !matches!(ch, ',' | ';' | ':' | '—' | '–') {
            continue;
        }
        if let Some(&(ws_idx, ws_ch)) = iter.peek() {
            if ws_ch.is_whitespace() && chars_seen >= min_chars {
                best = Some(ws_idx.saturating_add(ws_ch.len_utf8()));
            }
        }
    }
    best
}

fn find_forced_cut(text: &str, max_chars: usize) -> usize {
    let mut last_space = None;
    let mut cut_at_max = text.len();
    for (count, (idx, ch)) in text.char_indices().enumerate() {
        if count >= max_chars {
            cut_at_max = idx;
            break;
        }
        if ch == ' ' {
            last_space = Some(idx.saturating_add(1));
        }
    }
    last_space.unwrap_or(cut_at_max).max(1).min(text.len())
}

fn clamp_to_char_boundary(text: &str, mut byte_pos: usize) -> usize {
    byte_pos = byte_pos.min(text.len());
    while byte_pos > 0 && !text.is_char_boundary(byte_pos) {
        byte_pos = byte_pos.saturating_sub(1);
    }
    byte_pos
}
