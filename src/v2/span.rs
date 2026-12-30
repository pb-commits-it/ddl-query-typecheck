use std::cmp::Ordering;
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RawSpan {
    pub offset: usize,
    pub len: usize,
}

impl RawSpan {
    pub const fn new(offset: usize, len: usize) -> Self {
        Self { offset, len }
    }

    pub const fn point(offset: usize) -> Self {
        Self { offset, len: 0 }
    }

    pub const fn end(self) -> usize {
        self.offset.saturating_add(self.len)
    }

    pub const fn join(self, other: Self) -> Self {
        let start = if self.offset <= other.offset {
            self.offset
        } else {
            other.offset
        };
        let end_a = self.end();
        let end_b = other.end();
        let end = if end_a >= end_b { end_a } else { end_b };
        Self {
            offset: start,
            len: end.saturating_sub(start),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub byte_offset: usize,
    pub byte_length: usize,
    pub start_line: usize,
    pub start_col: usize,
    pub end_line: usize,
    pub end_col: usize,
}

#[derive(Debug, Clone)]
pub struct LineIndex {
    len: usize,
    /// Each entry is (line_start_byte, line_end_byte_excluding_crlf_or_lf).
    lines: Vec<(usize, usize)>,
}

impl LineIndex {
    pub fn new(bytes: &[u8]) -> Self {
        let mut lines = Vec::new();
        let mut start = 0usize;
        let mut idx = 0usize;
        while idx < bytes.len() {
            if bytes[idx] == b'\n' {
                let end = if idx > start && bytes[idx - 1] == b'\r' {
                    idx - 1
                } else {
                    idx
                };
                lines.push((start, end));
                start = idx + 1;
            }
            idx += 1;
        }
        if start < bytes.len() || lines.is_empty() {
            let end = if bytes.len() > start && bytes[bytes.len() - 1] == b'\r' {
                bytes.len() - 1
            } else {
                bytes.len()
            };
            lines.push((start, end));
        }
        Self {
            len: bytes.len(),
            lines,
        }
    }

    pub fn line_count(&self) -> usize {
        self.lines.len()
    }

    fn utf16_len(slice: &[u8]) -> usize {
        let mut units = 0usize;
        let mut rem = slice;
        while !rem.is_empty() {
            match std::str::from_utf8(rem) {
                Ok(valid) => {
                    units += valid.encode_utf16().count();
                    break;
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if valid_len > 0 {
                        if let Ok(valid) = std::str::from_utf8(&rem[..valid_len]) {
                            units += valid.encode_utf16().count();
                        }
                    }
                    let invalid_len = err.error_len().unwrap_or(1);
                    units += invalid_len;
                    let step = valid_len + invalid_len;
                    rem = &rem[step..];
                }
            }
        }
        units
    }

    /// Resolve a byte offset into 1-based (line, utf16_col) and clamped byte offset.
    fn pos_at(&self, bytes: &[u8], raw_offset: usize) -> (usize, usize, usize) {
        let clamped = raw_offset.min(self.len);
        let idx = self
            .lines
            .partition_point(|&(start, _)| start <= clamped)
            .saturating_sub(1);
        let (line_start, line_end) = self.lines[idx];
        let effective = clamped.min(line_end);
        let col = Self::utf16_len(&bytes[line_start..effective]) + 1;
        (idx + 1, col, effective)
    }

    /// Convert a raw byte span into a UTF-8 + UTF-16 `Span`.
    /// For zero-length EOF spans past a trailing newline, `byte_offset` is clamped
    /// to match the clamped `(start_line, start_col)` at the end of the last physical line.
    pub fn resolve(&self, bytes: &[u8], raw: RawSpan) -> Span {
        let start_raw = raw.offset.min(self.len);
        let max_len = self.len.saturating_sub(start_raw);
        let len = raw.len.min(max_len);

        if len == 0 {
            let (line, col, eff_offset) = if start_raw == self.len {
                let last_idx = self.lines.len() - 1;
                let (line_start, line_end) = self.lines[last_idx];
                let col = Self::utf16_len(&bytes[line_start..line_end]) + 1;
                (last_idx + 1, col, line_end)
            } else {
                self.pos_at(bytes, start_raw)
            };
            return Span {
                byte_offset: eff_offset,
                byte_length: 0,
                start_line: line,
                start_col: col,
                end_line: line,
                end_col: col,
            };
        }

        let end_raw = start_raw + len;
        let (start_line, start_col, _) = self.pos_at(bytes, start_raw);
        let (end_line, end_col, _) = self.pos_at(bytes, end_raw);
        Span {
            byte_offset: start_raw,
            byte_length: len,
            start_line,
            start_col,
            end_line,
            end_col,
        }
    }
}

pub fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Percent-encode a raw filesystem path into a pure-ASCII RFC 3986 relative/absolute URI path.
/// Encodes every byte outside RFC 3986 unreserved characters and `/`.
/// Prefixes `./` when a relative path's first segment contains `:`.
pub fn encode_uri_path(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    if !raw.starts_with(b"/") {
        let first_seg = match raw.iter().position(|&b| b == b'/') {
            Some(pos) => &raw[..pos],
            None => raw,
        };
        if first_seg.contains(&b':') {
            out.push_str("./");
        }
    }
    for &b in raw {
        if is_rfc3986_unreserved(b) || b == b'/' {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{:02X}", b);
        }
    }
    out
}

/// Validate a caller-supplied `--artifact` URI reference per RFC 3986 without re-encoding `%`.
pub fn validate_artifact_uri(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut idx = 0usize;
    let mut first_colon: Option<usize> = None;
    let mut first_delim_before_scheme: Option<usize> = None;

    while idx < bytes.len() {
        let b = bytes[idx];
        if !(0x21..=0x7E).contains(&b) {
            return None;
        }
        if b == b'%' {
            if idx + 2 >= bytes.len()
                || !bytes[idx + 1].is_ascii_hexdigit()
                || !bytes[idx + 2].is_ascii_hexdigit()
            {
                return None;
            }
            idx += 3;
            continue;
        }
        let allowed = is_rfc3986_unreserved(b)
            || matches!(
                b,
                b':' | b'/'
                    | b'?'
                    | b'#'
                    | b'['
                    | b']'
                    | b'@'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
            );
        if !allowed {
            return None;
        }
        if b == b':' && first_colon.is_none() && first_delim_before_scheme.is_none() {
            first_colon = Some(idx);
        } else if matches!(b, b'/' | b'?' | b'#') && first_delim_before_scheme.is_none() {
            first_delim_before_scheme = Some(idx);
        }
        idx += 1;
    }

    if let Some(colon_pos) = first_colon {
        if colon_pos == 0 {
            return None;
        }
        let scheme = &bytes[..colon_pos];
        if !scheme[0].is_ascii_alphabetic() {
            return None;
        }
        for &b in &scheme[1..] {
            if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
                return None;
            }
        }
    }

    Some(raw.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
    Note,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Note => "note",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleTier {
    Incomplete,
    Finding,
    Note,
}

impl RuleTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Incomplete => "incomplete",
            Self::Finding => "finding",
            Self::Note => "note",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub rule_id: &'static str,
    pub code: &'static str,
    pub severity: Severity,
    pub tier: RuleTier,
    pub escalated: bool,
    pub message: String,
    pub artifact: String,
    pub span: Span,
    pub step_id: Option<String>,
    pub query_id: Option<String>,
    pub origin: Option<String>,
}

impl Diagnostic {
    pub fn new(
        rule_id: &'static str,
        code: &'static str,
        severity: Severity,
        tier: RuleTier,
        message: impl Into<String>,
        artifact: impl Into<String>,
        span: Span,
    ) -> Self {
        Self {
            rule_id,
            code,
            severity,
            tier,
            escalated: false,
            message: message.into(),
            artifact: artifact.into(),
            span,
            step_id: None,
            query_id: None,
            origin: None,
        }
    }

    pub fn effective_severity(&self) -> Severity {
        if self.escalated {
            Severity::Error
        } else {
            self.severity
        }
    }

    pub fn is_incomplete(&self) -> bool {
        self.tier == RuleTier::Incomplete
    }
}

/// Canonical total order:
/// (is_blocking_desc, artifact_uri_asc, byte_offset_asc, byte_length_asc,
///  rule_id_asc, step_id_asc, query_id_asc, message_asc).
pub fn sort_diagnostics<F>(diags: &mut [Diagnostic], is_blocking: F)
where
    F: Fn(&Diagnostic) -> bool,
{
    diags.sort_by(|a, b| {
        let block_a = is_blocking(a);
        let block_b = is_blocking(b);
        block_b
            .cmp(&block_a)
            .then_with(|| a.artifact.cmp(&b.artifact))
            .then_with(|| a.span.byte_offset.cmp(&b.span.byte_offset))
            .then_with(|| a.span.byte_length.cmp(&b.span.byte_length))
            .then_with(|| a.rule_id.cmp(b.rule_id))
            .then_with(|| cmp_opt_str(a.step_id.as_deref(), b.step_id.as_deref()))
            .then_with(|| cmp_opt_str(a.query_id.as_deref(), b.query_id.as_deref()))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn cmp_opt_str(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(x), Some(y)) => x.cmp(y),
    }
}
