use crate::v2::limits::{MAX_TOKENS, MAX_WORD_BYTES};
use crate::v2::span::RawSpan;

pub const DEFAULT_MAX_TOKENS: usize = MAX_TOKENS;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    IntLit(String),
    DecLit(String),
    SciLit(String),
    StrLit { text: String, char_len: u32 },
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Dot,
    Star,
    Plus,
    Minus,
    Slash,
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
    Concat,
    Directive { raw_kind: String, raw_rest: String },
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: RawSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LexError {
    pub rule_id: &'static str,
    pub code: &'static str,
    pub message: String,
    pub span: RawSpan,
}

pub fn lex(input: &[u8], max_depth: usize) -> Result<Vec<Token>, LexError> {
    lex_with_options(input, DEFAULT_MAX_TOKENS, max_depth, false)
}

pub fn lex_with_limit(
    input: &[u8],
    max_tokens: usize,
    max_depth: usize,
) -> Result<Vec<Token>, LexError> {
    lex_with_options(input, max_tokens, max_depth, false)
}

pub fn lex_with_directives(
    input: &[u8],
    max_tokens: usize,
    max_depth: usize,
) -> Result<Vec<Token>, LexError> {
    lex_with_options(input, max_tokens, max_depth, true)
}

pub fn lex_with_options(
    input: &[u8],
    max_tokens: usize,
    max_depth: usize,
    recognize_directives: bool,
) -> Result<Vec<Token>, LexError> {
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut at_line_start = true;

    while i < input.len() {
        let b = input[i];

        // ASCII whitespace
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            if b == b'\n' {
                at_line_start = true;
            }
            i += 1;
            continue;
        }

        // Line comment: `-- ...` (valid UTF-8 allowed inside comments).
        // When `recognize_directives` is enabled, `-- @...` at line start outside strings
        // and block comments is emitted as `TokenKind::Directive`.
        if b == b'-' && i + 1 < input.len() && input[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < input.len() && input[i] != b'\n' {
                i += 1;
            }
            validate_utf8_slice(&input[start..i], start)?;
            if recognize_directives && at_line_start {
                let comment_body = std::str::from_utf8(&input[start + 2..i]).unwrap_or("");
                let trimmed = comment_body.trim_start_matches([' ', '\t']);
                if let Some(after_at) = trimmed.strip_prefix('@') {
                    if tokens.len() >= max_tokens {
                        return Err(LexError {
                            rule_id: "DQT005",
                            code: "budget_limit",
                            message: format!("token count exceeded budget of {max_tokens}"),
                            span: RawSpan::new(start, i - start),
                        });
                    }
                    let trimmed_dir = after_at.trim_end_matches([' ', '\t', '\r']);
                    let (raw_kind, raw_rest) = match trimmed_dir.find([' ', '\t']) {
                        Some(pos) => (
                            trimmed_dir[..pos].to_string(),
                            trimmed_dir[pos..].trim_matches([' ', '\t']).to_string(),
                        ),
                        None => (trimmed_dir.to_string(), String::new()),
                    };
                    tokens.push(Token {
                        kind: TokenKind::Directive { raw_kind, raw_rest },
                        span: RawSpan::new(start, i - start),
                    });
                }
            }
            at_line_start = false;
            continue;
        }

        // Block comment: `/* ... */` (supports PostgreSQL nested comments up to max_depth)
        if b == b'/' && i + 1 < input.len() && input[i + 1] == b'*' {
            let open_start = i;
            i += 2;
            let mut nest = 1usize;
            while i < input.len() && nest > 0 {
                if input[i] == b'/' && i + 1 < input.len() && input[i + 1] == b'*' {
                    nest += 1;
                    if nest > max_depth {
                        return Err(LexError {
                            rule_id: "DQT004",
                            code: "depth_limit",
                            message: format!(
                                "block comment nesting exceeded max depth {max_depth}"
                            ),
                            span: RawSpan::new(i, 2),
                        });
                    }
                    i += 2;
                } else if input[i] == b'*' && i + 1 < input.len() && input[i + 1] == b'/' {
                    nest -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if nest != 0 {
                return Err(LexError {
                    rule_id: "DQT003",
                    code: "bad_lexeme",
                    message: "unterminated block comment".to_string(),
                    span: RawSpan::new(open_start, 2),
                });
            }
            validate_utf8_slice(&input[open_start..i], open_start)?;
            at_line_start = false;
            continue;
        }

        at_line_start = false;

        if tokens.len() >= max_tokens {
            return Err(LexError {
                rule_id: "DQT005",
                code: "budget_limit",
                message: format!("token count exceeded budget of {max_tokens}"),
                span: RawSpan::new(i, 1),
            });
        }

        // String literal: `'...'` with `''` escape; valid UTF-8 allowed inside strings
        if b == b'\'' {
            let start = i;
            i += 1;
            let mut raw_val = Vec::new();
            let mut closed = false;
            while i < input.len() {
                if input[i] == b'\'' {
                    if i + 1 < input.len() && input[i + 1] == b'\'' {
                        raw_val.push(b'\'');
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    raw_val.push(input[i]);
                    i += 1;
                }
            }
            if !closed {
                return Err(LexError {
                    rule_id: "DQT003",
                    code: "bad_lexeme",
                    message: "unterminated string literal".to_string(),
                    span: RawSpan::new(start, 1),
                });
            }
            validate_utf8_slice(&input[start..i], start)?;
            let text = String::from_utf8(raw_val).map_err(|_| LexError {
                rule_id: "DQT003",
                code: "bad_lexeme",
                message: "invalid UTF-8 in string literal".to_string(),
                span: RawSpan::new(start, i - start),
            })?;
            let char_len = u32::try_from(text.chars().count()).unwrap_or(u32::MAX);
            tokens.push(Token {
                kind: TokenKind::StrLit { text, char_len },
                span: RawSpan::new(start, i - start),
            });
            continue;
        }

        // ASCII identifier or keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < input.len() && (input[i].is_ascii_alphanumeric() || input[i] == b'_') {
                i += 1;
            }
            let len = i - start;
            if len > MAX_WORD_BYTES {
                return Err(LexError {
                    rule_id: "DQT002",
                    code: "word_limit",
                    message: format!("word length {len} exceeds maximum of {MAX_WORD_BYTES} bytes"),
                    span: RawSpan::new(start, len),
                });
            }
            let mut word = String::with_capacity(len);
            for &ch in &input[start..i] {
                word.push((ch as char).to_ascii_lowercase());
            }
            tokens.push(Token {
                kind: TokenKind::Ident(word),
                span: RawSpan::new(start, len),
            });
            continue;
        }

        // Numeric literal: integer, fixed-point decimal, or scientific notation
        if b.is_ascii_digit() {
            let start = i;
            while i < input.len() && input[i].is_ascii_digit() {
                i += 1;
            }
            let mut is_dec = false;
            let mut is_sci = false;
            if i < input.len() && input[i] == b'.' {
                if i + 1 < input.len() && input[i + 1].is_ascii_digit() {
                    is_dec = true;
                    i += 1;
                    while i < input.len() && input[i].is_ascii_digit() {
                        i += 1;
                    }
                } else {
                    return Err(LexError {
                        rule_id: "DQT003",
                        code: "bad_lexeme",
                        message: "malformed decimal literal".to_string(),
                        span: RawSpan::new(start, (i + 1 - start).min(input.len() - start)),
                    });
                }
            }
            if i < input.len() && matches!(input[i], b'e' | b'E') {
                is_sci = true;
                i += 1;
                if i < input.len() && matches!(input[i], b'+' | b'-') {
                    i += 1;
                }
                let exp_start = i;
                while i < input.len() && input[i].is_ascii_digit() {
                    i += 1;
                }
                if i == exp_start {
                    return Err(LexError {
                        rule_id: "DQT003",
                        code: "bad_lexeme",
                        message: "malformed scientific notation exponent".to_string(),
                        span: RawSpan::new(start, i - start),
                    });
                }
            }
            // Reject immediately trailing identifier characters or extra dots
            if i < input.len()
                && (input[i].is_ascii_alphabetic() || input[i] == b'_' || input[i] == b'.')
            {
                return Err(LexError {
                    rule_id: "DQT003",
                    code: "bad_lexeme",
                    message: "malformed numeric literal".to_string(),
                    span: RawSpan::new(start, i + 1 - start),
                });
            }
            let len = i - start;
            if len > MAX_WORD_BYTES {
                return Err(LexError {
                    rule_id: "DQT002",
                    code: "word_limit",
                    message: format!(
                        "numeric literal length {len} exceeds maximum of {MAX_WORD_BYTES} bytes"
                    ),
                    span: RawSpan::new(start, len),
                });
            }
            let raw = std::str::from_utf8(&input[start..i])
                .unwrap_or("")
                .to_string();
            let kind = if is_sci {
                TokenKind::SciLit(raw)
            } else if is_dec {
                TokenKind::DecLit(raw)
            } else {
                TokenKind::IntLit(raw)
            };
            tokens.push(Token {
                kind,
                span: RawSpan::new(start, len),
            });
            continue;
        }

        // Two-character operators
        if i + 1 < input.len() {
            let b2 = input[i + 1];
            let two = match (b, b2) {
                (b'<', b'>') | (b'!', b'=') => Some(TokenKind::Neq),
                (b'<', b'=') => Some(TokenKind::Lte),
                (b'>', b'=') => Some(TokenKind::Gte),
                (b'|', b'|') => Some(TokenKind::Concat),
                _ => None,
            };
            if let Some(kind) = two {
                tokens.push(Token {
                    kind,
                    span: RawSpan::new(i, 2),
                });
                i += 2;
                continue;
            }
        }

        // Single-character punctuation & operators
        let single = match b {
            b'(' => Some(TokenKind::LParen),
            b')' => Some(TokenKind::RParen),
            b'[' => Some(TokenKind::LBracket),
            b']' => Some(TokenKind::RBracket),
            b',' => Some(TokenKind::Comma),
            b';' => Some(TokenKind::Semi),
            b'.' => Some(TokenKind::Dot),
            b'*' => Some(TokenKind::Star),
            b'+' => Some(TokenKind::Plus),
            b'-' => Some(TokenKind::Minus),
            b'/' => Some(TokenKind::Slash),
            b'=' => Some(TokenKind::Eq),
            b'<' => Some(TokenKind::Lt),
            b'>' => Some(TokenKind::Gt),
            _ => None,
        };
        if let Some(kind) = single {
            tokens.push(Token {
                kind,
                span: RawSpan::new(i, 1),
            });
            i += 1;
            continue;
        }

        // Invalid UTF-8 or stray non-ASCII / unsupported ASCII byte
        let bad_len = invalid_or_char_len(&input[i..]);
        let msg = if b >= 0x80 {
            if std::str::from_utf8(&input[i..i + bad_len]).is_ok() {
                "non-ASCII character outside string literal or comment".to_string()
            } else {
                format!("invalid UTF-8 byte 0x{b:02x}")
            }
        } else {
            format!("unexpected byte 0x{b:02x}")
        };
        return Err(LexError {
            rule_id: "DQT003",
            code: "bad_lexeme",
            message: msg,
            span: RawSpan::new(i, bad_len),
        });
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: RawSpan::point(input.len()),
    });
    Ok(tokens)
}

fn validate_utf8_slice(slice: &[u8], base_offset: usize) -> Result<(), LexError> {
    if let Err(err) = std::str::from_utf8(slice) {
        let off = base_offset + err.valid_up_to();
        let bad_len = err.error_len().unwrap_or(1);
        let b = slice[err.valid_up_to()];
        return Err(LexError {
            rule_id: "DQT003",
            code: "bad_lexeme",
            message: format!("invalid UTF-8 byte 0x{b:02x}"),
            span: RawSpan::new(off, bad_len),
        });
    }
    Ok(())
}

fn invalid_or_char_len(slice: &[u8]) -> usize {
    match std::str::from_utf8(slice) {
        Ok(s) => s.chars().next().map_or(1, char::len_utf8),
        Err(err) => {
            if err.valid_up_to() > 0 {
                if let Ok(s) = std::str::from_utf8(&slice[..err.valid_up_to()]) {
                    return s.chars().next().map_or(1, char::len_utf8);
                }
            }
            err.error_len().unwrap_or(1)
        }
    }
}

/// Validate a typed timestamp literal string (`TIMESTAMP '...'` or `TIMESTAMPTZ '...'`).
/// Accepted grammar:
/// - `TIMESTAMP`: `YYYY-MM-DD[ HH:MM:SS[.ffffff]]` (space separator only, no timezone suffix)
/// - `TIMESTAMPTZ`: `YYYY-MM-DD[ HH:MM:SS[.ffffff]](Z|z|+HH:MM|-HH:MM)` (mandatory timezone suffix)
///
/// Explicitly rejects ISO `T` separator, `infinity`, short `+HH` offsets, invalid dates/times.
pub fn validate_timestamp_literal(s: &str, with_tz: bool) -> Result<(), &'static str> {
    let bytes = s.as_bytes();
    if bytes.len() < 10 {
        return Err("malformed timestamp literal");
    }
    let year = parse_digits(&bytes[0..4])?;
    if bytes[4] != b'-' {
        return Err("malformed timestamp literal date separator");
    }
    let month = parse_digits(&bytes[5..7])?;
    if bytes[7] != b'-' {
        return Err("malformed timestamp literal date separator");
    }
    let day = parse_digits(&bytes[8..10])?;
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return Err("invalid calendar date in timestamp literal");
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err("invalid calendar day in timestamp literal");
    }

    let mut pos = 10usize;
    if pos < bytes.len() && bytes[pos] == b' ' {
        pos += 1;
        if pos + 8 > bytes.len() {
            return Err("malformed time component in timestamp literal");
        }
        let hour = parse_digits(&bytes[pos..pos + 2])?;
        if bytes[pos + 2] != b':' {
            return Err("malformed time separator in timestamp literal");
        }
        let minute = parse_digits(&bytes[pos + 3..pos + 5])?;
        if bytes[pos + 5] != b':' {
            return Err("malformed time separator in timestamp literal");
        }
        let second = parse_digits(&bytes[pos + 6..pos + 8])?;
        if hour > 23 || minute > 59 || second > 59 {
            return Err("invalid time component in timestamp literal");
        }
        pos += 8;

        if pos < bytes.len() && bytes[pos] == b'.' {
            pos += 1;
            let frac_start = pos;
            while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                pos += 1;
            }
            let frac_len = pos - frac_start;
            if !(1..=6).contains(&frac_len) {
                return Err("fractional seconds must have 1 to 6 digits");
            }
        }
    }

    if with_tz {
        if pos >= bytes.len() {
            return Err("timestamptz literal requires explicit timezone suffix");
        }
        match bytes[pos] {
            b'Z' | b'z' => {
                if pos + 1 != bytes.len() {
                    return Err("trailing characters after timezone suffix");
                }
            }
            b'+' | b'-' => {
                if pos + 6 != bytes.len() || bytes[pos + 3] != b':' {
                    return Err("timezone offset must use +HH:MM or -HH:MM format");
                }
                let tz_h = parse_digits(&bytes[pos + 1..pos + 3])?;
                let tz_m = parse_digits(&bytes[pos + 4..pos + 6])?;
                if tz_h > 14 || tz_m > 59 || (tz_h == 14 && tz_m != 0) {
                    return Err("timezone offset out of range");
                }
            }
            _ => return Err("invalid timezone suffix in timestamptz literal"),
        }
    } else if pos != bytes.len() {
        return Err("unexpected suffix in timestamp literal");
    }

    Ok(())
}

fn parse_digits(slice: &[u8]) -> Result<u32, &'static str> {
    let mut val = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return Err("expected ASCII digit in timestamp literal");
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Ok(val)
}

fn is_leap_year(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}
