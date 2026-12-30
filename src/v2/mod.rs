pub mod ast;
pub mod check;
pub mod coercion;
pub mod lex;
pub mod migrate;
pub mod parse;
pub mod render_json;
pub mod render_sarif;
pub mod rules;
pub mod span;

use std::io::{self, Read};

use crate::v2::check::OutputCol;
use crate::v2::migrate::FailOn;
use crate::v2::parse::{DEFAULT_MAX_DEPTH, HARD_MAX_DEPTH, MAX_AST_NODES_CHECK};
use crate::v2::span::{sort_diagnostics, Diagnostic, LineIndex, RawSpan, RuleTier, Severity, Span};

pub const DEFAULT_MAX_BYTES: usize = 262_144;
pub const HARD_MAX_BYTES: usize = 1_048_576;
pub const MAX_DIAGNOSTICS: usize = 1_024;

#[derive(Debug, Clone)]
pub struct CheckConfig {
    pub artifact: String,
    pub max_depth: usize,
    pub max_bytes: usize,
    pub fail_on: FailOn,
    pub strict_coercion: bool,
}

impl Default for CheckConfig {
    fn default() -> Self {
        Self {
            artifact: "stdin.sql".to_string(),
            max_depth: DEFAULT_MAX_DEPTH,
            max_bytes: DEFAULT_MAX_BYTES,
            fail_on: FailOn::Error,
            strict_coercion: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub artifact: String,
    pub ok: bool,
    pub analysis_complete: bool,
    pub fail_on: FailOn,
    pub strict_coercion: bool,
    pub blocking_count: usize,
    pub total_diagnostics: usize,
    pub truncated: bool,
    pub columns: Vec<OutputCol>,
    pub diagnostics: Vec<Diagnostic>,
}

pub enum BoundedRead {
    Bytes(Vec<u8>),
    LimitExceeded(Vec<u8>),
}

/// Read at most `max_bytes + 1` bytes from `reader` so unbounded streams like `/dev/zero`
/// terminate immediately with `LimitExceeded`.
pub fn read_bounded<R: Read>(mut reader: R, max_bytes: usize) -> io::Result<BoundedRead> {
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::with_capacity(cap.min(65_536));
    let mut chunk = [0u8; 8192];
    loop {
        let rem = cap - buf.len();
        if rem == 0 {
            buf.truncate(max_bytes);
            return Ok(BoundedRead::LimitExceeded(buf));
        }
        let want = rem.min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => return Ok(BoundedRead::Bytes(buf)),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

pub fn make_input_limit_result(
    artifact: &str,
    prefix: &[u8],
    max_bytes: usize,
    fail_on: FailOn,
    strict_coercion: bool,
) -> CheckResult {
    let li = LineIndex::new(prefix);
    let span = li.resolve(prefix, RawSpan::point(prefix.len()));
    let diag = Diagnostic::new(
        "DQT001",
        "input_limit",
        Severity::Error,
        RuleTier::Incomplete,
        format!("input exceeded maximum of {max_bytes} bytes"),
        artifact,
        span,
    );
    CheckResult {
        artifact: artifact.to_string(),
        ok: false,
        analysis_complete: false,
        fail_on,
        strict_coercion,
        blocking_count: 1,
        total_diagnostics: 1,
        truncated: false,
        columns: Vec::new(),
        diagnostics: vec![diag],
    }
}

pub fn check_sql(input: &[u8], cfg: &CheckConfig) -> CheckResult {
    let max_depth = cfg.max_depth.clamp(1, HARD_MAX_DEPTH);
    let max_bytes = cfg.max_bytes.clamp(1, HARD_MAX_BYTES);

    if input.len() > max_bytes {
        return make_input_limit_result(
            &cfg.artifact,
            &input[..max_bytes],
            max_bytes,
            cfg.fail_on,
            cfg.strict_coercion,
        );
    }

    let line_index = LineIndex::new(input);

    let tokens = match lex::lex(input, max_depth) {
        Ok(toks) => toks,
        Err(err) => {
            let diag = Diagnostic::new(
                err.rule_id,
                err.code,
                Severity::Error,
                RuleTier::Incomplete,
                err.message,
                &cfg.artifact,
                line_index.resolve(input, err.span),
            );
            return finish_check_result(cfg, Vec::new(), vec![diag]);
        }
    };

    let doc = match parse::parse_check_document(&tokens, max_depth, MAX_AST_NODES_CHECK) {
        Ok(d) => d,
        Err(err) => {
            let tier =
                if err.rule_id == "DQT115" || err.rule_id == "DQT117" || err.rule_id == "DQT111" {
                    RuleTier::Finding
                } else {
                    RuleTier::Incomplete
                };
            let diag = Diagnostic::new(
                err.rule_id,
                err.code,
                Severity::Error,
                tier,
                err.message,
                &cfg.artifact,
                line_index.resolve(input, err.span),
            );
            return finish_check_result(cfg, Vec::new(), vec![diag]);
        }
    };

    match check::check_document(&doc, &line_index, input, &cfg.artifact, max_depth) {
        Ok((cols, warnings)) => finish_check_result(cfg, cols, warnings),
        Err(diag) => finish_check_result(cfg, Vec::new(), vec![*diag]),
    }
}

pub fn truncate_blocking_first(
    diagnostics: &mut Vec<Diagnostic>,
    default_artifact: &str,
    max_diags: usize,
) -> bool {
    if diagnostics.len() <= max_diags {
        return false;
    }
    let dropped = diagnostics.len() - max_diags.saturating_sub(1);
    let artifact = diagnostics
        .first()
        .map_or_else(|| default_artifact.to_string(), |d| d.artifact.clone());
    diagnostics.truncate(max_diags.saturating_sub(1));
    diagnostics.push(Diagnostic::new(
        "DQT007",
        "diagnostic_limit",
        Severity::Note,
        RuleTier::Note,
        format!(
            "diagnostic output truncated to {max_diags} entries ({dropped} additional diagnostics omitted; blocking_count reflects untruncated set)"
        ),
        artifact,
        Span {
            byte_offset: 0,
            byte_length: 0,
            start_line: 1,
            start_col: 1,
            end_line: 1,
            end_col: 1,
        },
    ));
    true
}

fn finish_check_result(
    cfg: &CheckConfig,
    columns: Vec<OutputCol>,
    mut diagnostics: Vec<Diagnostic>,
) -> CheckResult {
    for diag in &mut diagnostics {
        if diag.severity == Severity::Warning
            && (cfg.fail_on == FailOn::Warning
                || (cfg.strict_coercion && diag.rule_id.starts_with("DQT3")))
        {
            diag.escalated = true;
        }
    }
    let is_blocking = |d: &Diagnostic| {
        if d.is_incomplete() {
            return true;
        }
        if cfg.fail_on == FailOn::None {
            return false;
        }
        d.effective_severity() == Severity::Error
    };
    sort_diagnostics(&mut diagnostics, is_blocking);
    let analysis_complete = !diagnostics.iter().any(Diagnostic::is_incomplete);
    let blocking_count = diagnostics.iter().filter(|d| is_blocking(d)).count();
    let total_diagnostics = diagnostics.len();
    let truncated = truncate_blocking_first(&mut diagnostics, &cfg.artifact, MAX_DIAGNOSTICS);
    CheckResult {
        artifact: cfg.artifact.clone(),
        ok: blocking_count == 0 && analysis_complete,
        analysis_complete,
        fail_on: cfg.fail_on,
        strict_coercion: cfg.strict_coercion,
        blocking_count,
        total_diagnostics,
        truncated,
        columns,
        diagnostics,
    }
}
