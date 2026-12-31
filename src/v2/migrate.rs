use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use crate::v2::ast::{DdlStmt, Literal, SelectQuery};
use crate::v2::check::{
    apply_ddl, check_query_against_catalog, classify_conversion, ConversionKind, OutputCol,
    SchemaCatalog,
};
use crate::v2::coercion::CoercionSink;
use crate::v2::lex::{lex_with_directives, Token, TokenKind, DEFAULT_MAX_TOKENS};
use crate::v2::limits::{
    read_bounded, BoundedRead, DiagBudget, MigrateWorkBudget, DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH,
    HARD_MAX_BYTES, HARD_MAX_DEPTH, MAX_AST_NODES_MIGRATE, MAX_DIAGNOSTICS, MAX_MIGRATE_WORK_UNITS,
    MAX_MIGRATIONS, MAX_QUERIES,
};
use crate::v2::parse::{parse_ddl_statements, parse_query_list, parse_single_query};
use crate::v2::span::{
    encode_uri_path, sort_diagnostics, Diagnostic, LineIndex, RawSpan, RuleTier, Severity, Span,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    Breaking,
    Error,
    Warning,
    None,
}

impl FailOn {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Breaking => "breaking",
            Self::Error => "error",
            Self::Warning => "warning",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone)]
pub struct MigrateConfig {
    pub artifact: String,
    pub max_depth: usize,
    pub max_bytes: usize,
    pub max_work_units: usize,
    pub fail_on: FailOn,
    pub strict_coercion: bool,
    pub dual_read: bool,
}

impl Default for MigrateConfig {
    fn default() -> Self {
        Self {
            artifact: "stdin.sql".to_string(),
            max_depth: DEFAULT_MAX_DEPTH,
            max_bytes: DEFAULT_MAX_BYTES,
            max_work_units: MAX_MIGRATE_WORK_UNITS,
            fail_on: FailOn::Breaking,
            strict_coercion: false,
            dual_read: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StepReport {
    pub step_id: String,
    pub artifact: String,
    pub compatible: bool,
    pub blocking_count: usize,
    pub warning_count: usize,
}

#[derive(Debug, Clone)]
pub struct QueryReport {
    pub query_id: String,
    pub artifact: String,
    pub compatible: bool,
    pub final_columns: Vec<OutputCol>,
}

#[derive(Debug, Clone)]
pub struct MigrateResult {
    pub schema_name: String,
    pub ok: bool,
    pub analysis_complete: bool,
    pub fail_on: FailOn,
    pub strict_coercion: bool,
    pub dual_read: bool,
    pub blocking_count: usize,
    pub total_diagnostics: usize,
    pub truncated: bool,
    pub steps: Vec<StepReport>,
    pub queries: Vec<QueryReport>,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone)]
pub enum MultiFileCliError {
    IoOrSymlink,
    Result(Box<MigrateResult>),
}

struct FileSource {
    artifact: String,
    bytes: Vec<u8>,
    line_index: LineIndex,
}

impl FileSource {
    fn new(artifact: String, bytes: Vec<u8>) -> Self {
        let line_index = LineIndex::new(&bytes);
        Self {
            artifact,
            bytes,
            line_index,
        }
    }

    fn resolve(&self, raw: RawSpan) -> Span {
        self.line_index.resolve(&self.bytes, raw)
    }

    fn eof_span(&self) -> Span {
        self.resolve(RawSpan::point(self.bytes.len()))
    }
}

struct SectionSlice {
    source_idx: usize,
    id: String,
    tokens: Vec<Token>,
    header_span: RawSpan,
}

struct ParsedBundle {
    schema_name: String,
    sources: Vec<FileSource>,
    schema: SectionSlice,
    migrations: Vec<SectionSlice>,
    queries: Vec<SectionSlice>,
}

/// Validate a directive or file-derived ID against `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`.
pub fn is_valid_section_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Deterministic version-aware natural comparison on ASCII filenames/stems.
/// Splits into alternating non-digit ASCII runs and numeric digit runs so
/// `2_add.sql` sorts before `10_drop.sql`, breaking ties by raw bytes.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut i = 0usize;
    let mut j = 0usize;
    while i < ab.len() && j < bb.len() {
        let a_dig = ab[i].is_ascii_digit();
        let b_dig = bb[j].is_ascii_digit();
        if a_dig && b_dig {
            let a_start = i;
            while i < ab.len() && ab[i].is_ascii_digit() {
                i += 1;
            }
            let b_start = j;
            while j < bb.len() && bb[j].is_ascii_digit() {
                j += 1;
            }
            let a_trim = trim_leading_zeros(&ab[a_start..i]);
            let b_trim = trim_leading_zeros(&bb[b_start..j]);
            let num_ord = a_trim
                .len()
                .cmp(&b_trim.len())
                .then_with(|| a_trim.cmp(b_trim));
            if num_ord != Ordering::Equal {
                return num_ord;
            }
        } else {
            let ord = ab[i].cmp(&bb[j]);
            if ord != Ordering::Equal {
                return ord;
            }
            i += 1;
            j += 1;
        }
    }
    ab.len().cmp(&bb.len()).then_with(|| ab.cmp(bb))
}

fn trim_leading_zeros(s: &[u8]) -> &[u8] {
    let mut k = 0;
    while k < s.len() && s[k] == b'0' {
        k += 1;
    }
    &s[k..]
}

pub fn make_migrate_input_limit(
    artifact: &str,
    prefix: &[u8],
    max_bytes: usize,
    cfg: &MigrateConfig,
) -> MigrateResult {
    let li = LineIndex::new(prefix);
    let span = li.resolve(prefix, RawSpan::point(prefix.len()));
    let diag = Diagnostic::new(
        "DQT001",
        "input_limit",
        Severity::Error,
        RuleTier::Incomplete,
        format!("aggregate migration input exceeded maximum of {max_bytes} bytes"),
        artifact,
        span,
    );
    finish_migrate_result(cfg, String::new(), Vec::new(), Vec::new(), vec![diag])
}

/// Analyze a single-stream SQL migration bundle (`-- @schema`, `-- @migration`, `-- @query`).
pub fn analyze_migration_bundle(input: &[u8], cfg: &MigrateConfig) -> MigrateResult {
    let max_depth = cfg.max_depth.clamp(1, HARD_MAX_DEPTH);
    let max_bytes = cfg.max_bytes.clamp(1, HARD_MAX_BYTES);

    if input.len() > max_bytes {
        return make_migrate_input_limit(&cfg.artifact, &input[..max_bytes], max_bytes, cfg);
    }

    let source = FileSource::new(cfg.artifact.clone(), input.to_vec());
    let tokens = match lex_with_directives(&source.bytes, DEFAULT_MAX_TOKENS, max_depth) {
        Ok(toks) => toks,
        Err(err) => {
            let diag = Diagnostic::new(
                err.rule_id,
                err.code,
                Severity::Error,
                RuleTier::Incomplete,
                err.message,
                &source.artifact,
                source.resolve(err.span),
            );
            return finish_migrate_result(cfg, String::new(), Vec::new(), Vec::new(), vec![diag]);
        }
    };

    let bundle = match split_single_stream_bundle(source, tokens) {
        Ok(b) => b,
        Err(diag) => {
            return finish_migrate_result(cfg, String::new(), Vec::new(), Vec::new(), vec![*diag]);
        }
    };

    replay_bundle(bundle, cfg, max_depth)
}

/// Analyze a multi-file migration (`--schema <file> --migrations <file-or-dir> [--queries <file>]`).
/// Rejects symlinks anywhere in the input paths with `MultiFileCliError::IoOrSymlink` (CLI exit 2).
/// Reports non-`*.sql` entries inside a `--migrations` directory with `DQT009` instead of skipping.
pub fn analyze_migration_files(
    schema_path: &Path,
    migrations_path: &Path,
    queries_path: Option<&Path>,
    cfg: &MigrateConfig,
) -> Result<MigrateResult, MultiFileCliError> {
    let max_depth = cfg.max_depth.clamp(1, HARD_MAX_DEPTH);
    let max_bytes = cfg.max_bytes.clamp(1, HARD_MAX_BYTES);
    let mut remaining_bytes = max_bytes;

    // Validate no symlinks on top-level paths
    let schema_meta =
        fs::symlink_metadata(schema_path).map_err(|_| MultiFileCliError::IoOrSymlink)?;
    if schema_meta.file_type().is_symlink() || !schema_meta.is_file() {
        return Err(MultiFileCliError::IoOrSymlink);
    }
    let mig_meta =
        fs::symlink_metadata(migrations_path).map_err(|_| MultiFileCliError::IoOrSymlink)?;
    if mig_meta.file_type().is_symlink() {
        return Err(MultiFileCliError::IoOrSymlink);
    }
    if let Some(qp) = queries_path {
        let q_meta = fs::symlink_metadata(qp).map_err(|_| MultiFileCliError::IoOrSymlink)?;
        if q_meta.file_type().is_symlink() || !q_meta.is_file() {
            return Err(MultiFileCliError::IoOrSymlink);
        }
    }

    let mut sources: Vec<FileSource> = Vec::new();

    // 1. Read --schema <file>
    let schema_src = read_file_source(schema_path, &mut remaining_bytes, max_bytes, cfg)?;
    let schema_src_idx = sources.len();
    let schema_tokens = match lex_with_directives(&schema_src.bytes, DEFAULT_MAX_TOKENS, max_depth)
    {
        Ok(toks) => toks,
        Err(err) => {
            let diag = Diagnostic::new(
                err.rule_id,
                err.code,
                Severity::Error,
                RuleTier::Incomplete,
                err.message,
                &schema_src.artifact,
                schema_src.resolve(err.span),
            );
            return Ok(finish_migrate_result(
                cfg,
                String::new(),
                Vec::new(),
                Vec::new(),
                vec![diag],
            ));
        }
    };
    for tok in &schema_tokens {
        if matches!(tok.kind, TokenKind::Directive { .. }) {
            let diag = malformed_bundle(
                "directives (-- @...) are not allowed inside --schema file in multi-file mode",
                &schema_src,
                tok.span,
            );
            return Ok(finish_migrate_result(
                cfg,
                String::new(),
                Vec::new(),
                Vec::new(),
                vec![diag],
            ));
        }
    }
    if schema_tokens.len() <= 1 {
        let diag = malformed_bundle(
            "schema file is empty",
            &schema_src,
            RawSpan::point(schema_src.bytes.len()),
        );
        return Ok(finish_migrate_result(
            cfg,
            String::new(),
            Vec::new(),
            Vec::new(),
            vec![diag],
        ));
    }
    let schema_name = derive_file_stem_id(schema_path).unwrap_or_else(|| "schema".to_string());
    let schema_section = SectionSlice {
        source_idx: schema_src_idx,
        id: schema_name.clone(),
        tokens: schema_tokens,
        header_span: RawSpan::point(0),
    };
    sources.push(schema_src);

    // 2. Read --migrations <file-or-dir>
    let mut migrations: Vec<SectionSlice> = Vec::new();
    let mut seen_steps = BTreeSet::new();

    if mig_meta.is_dir() {
        let mut sql_entries: Vec<(String, PathBuf)> = Vec::new();
        let mut bad_entries: Vec<(String, String)> = Vec::new();

        let dir_iter = fs::read_dir(migrations_path).map_err(|_| MultiFileCliError::IoOrSymlink)?;
        for entry_res in dir_iter {
            let entry = entry_res.map_err(|_| MultiFileCliError::IoOrSymlink)?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(|_| MultiFileCliError::IoOrSymlink)?;
            if meta.file_type().is_symlink() {
                return Err(MultiFileCliError::IoOrSymlink);
            }
            let fname_os = entry.file_name();
            let uri = encode_uri_path(path.as_os_str().as_encoded_bytes());
            let Some(fname) = fname_os.to_str() else {
                bad_entries.push((uri, "non-UTF-8 entry in --migrations directory".to_string()));
                continue;
            };
            if !meta.is_file() {
                bad_entries.push((
                    uri,
                    format!("unexpected non-file entry '{fname}' in --migrations directory"),
                ));
                continue;
            }
            if !fname.ends_with(".sql") {
                bad_entries.push((
                    uri,
                    format!(
                        "unexpected non-*.sql file '{fname}' in --migrations directory; only lowercase .sql migration files are allowed"
                    ),
                ));
                continue;
            }
            sql_entries.push((fname.to_string(), path));
        }

        if !bad_entries.is_empty() {
            bad_entries.sort_by(|a, b| a.0.cmp(&b.0));
            let diags: Vec<Diagnostic> = bad_entries
                .into_iter()
                .map(|(uri, msg)| {
                    Diagnostic::new(
                        "DQT009",
                        "malformed_bundle",
                        Severity::Error,
                        RuleTier::Incomplete,
                        msg,
                        uri,
                        Span {
                            byte_offset: 0,
                            byte_length: 0,
                            start_line: 1,
                            start_col: 1,
                            end_line: 1,
                            end_col: 1,
                        },
                    )
                })
                .collect();
            return Ok(finish_migrate_result(
                cfg,
                schema_name,
                Vec::new(),
                Vec::new(),
                diags,
            ));
        }

        if sql_entries.is_empty() {
            let dir_uri = encode_uri_path(migrations_path.as_os_str().as_encoded_bytes());
            let diag = Diagnostic::new(
                "DQT009",
                "malformed_bundle",
                Severity::Error,
                RuleTier::Incomplete,
                "migrations directory contains no *.sql files".to_string(),
                dir_uri,
                Span {
                    byte_offset: 0,
                    byte_length: 0,
                    start_line: 1,
                    start_col: 1,
                    end_line: 1,
                    end_col: 1,
                },
            );
            return Ok(finish_migrate_result(
                cfg,
                schema_name,
                Vec::new(),
                Vec::new(),
                vec![diag],
            ));
        }

        // Deterministic version-aware natural ordering
        sql_entries.sort_by(|a, b| natural_cmp(&a.0, &b.0));

        if sql_entries.len() > MAX_MIGRATIONS {
            let uri = encode_uri_path(sql_entries[MAX_MIGRATIONS].1.as_os_str().as_encoded_bytes());
            let diag = Diagnostic::new(
                "DQT005",
                "budget_limit",
                Severity::Error,
                RuleTier::Incomplete,
                format!("migration step count exceeded maximum of {MAX_MIGRATIONS}"),
                uri,
                Span {
                    byte_offset: 0,
                    byte_length: 0,
                    start_line: 1,
                    start_col: 1,
                    end_line: 1,
                    end_col: 1,
                },
            );
            return Ok(finish_migrate_result(
                cfg,
                schema_name,
                Vec::new(),
                Vec::new(),
                vec![diag],
            ));
        }

        for (fname, fpath) in sql_entries {
            let stem = fname.strip_suffix(".sql").unwrap_or(&fname).to_string();
            let src = read_file_source(&fpath, &mut remaining_bytes, max_bytes, cfg)?;
            if !is_valid_section_id(&stem) {
                let diag = malformed_bundle(
                    format!(
                        "migration filename stem '{stem}' is not a valid step ID (must match ^[A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}$)"
                    ),
                    &src,
                    RawSpan::point(0),
                );
                return Ok(finish_migrate_result(
                    cfg,
                    schema_name,
                    Vec::new(),
                    Vec::new(),
                    vec![diag],
                ));
            }
            if !seen_steps.insert(stem.clone()) {
                let diag = malformed_bundle(
                    format!("duplicate migration step ID '{stem}'"),
                    &src,
                    RawSpan::point(0),
                );
                return Ok(finish_migrate_result(
                    cfg,
                    schema_name,
                    Vec::new(),
                    Vec::new(),
                    vec![diag],
                ));
            }
            let toks = match lex_with_directives(&src.bytes, DEFAULT_MAX_TOKENS, max_depth) {
                Ok(t) => t,
                Err(err) => {
                    let diag = Diagnostic::new(
                        err.rule_id,
                        err.code,
                        Severity::Error,
                        RuleTier::Incomplete,
                        err.message,
                        &src.artifact,
                        src.resolve(err.span),
                    );
                    return Ok(finish_migrate_result(
                        cfg,
                        schema_name,
                        Vec::new(),
                        Vec::new(),
                        vec![diag],
                    ));
                }
            };
            for tok in &toks {
                if matches!(tok.kind, TokenKind::Directive { .. }) {
                    let diag = malformed_bundle(
                        "directives (-- @...) are not allowed inside individual files in a --migrations directory",
                        &src,
                        tok.span,
                    );
                    return Ok(finish_migrate_result(
                        cfg,
                        schema_name,
                        Vec::new(),
                        Vec::new(),
                        vec![diag],
                    ));
                }
            }
            if toks.len() <= 1 {
                let diag = malformed_bundle(
                    format!("migration file '{fname}' is empty"),
                    &src,
                    RawSpan::point(src.bytes.len()),
                );
                return Ok(finish_migrate_result(
                    cfg,
                    schema_name,
                    Vec::new(),
                    Vec::new(),
                    vec![diag],
                ));
            }
            let src_idx = sources.len();
            sources.push(src);
            migrations.push(SectionSlice {
                source_idx: src_idx,
                id: stem,
                tokens: toks,
                header_span: RawSpan::point(0),
            });
        }
    } else if mig_meta.is_file() {
        let src = read_file_source(migrations_path, &mut remaining_bytes, max_bytes, cfg)?;
        let toks = match lex_with_directives(&src.bytes, DEFAULT_MAX_TOKENS, max_depth) {
            Ok(t) => t,
            Err(err) => {
                let diag = Diagnostic::new(
                    err.rule_id,
                    err.code,
                    Severity::Error,
                    RuleTier::Incomplete,
                    err.message,
                    &src.artifact,
                    src.resolve(err.span),
                );
                return Ok(finish_migrate_result(
                    cfg,
                    schema_name,
                    Vec::new(),
                    Vec::new(),
                    vec![diag],
                ));
            }
        };
        let has_directives = toks
            .iter()
            .any(|t| matches!(t.kind, TokenKind::Directive { .. }));
        let src_idx = sources.len();
        if has_directives {
            match split_homogeneous_sections(&src, src_idx, toks, "migration") {
                Ok(secs) => {
                    sources.push(src);
                    migrations = secs;
                }
                Err(diag) => {
                    return Ok(finish_migrate_result(
                        cfg,
                        schema_name,
                        Vec::new(),
                        Vec::new(),
                        vec![*diag],
                    ));
                }
            }
        } else {
            if toks.len() <= 1 {
                let diag = malformed_bundle(
                    "migrations file is empty",
                    &src,
                    RawSpan::point(src.bytes.len()),
                );
                return Ok(finish_migrate_result(
                    cfg,
                    schema_name,
                    Vec::new(),
                    Vec::new(),
                    vec![diag],
                ));
            }
            let Some(stem) = derive_file_stem_id(migrations_path) else {
                let diag = malformed_bundle(
                    "migrations filename stem is not a valid step ID",
                    &src,
                    RawSpan::point(0),
                );
                return Ok(finish_migrate_result(
                    cfg,
                    schema_name,
                    Vec::new(),
                    Vec::new(),
                    vec![diag],
                ));
            };
            sources.push(src);
            migrations.push(SectionSlice {
                source_idx: src_idx,
                id: stem,
                tokens: toks,
                header_span: RawSpan::point(0),
            });
        }
    } else {
        return Err(MultiFileCliError::IoOrSymlink);
    }

    // 3. Read optional --queries <file>
    let mut queries: Vec<SectionSlice> = Vec::new();
    if let Some(qp) = queries_path {
        let src = read_file_source(qp, &mut remaining_bytes, max_bytes, cfg)?;
        let toks = match lex_with_directives(&src.bytes, DEFAULT_MAX_TOKENS, max_depth) {
            Ok(t) => t,
            Err(err) => {
                let diag = Diagnostic::new(
                    err.rule_id,
                    err.code,
                    Severity::Error,
                    RuleTier::Incomplete,
                    err.message,
                    &src.artifact,
                    src.resolve(err.span),
                );
                return Ok(finish_migrate_result(
                    cfg,
                    schema_name,
                    Vec::new(),
                    Vec::new(),
                    vec![diag],
                ));
            }
        };
        let has_directives = toks
            .iter()
            .any(|t| matches!(t.kind, TokenKind::Directive { .. }));
        let src_idx = sources.len();
        if has_directives {
            match split_homogeneous_sections(&src, src_idx, toks, "query") {
                Ok(secs) => {
                    sources.push(src);
                    queries = secs;
                }
                Err(diag) => {
                    return Ok(finish_migrate_result(
                        cfg,
                        schema_name,
                        Vec::new(),
                        Vec::new(),
                        vec![*diag],
                    ));
                }
            }
        } else {
            if toks.len() <= 1 {
                let diag = malformed_bundle(
                    "queries file is empty",
                    &src,
                    RawSpan::point(src.bytes.len()),
                );
                return Ok(finish_migrate_result(
                    cfg,
                    schema_name,
                    Vec::new(),
                    Vec::new(),
                    vec![diag],
                ));
            }
            // Split on `;`-terminated queries into synthetic IDs q001, q002, ...
            match split_semicolon_queries(&src, src_idx, toks) {
                Ok(secs) => {
                    sources.push(src);
                    queries = secs;
                }
                Err(diag) => {
                    return Ok(finish_migrate_result(
                        cfg,
                        schema_name,
                        Vec::new(),
                        Vec::new(),
                        vec![*diag],
                    ));
                }
            }
        }
    }

    let bundle = ParsedBundle {
        schema_name,
        sources,
        schema: schema_section,
        migrations,
        queries,
    };
    Ok(replay_bundle(bundle, cfg, max_depth))
}

fn read_file_source(
    path: &Path,
    remaining_bytes: &mut usize,
    max_bytes: usize,
    cfg: &MigrateConfig,
) -> Result<FileSource, MultiFileCliError> {
    let artifact = encode_uri_path(path.as_os_str().as_encoded_bytes());
    let file = File::open(path).map_err(|_| MultiFileCliError::IoOrSymlink)?;
    match read_bounded(file, *remaining_bytes) {
        Ok(BoundedRead::Bytes(bytes)) => {
            *remaining_bytes = remaining_bytes.saturating_sub(bytes.len());
            Ok(FileSource::new(artifact, bytes))
        }
        Ok(BoundedRead::LimitExceeded(prefix)) => Err(MultiFileCliError::Result(Box::new(
            make_migrate_input_limit(&artifact, &prefix, max_bytes, cfg),
        ))),
        Err(_) => Err(MultiFileCliError::IoOrSymlink),
    }
}

fn derive_file_stem_id(path: &Path) -> Option<String> {
    let fname = path.file_name()?.to_str()?;
    let stem = fname.strip_suffix(".sql").unwrap_or(fname);
    if is_valid_section_id(stem) {
        Some(stem.to_string())
    } else {
        None
    }
}

fn malformed_bundle(msg: impl Into<String>, src: &FileSource, raw: RawSpan) -> Diagnostic {
    Diagnostic::new(
        "DQT009",
        "malformed_bundle",
        Severity::Error,
        RuleTier::Incomplete,
        msg,
        &src.artifact,
        src.resolve(raw),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BundleStage {
    BeforeSchema,
    InSchema,
    InMigration,
    InQuery,
}

fn split_single_stream_bundle(
    source: FileSource,
    tokens: Vec<Token>,
) -> Result<ParsedBundle, Box<Diagnostic>> {
    let mut stage = BundleStage::BeforeSchema;
    let mut schema: Option<SectionSlice> = None;
    let mut migrations: Vec<SectionSlice> = Vec::new();
    let mut queries: Vec<SectionSlice> = Vec::new();
    let mut seen_migs = BTreeSet::new();
    let mut seen_queries = BTreeSet::new();

    let mut cur_id = String::new();
    let mut cur_header = RawSpan::point(0);
    let mut cur_tokens: Vec<Token> = Vec::new();

    let flush = |stage: BundleStage,
                 cur_id: &str,
                 cur_header: RawSpan,
                 cur_tokens: &mut Vec<Token>,
                 source: &FileSource,
                 schema: &mut Option<SectionSlice>,
                 migrations: &mut Vec<SectionSlice>,
                 queries: &mut Vec<SectionSlice>|
     -> Result<(), Box<Diagnostic>> {
        if stage == BundleStage::BeforeSchema {
            return Ok(());
        }
        if cur_tokens.is_empty() {
            return Err(Box::new(malformed_bundle(
                format!("empty section '{cur_id}'"),
                source,
                cur_header,
            )));
        }
        let eof_off = cur_tokens
            .last()
            .map_or(source.bytes.len(), |t| t.span.end());
        cur_tokens.push(Token {
            kind: TokenKind::Eof,
            span: RawSpan::point(eof_off),
        });
        let sec = SectionSlice {
            source_idx: 0,
            id: cur_id.to_string(),
            tokens: std::mem::take(cur_tokens),
            header_span: cur_header,
        };
        match stage {
            BundleStage::InSchema => *schema = Some(sec),
            BundleStage::InMigration => migrations.push(sec),
            BundleStage::InQuery => queries.push(sec),
            BundleStage::BeforeSchema => {}
        }
        Ok(())
    };

    for tok in tokens {
        match tok.kind {
            TokenKind::Eof => break,
            TokenKind::Directive { raw_kind, raw_rest } => {
                // Validate directive kind and ID (rejecting trailing junk or bad chars)
                let kind_lc = raw_kind.to_ascii_lowercase();
                if !matches!(kind_lc.as_str(), "schema" | "migration" | "query") {
                    return Err(Box::new(malformed_bundle(
                        format!("unknown bundle directive '-- @{raw_kind}'"),
                        &source,
                        tok.span,
                    )));
                }
                if raw_rest.is_empty()
                    || raw_rest.contains([' ', '\t'])
                    || !is_valid_section_id(&raw_rest)
                {
                    return Err(Box::new(malformed_bundle(
                        format!(
                            "invalid or missing identifier '{raw_rest}' for '-- @{kind_lc}' directive"
                        ),
                        &source,
                        tok.span,
                    )));
                }

                flush(
                    stage,
                    &cur_id,
                    cur_header,
                    &mut cur_tokens,
                    &source,
                    &mut schema,
                    &mut migrations,
                    &mut queries,
                )?;

                match kind_lc.as_str() {
                    "schema" => {
                        if stage != BundleStage::BeforeSchema {
                            return Err(Box::new(malformed_bundle(
                                "duplicate or out-of-order '-- @schema' directive; exactly one @schema must appear first",
                                &source,
                                tok.span,
                            )));
                        }
                        stage = BundleStage::InSchema;
                    }
                    "migration" => {
                        if stage == BundleStage::BeforeSchema {
                            return Err(Box::new(malformed_bundle(
                                "'-- @migration' appeared before '-- @schema'",
                                &source,
                                tok.span,
                            )));
                        }
                        if stage == BundleStage::InQuery {
                            return Err(Box::new(malformed_bundle(
                                "'-- @migration' cannot appear after '-- @query' (required order: @schema -> @migration* -> @query*)",
                                &source,
                                tok.span,
                            )));
                        }
                        if !seen_migs.insert(raw_rest.clone()) {
                            return Err(Box::new(malformed_bundle(
                                format!("duplicate migration step ID '{raw_rest}'"),
                                &source,
                                tok.span,
                            )));
                        }
                        stage = BundleStage::InMigration;
                    }
                    "query" => {
                        if stage == BundleStage::BeforeSchema {
                            return Err(Box::new(malformed_bundle(
                                "'-- @query' appeared before '-- @schema'",
                                &source,
                                tok.span,
                            )));
                        }
                        if !seen_queries.insert(raw_rest.clone()) {
                            return Err(Box::new(malformed_bundle(
                                format!("duplicate query ID '{raw_rest}'"),
                                &source,
                                tok.span,
                            )));
                        }
                        stage = BundleStage::InQuery;
                    }
                    _ => unreachable!(),
                }
                cur_id = raw_rest;
                cur_header = tok.span;
            }
            _ => {
                if stage == BundleStage::BeforeSchema {
                    return Err(Box::new(malformed_bundle(
                        "SQL tokens found before first '-- @schema <name>' directive",
                        &source,
                        tok.span,
                    )));
                }
                cur_tokens.push(tok);
            }
        }
    }

    flush(
        stage,
        &cur_id,
        cur_header,
        &mut cur_tokens,
        &source,
        &mut schema,
        &mut migrations,
        &mut queries,
    )?;

    let Some(schema_sec) = schema else {
        return Err(Box::new(malformed_bundle(
            "missing required '-- @schema <name>' section",
            &source,
            RawSpan::point(source.bytes.len()),
        )));
    };

    let schema_name = schema_sec.id.clone();
    Ok(ParsedBundle {
        schema_name,
        sources: vec![source],
        schema: schema_sec,
        migrations,
        queries,
    })
}

fn split_homogeneous_sections(
    source: &FileSource,
    source_idx: usize,
    tokens: Vec<Token>,
    expected_kind: &str,
) -> Result<Vec<SectionSlice>, Box<Diagnostic>> {
    let mut sections = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut cur_id: Option<String> = None;
    let mut cur_header = RawSpan::point(0);
    let mut cur_tokens: Vec<Token> = Vec::new();

    for tok in tokens {
        match tok.kind {
            TokenKind::Eof => break,
            TokenKind::Directive { raw_kind, raw_rest } => {
                let kind_lc = raw_kind.to_ascii_lowercase();
                if kind_lc != expected_kind {
                    return Err(Box::new(malformed_bundle(
                        format!(
                            "expected '-- @{expected_kind}' directive in this file, found '-- @{raw_kind}'"
                        ),
                        source,
                        tok.span,
                    )));
                }
                if raw_rest.is_empty()
                    || raw_rest.contains([' ', '\t'])
                    || !is_valid_section_id(&raw_rest)
                {
                    return Err(Box::new(malformed_bundle(
                        format!("invalid or missing ID '{raw_rest}' for '-- @{expected_kind}'"),
                        source,
                        tok.span,
                    )));
                }
                if let Some(prev_id) = cur_id.take() {
                    if cur_tokens.is_empty() {
                        return Err(Box::new(malformed_bundle(
                            format!("empty {expected_kind} section '{prev_id}'"),
                            source,
                            cur_header,
                        )));
                    }
                    let eof_off = cur_tokens
                        .last()
                        .map_or(source.bytes.len(), |t| t.span.end());
                    cur_tokens.push(Token {
                        kind: TokenKind::Eof,
                        span: RawSpan::point(eof_off),
                    });
                    sections.push(SectionSlice {
                        source_idx,
                        id: prev_id,
                        tokens: std::mem::take(&mut cur_tokens),
                        header_span: cur_header,
                    });
                }
                if !seen_ids.insert(raw_rest.clone()) {
                    return Err(Box::new(malformed_bundle(
                        format!("duplicate {expected_kind} ID '{raw_rest}'"),
                        source,
                        tok.span,
                    )));
                }
                cur_id = Some(raw_rest);
                cur_header = tok.span;
            }
            _ => {
                if cur_id.is_none() {
                    return Err(Box::new(malformed_bundle(
                        format!("SQL tokens found before first '-- @{expected_kind}' directive"),
                        source,
                        tok.span,
                    )));
                }
                cur_tokens.push(tok);
            }
        }
    }

    if let Some(prev_id) = cur_id.take() {
        if cur_tokens.is_empty() {
            return Err(Box::new(malformed_bundle(
                format!("empty {expected_kind} section '{prev_id}'"),
                source,
                cur_header,
            )));
        }
        let eof_off = cur_tokens
            .last()
            .map_or(source.bytes.len(), |t| t.span.end());
        cur_tokens.push(Token {
            kind: TokenKind::Eof,
            span: RawSpan::point(eof_off),
        });
        sections.push(SectionSlice {
            source_idx,
            id: prev_id,
            tokens: cur_tokens,
            header_span: cur_header,
        });
    }

    Ok(sections)
}

fn split_semicolon_queries(
    source: &FileSource,
    source_idx: usize,
    tokens: Vec<Token>,
) -> Result<Vec<SectionSlice>, Box<Diagnostic>> {
    // Validate first via parse_query_list or split cleanly on top-level semicolons
    let mut sections = Vec::new();
    let mut cur: Vec<Token> = Vec::new();
    let mut q_idx = 0usize;

    for tok in tokens {
        if matches!(tok.kind, TokenKind::Eof) {
            break;
        }
        let is_semi = matches!(tok.kind, TokenKind::Semi);
        let tok_span = tok.span;
        cur.push(tok);
        if is_semi {
            q_idx += 1;
            let header = cur[0].span;
            cur.push(Token {
                kind: TokenKind::Eof,
                span: RawSpan::point(tok_span.end()),
            });
            sections.push(SectionSlice {
                source_idx,
                id: format!("q{q_idx:03}"),
                tokens: std::mem::take(&mut cur),
                header_span: header,
            });
        }
    }

    if !cur.is_empty() {
        // Missing trailing ';' -> pass through so parser emits DQT006 at exact EOF
        q_idx += 1;
        let header = cur[0].span;
        cur.push(Token {
            kind: TokenKind::Eof,
            span: RawSpan::point(source.bytes.len()),
        });
        sections.push(SectionSlice {
            source_idx,
            id: format!("q{q_idx:03}"),
            tokens: cur,
            header_span: header,
        });
    }

    Ok(sections)
}

struct ParsedQuery {
    id: String,
    source_idx: usize,
    query: Option<SelectQuery>,
    ast_nodes: usize,
}

enum QueryTrackState {
    Working {
        cols: Vec<OutputCol>,
        warn_counts: BTreeMap<(&'static str, String), usize>,
    },
    Broken,
}

fn replay_bundle(bundle: ParsedBundle, cfg: &MigrateConfig, max_depth: usize) -> MigrateResult {
    let mut diags: Vec<Diagnostic> = Vec::new();
    let mut total_ast_nodes = 0usize;

    if bundle.migrations.len() > MAX_MIGRATIONS {
        let over = &bundle.migrations[MAX_MIGRATIONS];
        let src = &bundle.sources[over.source_idx];
        diags.push(Diagnostic::new(
            "DQT005",
            "budget_limit",
            Severity::Error,
            RuleTier::Incomplete,
            format!("migration step count exceeded maximum of {MAX_MIGRATIONS}"),
            &src.artifact,
            src.resolve(over.header_span),
        ));
        return finish_migrate_result(cfg, bundle.schema_name, Vec::new(), Vec::new(), diags);
    }

    if bundle.queries.len() > MAX_QUERIES {
        let over = &bundle.queries[MAX_QUERIES];
        let src = &bundle.sources[over.source_idx];
        diags.push(Diagnostic::new(
            "DQT005",
            "budget_limit",
            Severity::Error,
            RuleTier::Incomplete,
            format!("query count exceeded maximum of {MAX_QUERIES}"),
            &src.artifact,
            src.resolve(over.header_span),
        ));
        return finish_migrate_result(cfg, bundle.schema_name, Vec::new(), Vec::new(), diags);
    }

    // 1. Parse and fold baseline schema S0
    let schema_src = &bundle.sources[bundle.schema.source_idx];
    let (schema_ddls, schema_nodes) = match parse_ddl_statements(
        &bundle.schema.tokens,
        max_depth,
        MAX_AST_NODES_MIGRATE.saturating_sub(total_ast_nodes),
    ) {
        Ok(res) => res,
        Err(err) => {
            diags.push(Diagnostic::new(
                err.rule_id,
                err.code,
                Severity::Error,
                RuleTier::Incomplete,
                err.message,
                &schema_src.artifact,
                schema_src.resolve(err.span),
            ));
            return finish_migrate_result(cfg, bundle.schema_name, Vec::new(), Vec::new(), diags);
        }
    };
    total_ast_nodes += schema_nodes;

    let mut catalog = SchemaCatalog::default();
    for ddl in &schema_ddls {
        if let Err(err) = apply_ddl(
            &mut catalog,
            ddl,
            &schema_src.line_index,
            &schema_src.bytes,
            &schema_src.artifact,
            false,
        ) {
            let mut base_err = Diagnostic::new(
                "DQT200",
                "baseline_invalid",
                Severity::Error,
                RuleTier::Incomplete,
                format!("baseline schema invalid ({}): {}", err.code, err.message),
                err.artifact,
                err.span,
            );
            base_err.origin = Some("baseline".to_string());
            diags.push(base_err);
            return finish_migrate_result(cfg, bundle.schema_name, Vec::new(), Vec::new(), diags);
        }
    }

    // Record any baseline DDL default warnings with origin="baseline"
    {
        let mut sink = CoercionSink::new(
            &schema_src.line_index,
            &schema_src.bytes,
            &schema_src.artifact,
        );
        sink.check_ddl_defaults(&schema_ddls);
        for mut w in sink.into_diagnostics() {
            w.origin = Some("baseline".to_string());
            diags.push(w);
        }
    }

    // 2. Parse all migration steps upfront (so syntax/unsupported/budget errors fail closed immediately)
    let mut parsed_steps: Vec<(String, usize, Vec<DdlStmt>)> =
        Vec::with_capacity(bundle.migrations.len());
    for step_sec in &bundle.migrations {
        let src = &bundle.sources[step_sec.source_idx];
        let rem_ast = MAX_AST_NODES_MIGRATE.saturating_sub(total_ast_nodes);
        match parse_ddl_statements(&step_sec.tokens, max_depth, rem_ast) {
            Ok((ddls, used)) => {
                total_ast_nodes += used;
                parsed_steps.push((step_sec.id.clone(), step_sec.source_idx, ddls));
            }
            Err(err) => {
                let mut d = Diagnostic::new(
                    err.rule_id,
                    err.code,
                    Severity::Error,
                    RuleTier::Incomplete,
                    err.message,
                    &src.artifact,
                    src.resolve(err.span),
                );
                d.step_id = Some(step_sec.id.clone());
                diags.push(d);
                return finish_migrate_result(
                    cfg,
                    bundle.schema_name,
                    Vec::new(),
                    Vec::new(),
                    diags,
                );
            }
        }
    }

    // 3. Parse all queries (checking multi-statement @query -> DQT009!)
    let mut parsed_queries: Vec<ParsedQuery> = Vec::with_capacity(bundle.queries.len());
    for q_sec in &bundle.queries {
        let src = &bundle.sources[q_sec.source_idx];
        // Check for multi-statement @query (any non-Eof token after first Semi)
        if let Some(semi_pos) = q_sec
            .tokens
            .iter()
            .position(|t| matches!(t.kind, TokenKind::Semi))
        {
            if let Some(extra) = q_sec.tokens.get(semi_pos + 1) {
                if !matches!(extra.kind, TokenKind::Eof) {
                    let mut d = malformed_bundle(
                        format!(
                            "query section '{}' contains multiple statements; each @query must contain exactly one SELECT",
                            q_sec.id
                        ),
                        src,
                        extra.span,
                    );
                    d.query_id = Some(q_sec.id.clone());
                    diags.push(d);
                    return finish_migrate_result(
                        cfg,
                        bundle.schema_name,
                        Vec::new(),
                        Vec::new(),
                        diags,
                    );
                }
            }
        }

        let rem_ast = MAX_AST_NODES_MIGRATE.saturating_sub(total_ast_nodes);
        match parse_single_query(&q_sec.tokens, max_depth, rem_ast) {
            Ok((q, used)) => {
                total_ast_nodes += used;
                parsed_queries.push(ParsedQuery {
                    id: q_sec.id.clone(),
                    source_idx: q_sec.source_idx,
                    query: Some(q),
                    ast_nodes: used.max(1),
                });
            }
            Err(err) => {
                // Also support parse_query_list unused-check by keeping parser helper clean
                let _ = parse_query_list;
                // Anti-DoS depth/budget errors abort immediately as incomplete-tier diagnostics.
                if matches!(err.rule_id, "DQT004" | "DQT005") {
                    let mut d = Diagnostic::new(
                        err.rule_id,
                        err.code,
                        Severity::Error,
                        RuleTier::Incomplete,
                        err.message,
                        &src.artifact,
                        src.resolve(err.span),
                    );
                    d.query_id = Some(q_sec.id.clone());
                    diags.push(d);
                    return finish_migrate_result(
                        cfg,
                        bundle.schema_name,
                        Vec::new(),
                        Vec::new(),
                        diags,
                    );
                }
                // Query parse errors (including DQT111/DQT115/DQT117) mark the baseline query
                // invalid with an incomplete-tier diagnostic and continue replaying DDL steps
                // so DDL hazards and remaining queries are still reported.
                let (rule_id, code, msg) = if matches!(err.rule_id, "DQT111" | "DQT115" | "DQT117")
                {
                    (
                        "DQT200",
                        "baseline_invalid",
                        format!(
                            "query '{}' failed baseline validation ({}): {}",
                            q_sec.id, err.code, err.message
                        ),
                    )
                } else {
                    (err.rule_id, err.code, err.message)
                };
                let mut d = Diagnostic::new(
                    rule_id,
                    code,
                    Severity::Error,
                    RuleTier::Incomplete,
                    msg,
                    &src.artifact,
                    src.resolve(err.span),
                );
                d.query_id = Some(q_sec.id.clone());
                d.origin = Some("baseline".to_string());
                diags.push(d);
                parsed_queries.push(ParsedQuery {
                    id: q_sec.id.clone(),
                    source_idx: q_sec.source_idx,
                    query: None,
                    ast_nodes: 0,
                });
            }
        }
    }

    // 4. Evaluate baseline contracts Contract(Q_j, S0)
    let mut query_states: Vec<QueryTrackState> = Vec::with_capacity(parsed_queries.len());
    let mut query_ever_failed: Vec<bool> = vec![false; parsed_queries.len()];
    let mut baseline_broken: Vec<bool> = vec![false; parsed_queries.len()];

    for (q_idx, pq) in parsed_queries.iter().enumerate() {
        let Some(ref q) = pq.query else {
            baseline_broken[q_idx] = true;
            query_ever_failed[q_idx] = true;
            query_states.push(QueryTrackState::Broken);
            continue;
        };
        let src = &bundle.sources[pq.source_idx];
        match check_query_against_catalog(
            &catalog,
            q,
            &src.line_index,
            &src.bytes,
            &src.artifact,
            max_depth,
        ) {
            Ok((cols, warnings)) => {
                let mut counts = BTreeMap::new();
                for mut w in warnings {
                    *counts.entry((w.rule_id, w.message.clone())).or_insert(0) += 1;
                    w.query_id = Some(pq.id.clone());
                    w.origin = Some("baseline".to_string());
                    diags.push(w);
                }
                query_states.push(QueryTrackState::Working {
                    cols,
                    warn_counts: counts,
                });
            }
            Err(err) => {
                baseline_broken[q_idx] = true;
                query_ever_failed[q_idx] = true;
                let mut d = Diagnostic::new(
                    "DQT200",
                    "baseline_invalid",
                    Severity::Error,
                    RuleTier::Incomplete,
                    format!(
                        "query '{}' failed against baseline schema ({}): {}",
                        pq.id, err.code, err.message
                    ),
                    err.artifact,
                    err.span,
                );
                d.query_id = Some(pq.id.clone());
                d.origin = Some("baseline".to_string());
                diags.push(d);
                query_states.push(QueryTrackState::Broken);
            }
        }
    }

    // 5. Replay ordered steps M_1 .. M_k (still analyzes DDL hazards & valid queries even when
    // one or more baseline queries failed validation with incomplete-tier DQT200).
    let mut step_reports: Vec<StepReport> = Vec::with_capacity(parsed_steps.len());
    let mut work_budget = MigrateWorkBudget::new(cfg.max_work_units);

    for (step_id, step_src_idx, ddls) in &parsed_steps {
        let step_src = &bundle.sources[*step_src_idx];
        let mut pre_step_tables: BTreeSet<String> = catalog.tables.keys().cloned().collect();
        let diag_start_idx = diags.len();

        // Classify and apply each DDL in M_i
        for ddl in ddls {
            classify_ddl_hazard(
                &catalog,
                &pre_step_tables,
                ddl,
                step_src,
                step_id,
                &mut diags,
            );

            // Check new DDL default coercion warnings (non-baseline, attributed to step_id)
            let mut def_sink =
                CoercionSink::new(&step_src.line_index, &step_src.bytes, &step_src.artifact);
            def_sink.check_ddl_defaults(std::slice::from_ref(ddl));
            for mut w in def_sink.into_diagnostics() {
                w.step_id = Some(step_id.clone());
                diags.push(w);
            }

            if let Err(mut err) = apply_ddl(
                &mut catalog,
                ddl,
                &step_src.line_index,
                &step_src.bytes,
                &step_src.artifact,
                true,
            ) {
                err.step_id = Some(step_id.clone());
                diags.push(*err);
            } else if let DdlStmt::AlterRenameTable { table, to, .. } = ddl {
                // Keep tracking pre-existing tables under their new name within the same step
                // so a subsequent ADD COLUMN ... NOT NULL without DEFAULT still triggers DQT201.
                if pre_step_tables.remove(&table.name) {
                    pre_step_tables.insert(to.name.clone());
                }
            }
        }

        // Re-check every baseline-valid query Q_j against S_i and diff S_{i-1} -> S_i
        for (q_idx, pq) in parsed_queries.iter().enumerate() {
            if baseline_broken[q_idx] {
                continue;
            }
            let Some(ref q) = pq.query else {
                continue;
            };
            if !work_budget.debit(pq.ast_nodes) {
                let q_src = &bundle.sources[pq.source_idx];
                let mut d = Diagnostic::new(
                    "DQT005",
                    "budget_limit",
                    Severity::Error,
                    RuleTier::Incomplete,
                    format!(
                        "migration analysis work budget exceeded ({} > {} units)",
                        work_budget.used(),
                        work_budget.max()
                    ),
                    &q_src.artifact,
                    q_src.eof_span(),
                );
                d.step_id = Some(step_id.clone());
                d.query_id = Some(pq.id.clone());
                diags.push(d);
                return finish_migrate_result(
                    cfg,
                    bundle.schema_name,
                    step_reports,
                    Vec::new(),
                    diags,
                );
            }

            let q_src = &bundle.sources[pq.source_idx];
            match check_query_against_catalog(
                &catalog,
                q,
                &q_src.line_index,
                &q_src.bytes,
                &q_src.artifact,
                max_depth,
            ) {
                Ok((new_cols, new_warnings)) => {
                    let mut new_counts: BTreeMap<(&'static str, String), usize> = BTreeMap::new();
                    for w in &new_warnings {
                        *new_counts
                            .entry((w.rule_id, w.message.clone()))
                            .or_insert(0) += 1;
                    }

                    if let QueryTrackState::Working {
                        cols: old_cols,
                        warn_counts: old_counts,
                    } = &query_states[q_idx]
                    {
                        let had_contract_issue = diff_query_contracts(
                            old_cols, &new_cols, &pq.id, step_id, q_src, q.span, &mut diags,
                        );
                        if had_contract_issue {
                            query_ever_failed[q_idx] = true;
                        }

                        // Diff coercion warnings S_{i-1} -> S_i for NEW regressions (DQT214)
                        let mut emitted_new: BTreeMap<(&'static str, String), usize> =
                            BTreeMap::new();
                        for w in &new_warnings {
                            let key = (w.rule_id, w.message.clone());
                            let old_c = old_counts.get(&key).copied().unwrap_or(0);
                            let seen_c = emitted_new.entry(key).or_insert(0);
                            *seen_c += 1;
                            if *seen_c > old_c {
                                let mut reg = Diagnostic::new(
                                    "DQT214",
                                    "query_new_coercion_risk",
                                    Severity::Warning,
                                    RuleTier::Finding,
                                    format!(
                                        "migration '{}' introduced new coercion risk {} ({}) in query '{}': {}",
                                        step_id, w.rule_id, w.code, pq.id, w.message
                                    ),
                                    &w.artifact,
                                    w.span,
                                );
                                reg.step_id = Some(step_id.clone());
                                reg.query_id = Some(pq.id.clone());
                                diags.push(reg);
                            }
                        }
                    }

                    query_states[q_idx] = QueryTrackState::Working {
                        cols: new_cols,
                        warn_counts: new_counts,
                    };
                }
                Err(err) => {
                    query_ever_failed[q_idx] = true;
                    // Attribute once at the first step where the query transitions Working -> Broken
                    if matches!(query_states[q_idx], QueryTrackState::Working { .. }) {
                        let mut broken = Diagnostic::new(
                            "DQT211",
                            "query_broken_by_migration",
                            Severity::Error,
                            RuleTier::Finding,
                            format!(
                                "query '{}' broken by migration '{}' ({}): {}",
                                pq.id, step_id, err.code, err.message
                            ),
                            err.artifact,
                            err.span,
                        );
                        broken.step_id = Some(step_id.clone());
                        broken.query_id = Some(pq.id.clone());
                        diags.push(broken);
                    }
                    query_states[q_idx] = QueryTrackState::Broken;
                }
            }
        }

        // Summarize step compatibility after applying escalation rules locally
        let mut step_blocking = 0usize;
        let mut step_warnings = 0usize;
        for d in &diags[diag_start_idx..] {
            if is_diag_blocking_under_cfg(d, cfg) {
                step_blocking += 1;
            } else if d.severity == Severity::Warning {
                step_warnings += 1;
            }
        }
        step_reports.push(StepReport {
            step_id: step_id.clone(),
            artifact: step_src.artifact.clone(),
            compatible: step_blocking == 0,
            blocking_count: step_blocking,
            warning_count: step_warnings,
        });
    }

    // Build per-query summary reports
    let mut query_reports: Vec<QueryReport> = Vec::with_capacity(parsed_queries.len());
    for (idx, pq) in parsed_queries.iter().enumerate() {
        let q_src = &bundle.sources[pq.source_idx];
        let final_cols = match &query_states[idx] {
            QueryTrackState::Working { cols, .. } => cols.clone(),
            QueryTrackState::Broken => Vec::new(),
        };
        let q_blocking = diags.iter().any(|d| {
            d.query_id.as_deref() == Some(pq.id.as_str()) && is_diag_blocking_under_cfg(d, cfg)
        });
        query_reports.push(QueryReport {
            query_id: pq.id.clone(),
            artifact: q_src.artifact.clone(),
            compatible: !q_blocking && !query_ever_failed[idx],
            final_columns: final_cols,
        });
    }

    finish_migrate_result(cfg, bundle.schema_name, step_reports, query_reports, diags)
}

fn classify_ddl_hazard(
    catalog: &SchemaCatalog,
    pre_step_tables: &BTreeSet<String>,
    ddl: &DdlStmt,
    src: &FileSource,
    step_id: &str,
    diags: &mut Vec<Diagnostic>,
) {
    let mut push =
        |rule_id: &'static str, code: &'static str, sev: Severity, msg: String, raw: RawSpan| {
            let mut d = Diagnostic::new(
                rule_id,
                code,
                sev,
                RuleTier::Finding,
                msg,
                &src.artifact,
                src.resolve(raw),
            );
            d.step_id = Some(step_id.to_string());
            diags.push(d);
        };

    match ddl {
        DdlStmt::CreateTable { .. } => {}
        DdlStmt::AlterAddColumn { table, col, span } => {
            if pre_step_tables.contains(&table.name) && col.required() {
                let has_valid_default = matches!(
                    &col.default,
                    Some(def) if !matches!(def.lit, Literal::Null)
                );
                if !has_valid_default {
                    push(
                        "DQT201",
                        "breaking_add_not_null_no_default",
                        Severity::Error,
                        format!(
                            "adding NOT NULL column '{}.{}' without a non-null DEFAULT fails on existing rows",
                            table.name, col.name.name
                        ),
                        *span,
                    );
                }
            }
        }
        DdlStmt::DropTable { table, span } => {
            if catalog.tables.contains_key(&table.name) {
                push(
                    "DQT202",
                    "breaking_drop_table",
                    Severity::Error,
                    format!("dropping table '{}' breaks existing readers", table.name),
                    *span,
                );
            }
        }
        DdlStmt::AlterDropColumn { table, col, span } => {
            if let Some(t) = catalog.tables.get(&table.name) {
                if t.cols.iter().any(|c| c.name == col.name) {
                    push(
                        "DQT203",
                        "breaking_drop_column",
                        Severity::Error,
                        format!(
                            "dropping column '{}.{}' breaks queries referencing it",
                            table.name, col.name
                        ),
                        *span,
                    );
                }
            }
        }
        DdlStmt::AlterRenameTable { table, to, span } => {
            if catalog.tables.contains_key(&table.name) && table.name != to.name {
                push(
                    "DQT204",
                    "breaking_rename",
                    Severity::Error,
                    format!(
                        "renaming table '{}' to '{}' breaks existing references",
                        table.name, to.name
                    ),
                    *span,
                );
            }
        }
        DdlStmt::AlterRenameColumn {
            table,
            from,
            to,
            span,
        } => {
            if let Some(t) = catalog.tables.get(&table.name) {
                if t.cols.iter().any(|c| c.name == from.name) && from.name != to.name {
                    push(
                        "DQT204",
                        "breaking_rename",
                        Severity::Error,
                        format!(
                            "renaming column '{}.{}' to '{}' breaks existing references",
                            table.name, from.name, to.name
                        ),
                        *span,
                    );
                }
            }
        }
        DdlStmt::AlterColumnType {
            table,
            col,
            new_type,
            span,
            ..
        } => {
            if let Some(t) = catalog.tables.get(&table.name) {
                if let Some(c) = t.cols.iter().find(|c| c.name == col.name) {
                    match classify_conversion(c.ty, *new_type) {
                        ConversionKind::Identity => {}
                        ConversionKind::LosslessWidening => {
                            push(
                                "DQT207",
                                "warning_widening_type_change",
                                Severity::Warning,
                                format!(
                                    "widening column '{}.{}' from '{}' to '{}'",
                                    table.name,
                                    col.name,
                                    c.ty.display_name(),
                                    new_type.display_name()
                                ),
                                *span,
                            );
                        }
                        ConversionKind::LossyNumericOrNarrowing
                        | ConversionKind::TimezoneShift
                        | ConversionKind::Incompatible => {
                            push(
                                "DQT205",
                                "breaking_narrowing_or_lossy_type_change",
                                Severity::Error,
                                format!(
                                    "lossy, narrowing, timezone-shifting, or incompatible type change on '{}.{}' from '{}' to '{}'",
                                    table.name,
                                    col.name,
                                    c.ty.display_name(),
                                    new_type.display_name()
                                ),
                                *span,
                            );
                        }
                    }
                }
            }
        }
        DdlStmt::AlterColumnSetNotNull { table, col, span } => {
            if let Some(t) = catalog.tables.get(&table.name) {
                if let Some(c) = t.cols.iter().find(|c| c.name == col.name) {
                    if !c.required {
                        push(
                            "DQT206",
                            "breaking_set_not_null",
                            Severity::Error,
                            format!(
                                "SET NOT NULL on nullable column '{}.{}' fails if NULL rows exist",
                                table.name, col.name
                            ),
                            *span,
                        );
                    }
                }
            }
        }
        DdlStmt::AlterColumnDropNotNull { table, col, span } => {
            if let Some(t) = catalog.tables.get(&table.name) {
                if let Some(c) = t.cols.iter().find(|c| c.name == col.name) {
                    if c.required {
                        push(
                            "DQT208",
                            "warning_drop_not_null",
                            Severity::Warning,
                            format!(
                                "DROP NOT NULL on column '{}.{}' weakens nullability contract",
                                table.name, col.name
                            ),
                            *span,
                        );
                    }
                }
            }
        }
    }
}

fn diff_query_contracts(
    old_cols: &[OutputCol],
    new_cols: &[OutputCol],
    query_id: &str,
    step_id: &str,
    q_src: &FileSource,
    q_span: RawSpan,
    diags: &mut Vec<Diagnostic>,
) -> bool {
    // Check pure trailing SELECT * append: identical prefix 0..old_cols.len() and all appended
    // trailing columns came from `*` / `alias.*` expansion.
    if new_cols.len() > old_cols.len() {
        let prefix_exact = old_cols
            .iter()
            .zip(new_cols.iter())
            .all(|(a, b)| a.name == b.name && a.ty == b.ty && a.fact_never == b.fact_never);
        let all_trailing_from_star = new_cols[old_cols.len()..].iter().all(|c| c.from_star);
        if prefix_exact && all_trailing_from_star {
            let added: Vec<&str> = new_cols[old_cols.len()..]
                .iter()
                .map(|c| c.name.as_str())
                .collect();
            let mut d = Diagnostic::new(
                "DQT215",
                "query_star_columns_appended",
                Severity::Warning,
                RuleTier::Finding,
                format!(
                    "query '{}' appended {} trailing column(s) via SELECT * at step '{}': {}",
                    query_id,
                    added.len(),
                    step_id,
                    added.join(", ")
                ),
                &q_src.artifact,
                q_src.resolve(q_span),
            );
            d.step_id = Some(step_id.to_string());
            d.query_id = Some(query_id.to_string());
            diags.push(d);
            return false;
        }
    }

    let mut had_error = false;
    let common_len = old_cols.len().min(new_cols.len());

    if old_cols.len() != new_cols.len() {
        had_error = true;
        let mut d = Diagnostic::new(
            "DQT213",
            "query_output_type_changed",
            Severity::Error,
            RuleTier::Finding,
            format!(
                "query '{}' output column count changed from {} to {} at step '{}'",
                query_id,
                old_cols.len(),
                new_cols.len(),
                step_id
            ),
            &q_src.artifact,
            q_src.resolve(q_span),
        );
        d.step_id = Some(step_id.to_string());
        d.query_id = Some(query_id.to_string());
        diags.push(d);
    }

    for idx in 0..common_len {
        let old_c = &old_cols[idx];
        let new_c = &new_cols[idx];
        if old_c.name != new_c.name || old_c.ty != new_c.ty {
            had_error = true;
            let mut d = Diagnostic::new(
                "DQT213",
                "query_output_type_changed",
                Severity::Error,
                RuleTier::Finding,
                format!(
                    "query '{}' column #{} changed from '{} {}' to '{} {}' at step '{}'",
                    query_id,
                    idx + 1,
                    old_c.name,
                    old_c.ty.display_name(),
                    new_c.name,
                    new_c.ty.display_name(),
                    step_id
                ),
                &q_src.artifact,
                q_src.resolve(q_span),
            );
            d.step_id = Some(step_id.to_string());
            d.query_id = Some(query_id.to_string());
            diags.push(d);
        }
        if old_c.name == new_c.name && old_c.fact_never && !new_c.fact_never {
            had_error = true;
            let mut d = Diagnostic::new(
                "DQT212",
                "query_nullability_weakened",
                Severity::Error,
                RuleTier::Finding,
                format!(
                    "query '{}' column '{}' nullability weakened from never to maybe at step '{}'",
                    query_id, old_c.name, step_id
                ),
                &q_src.artifact,
                q_src.resolve(q_span),
            );
            d.step_id = Some(step_id.to_string());
            d.query_id = Some(query_id.to_string());
            diags.push(d);
        }
    }

    had_error
}

fn should_escalate_migrate(d: &Diagnostic, cfg: &MigrateConfig) -> bool {
    if d.severity != Severity::Warning || d.origin.as_deref() == Some("baseline") {
        return false;
    }
    if cfg.fail_on == FailOn::Warning {
        return true;
    }
    if cfg.dual_read && d.rule_id == "DQT215" {
        return true;
    }
    if cfg.strict_coercion && (d.rule_id == "DQT214" || d.rule_id.starts_with("DQT3")) {
        return true;
    }
    false
}

fn is_diag_blocking_under_cfg(d: &Diagnostic, cfg: &MigrateConfig) -> bool {
    if d.is_incomplete() {
        return true;
    }
    if cfg.fail_on == FailOn::None {
        return false;
    }
    if d.severity == Severity::Error || d.escalated || should_escalate_migrate(d, cfg) {
        return true;
    }
    false
}

fn finish_migrate_result(
    cfg: &MigrateConfig,
    schema_name: String,
    steps: Vec<StepReport>,
    queries: Vec<QueryReport>,
    mut diagnostics: Vec<Diagnostic>,
) -> MigrateResult {
    for d in &mut diagnostics {
        if should_escalate_migrate(d, cfg) {
            d.escalated = true;
        }
    }
    let is_blocking = |d: &Diagnostic| is_diag_blocking_under_cfg(d, cfg);
    sort_diagnostics(&mut diagnostics, is_blocking);
    let analysis_complete = !diagnostics.iter().any(Diagnostic::is_incomplete);
    let blocking_count = diagnostics.iter().filter(|d| is_blocking(d)).count();
    let total_diagnostics = diagnostics.len();
    let truncated =
        DiagBudget::truncate_blocking_first(&mut diagnostics, &cfg.artifact, MAX_DIAGNOSTICS);
    MigrateResult {
        schema_name,
        ok: blocking_count == 0 && analysis_complete,
        analysis_complete,
        fail_on: cfg.fail_on,
        strict_coercion: cfg.strict_coercion,
        dual_read: cfg.dual_read,
        blocking_count,
        total_diagnostics,
        truncated,
        steps,
        queries,
        diagnostics,
    }
}
