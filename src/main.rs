#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use ddl_query_typecheck::v2::limits::{
    read_bounded, BoundedRead, DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH, HARD_MAX_BYTES,
    HARD_MAX_DEPTH, MAX_MIGRATE_WORK_UNITS,
};
use ddl_query_typecheck::v2::migrate::{
    analyze_migration_bundle, analyze_migration_files, make_migrate_input_limit, FailOn,
    MigrateConfig, MultiFileCliError,
};
use ddl_query_typecheck::v2::render_json::{render_check_json, render_migrate_json};
use ddl_query_typecheck::v2::render_sarif::{render_check_sarif, render_migrate_sarif};
use ddl_query_typecheck::v2::span::{encode_uri_path, validate_artifact_uri};
use ddl_query_typecheck::v2::{check_sql, make_input_limit_result, CheckConfig};
use ddl_query_typecheck::{check, parse, render};

const LEGACY_MAX_INPUT_BYTES: usize = 16_384;

enum LegacyReadOutcome {
    Bytes(Vec<u8>),
    LimitExceeded,
}

fn read_legacy_stdin() -> io::Result<LegacyReadOutcome> {
    let mut buf = Vec::with_capacity(LEGACY_MAX_INPUT_BYTES + 1);
    let mut chunk = [0u8; 4096];
    let stdin = io::stdin();
    let mut lock = stdin.lock();

    loop {
        let remaining = (LEGACY_MAX_INPUT_BYTES + 1) - buf.len();
        if remaining == 0 {
            return Ok(LegacyReadOutcome::LimitExceeded);
        }
        let want = remaining.min(chunk.len());
        match lock.read(&mut chunk[..want]) {
            Ok(0) => return Ok(LegacyReadOutcome::Bytes(buf)),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn write_once(bytes: &[u8]) -> io::Result<()> {
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    lock.write_all(bytes)?;
    lock.flush()
}

fn run_legacy() -> ExitCode {
    let input = match read_legacy_stdin() {
        Ok(LegacyReadOutcome::Bytes(bytes)) => bytes,
        Ok(LegacyReadOutcome::LimitExceeded) => {
            let out = render::render_error(parse::Diag::new("input_limit", LEGACY_MAX_INPUT_BYTES));
            return if write_once(out.as_bytes()).is_ok() {
                ExitCode::from(1)
            } else {
                ExitCode::from(2)
            };
        }
        Err(_) => return ExitCode::from(2),
    };

    let result = parse::parse(&input).and_then(|file| check::check(&file));
    match result {
        Ok(cols) => {
            let out = render::render_columns(&cols);
            if write_once(out.as_bytes()).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Err(diag) => {
            let out = render::render_error(diag);
            if write_once(out.as_bytes()).is_ok() {
                ExitCode::from(1)
            } else {
                ExitCode::from(2)
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Json,
    Sarif,
}

fn parse_fail_on(raw: Option<&str>) -> Option<FailOn> {
    match raw {
        Some("breaking") => Some(FailOn::Breaking),
        Some("error") => Some(FailOn::Error),
        Some("warning") => Some(FailOn::Warning),
        Some("none") => Some(FailOn::None),
        _ => None,
    }
}

fn parse_format(raw: Option<&str>) -> Option<OutputFormat> {
    match raw {
        Some("json") => Some(OutputFormat::Json),
        Some("sarif") => Some(OutputFormat::Sarif),
        _ => None,
    }
}

fn run_v2_check(args: &[OsString]) -> ExitCode {
    let mut file_path: Option<PathBuf> = None;
    let mut artifact_override: Option<String> = None;
    let mut max_depth = DEFAULT_MAX_DEPTH;
    let mut max_bytes = DEFAULT_MAX_BYTES;
    let mut fail_on = FailOn::Error;
    let mut format = OutputFormat::Json;
    let mut strict_coercion = false;

    let mut idx = 0usize;
    while idx < args.len() {
        let Some(flag) = args[idx].to_str() else {
            return ExitCode::from(2);
        };
        match flag {
            "--file" => {
                idx += 1;
                if idx >= args.len() || file_path.is_some() {
                    return ExitCode::from(2);
                }
                file_path = Some(PathBuf::from(&args[idx]));
            }
            "--artifact" => {
                idx += 1;
                if idx >= args.len() || artifact_override.is_some() {
                    return ExitCode::from(2);
                }
                let Some(raw) = args[idx].to_str() else {
                    return ExitCode::from(2);
                };
                match validate_artifact_uri(raw) {
                    Some(uri) => artifact_override = Some(uri),
                    None => return ExitCode::from(2),
                }
            }
            "--format" => {
                idx += 1;
                if idx >= args.len() {
                    return ExitCode::from(2);
                }
                match parse_format(args[idx].to_str()) {
                    Some(f) => format = f,
                    None => return ExitCode::from(2),
                }
            }
            "--fail-on" => {
                idx += 1;
                if idx >= args.len() {
                    return ExitCode::from(2);
                }
                match parse_fail_on(args[idx].to_str()) {
                    Some(f) => fail_on = f,
                    None => return ExitCode::from(2),
                }
            }
            "--strict-coercion" => {
                strict_coercion = true;
            }
            "--max-depth" => {
                idx += 1;
                if idx >= args.len() {
                    return ExitCode::from(2);
                }
                let Some(val) = args[idx].to_str().and_then(|s| s.parse::<usize>().ok()) else {
                    return ExitCode::from(2);
                };
                if !(1..=HARD_MAX_DEPTH).contains(&val) {
                    return ExitCode::from(2);
                }
                max_depth = val;
            }
            "--max-bytes" => {
                idx += 1;
                if idx >= args.len() {
                    return ExitCode::from(2);
                }
                let Some(val) = args[idx].to_str().and_then(|s| s.parse::<usize>().ok()) else {
                    return ExitCode::from(2);
                };
                if !(1..=HARD_MAX_BYTES).contains(&val) {
                    return ExitCode::from(2);
                }
                max_bytes = val;
            }
            _ => return ExitCode::from(2),
        }
        idx += 1;
    }

    if strict_coercion && fail_on == FailOn::None {
        return ExitCode::from(2);
    }

    let artifact = match artifact_override {
        Some(uri) => uri,
        None => match &file_path {
            Some(path) => encode_uri_path(path.as_os_str().as_encoded_bytes()),
            None => "stdin.sql".to_string(),
        },
    };

    let read_res = match &file_path {
        Some(path) => match File::open(path) {
            Ok(f) => read_bounded(f, max_bytes),
            Err(_) => return ExitCode::from(2),
        },
        None => {
            let stdin = io::stdin();
            let lock = stdin.lock();
            read_bounded(lock, max_bytes)
        }
    };

    let res = match read_res {
        Ok(BoundedRead::Bytes(bytes)) => check_sql(
            &bytes,
            &CheckConfig {
                artifact,
                max_depth,
                max_bytes,
                fail_on,
                strict_coercion,
            },
        ),
        Ok(BoundedRead::LimitExceeded(prefix)) => {
            make_input_limit_result(&artifact, &prefix, max_bytes, fail_on, strict_coercion)
        }
        Err(_) => return ExitCode::from(2),
    };

    let out = match format {
        OutputFormat::Json => render_check_json(&res),
        OutputFormat::Sarif => render_check_sarif(&res),
    };
    if write_once(out.as_bytes()).is_err() {
        return ExitCode::from(2);
    }
    if res.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run_v2_migrate(args: &[OsString]) -> ExitCode {
    let mut file_path: Option<PathBuf> = None;
    let mut schema_path: Option<PathBuf> = None;
    let mut migrations_path: Option<PathBuf> = None;
    let mut queries_path: Option<PathBuf> = None;
    let mut artifact_override: Option<String> = None;
    let mut max_depth = DEFAULT_MAX_DEPTH;
    let mut max_bytes = DEFAULT_MAX_BYTES;
    let mut fail_on = FailOn::Breaking;
    let mut format = OutputFormat::Json;
    let mut strict_coercion = false;
    let mut dual_read = false;

    let mut idx = 0usize;
    while idx < args.len() {
        let Some(flag) = args[idx].to_str() else {
            return ExitCode::from(2);
        };
        match flag {
            "--file" => {
                idx += 1;
                if idx >= args.len() || file_path.is_some() {
                    return ExitCode::from(2);
                }
                file_path = Some(PathBuf::from(&args[idx]));
            }
            "--schema" => {
                idx += 1;
                if idx >= args.len() || schema_path.is_some() {
                    return ExitCode::from(2);
                }
                schema_path = Some(PathBuf::from(&args[idx]));
            }
            "--migrations" => {
                idx += 1;
                if idx >= args.len() || migrations_path.is_some() {
                    return ExitCode::from(2);
                }
                migrations_path = Some(PathBuf::from(&args[idx]));
            }
            "--queries" => {
                idx += 1;
                if idx >= args.len() || queries_path.is_some() {
                    return ExitCode::from(2);
                }
                queries_path = Some(PathBuf::from(&args[idx]));
            }
            "--artifact" => {
                idx += 1;
                if idx >= args.len() || artifact_override.is_some() {
                    return ExitCode::from(2);
                }
                let Some(raw) = args[idx].to_str() else {
                    return ExitCode::from(2);
                };
                match validate_artifact_uri(raw) {
                    Some(uri) => artifact_override = Some(uri),
                    None => return ExitCode::from(2),
                }
            }
            "--format" => {
                idx += 1;
                if idx >= args.len() {
                    return ExitCode::from(2);
                }
                match parse_format(args[idx].to_str()) {
                    Some(f) => format = f,
                    None => return ExitCode::from(2),
                }
            }
            "--fail-on" => {
                idx += 1;
                if idx >= args.len() {
                    return ExitCode::from(2);
                }
                match parse_fail_on(args[idx].to_str()) {
                    Some(f) => fail_on = f,
                    None => return ExitCode::from(2),
                }
            }
            "--strict-coercion" => {
                strict_coercion = true;
            }
            "--dual-read" => {
                dual_read = true;
            }
            "--max-depth" => {
                idx += 1;
                if idx >= args.len() {
                    return ExitCode::from(2);
                }
                let Some(val) = args[idx].to_str().and_then(|s| s.parse::<usize>().ok()) else {
                    return ExitCode::from(2);
                };
                if !(1..=HARD_MAX_DEPTH).contains(&val) {
                    return ExitCode::from(2);
                }
                max_depth = val;
            }
            "--max-bytes" => {
                idx += 1;
                if idx >= args.len() {
                    return ExitCode::from(2);
                }
                let Some(val) = args[idx].to_str().and_then(|s| s.parse::<usize>().ok()) else {
                    return ExitCode::from(2);
                };
                if !(1..=HARD_MAX_BYTES).contains(&val) {
                    return ExitCode::from(2);
                }
                max_bytes = val;
            }
            _ => return ExitCode::from(2),
        }
        idx += 1;
    }

    if (strict_coercion || dual_read) && fail_on == FailOn::None {
        return ExitCode::from(2);
    }

    let any_multi = schema_path.is_some() || migrations_path.is_some() || queries_path.is_some();
    let res = if any_multi {
        if file_path.is_some() || artifact_override.is_some() {
            return ExitCode::from(2);
        }
        let (Some(sp), Some(mp)) = (schema_path.as_deref(), migrations_path.as_deref()) else {
            return ExitCode::from(2);
        };
        let cfg = MigrateConfig {
            artifact: String::new(),
            max_depth,
            max_bytes,
            max_work_units: MAX_MIGRATE_WORK_UNITS,
            fail_on,
            strict_coercion,
            dual_read,
        };
        match analyze_migration_files(sp, mp, queries_path.as_deref(), &cfg) {
            Ok(r) => r,
            Err(MultiFileCliError::Result(r)) => *r,
            Err(MultiFileCliError::IoOrSymlink) => return ExitCode::from(2),
        }
    } else {
        let artifact = match artifact_override {
            Some(uri) => uri,
            None => match &file_path {
                Some(path) => encode_uri_path(path.as_os_str().as_encoded_bytes()),
                None => "stdin.sql".to_string(),
            },
        };
        let cfg = MigrateConfig {
            artifact: artifact.clone(),
            max_depth,
            max_bytes,
            max_work_units: MAX_MIGRATE_WORK_UNITS,
            fail_on,
            strict_coercion,
            dual_read,
        };
        let read_res = match &file_path {
            Some(path) => match File::open(path) {
                Ok(f) => read_bounded(f, max_bytes),
                Err(_) => return ExitCode::from(2),
            },
            None => {
                let stdin = io::stdin();
                let lock = stdin.lock();
                read_bounded(lock, max_bytes)
            }
        };
        match read_res {
            Ok(BoundedRead::Bytes(bytes)) => analyze_migration_bundle(&bytes, &cfg),
            Ok(BoundedRead::LimitExceeded(prefix)) => {
                make_migrate_input_limit(&artifact, &prefix, max_bytes, &cfg)
            }
            Err(_) => return ExitCode::from(2),
        }
    };

    let out = match format {
        OutputFormat::Json => render_migrate_json(&res),
        OutputFormat::Sarif => render_migrate_sarif(&res),
    };
    if write_once(out.as_bytes()).is_err() {
        return ExitCode::from(2);
    }
    if res.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.is_empty() {
        return run_legacy();
    }
    match args[0].to_str() {
        Some("check") => run_v2_check(&args[1..]),
        Some("migrate") => run_v2_migrate(&args[1..]),
        _ => ExitCode::from(2),
    }
}
