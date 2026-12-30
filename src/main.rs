#![forbid(unsafe_code)]

mod check;
mod parse;
mod render;

use std::io::{self, Read, Write};
use std::process::ExitCode;

const MAX_INPUT_BYTES: usize = 16_384;

enum ReadOutcome {
    Bytes(Vec<u8>),
    LimitExceeded,
}

fn read_bounded_stdin() -> io::Result<ReadOutcome> {
    let mut buf = Vec::with_capacity(MAX_INPUT_BYTES + 1);
    let mut chunk = [0u8; 4096];
    let stdin = io::stdin();
    let mut lock = stdin.lock();

    loop {
        let remaining = (MAX_INPUT_BYTES + 1) - buf.len();
        if remaining == 0 {
            return Ok(ReadOutcome::LimitExceeded);
        }
        let want = remaining.min(chunk.len());
        match lock.read(&mut chunk[..want]) {
            Ok(0) => return Ok(ReadOutcome::Bytes(buf)),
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

fn main() -> ExitCode {
    if std::env::args_os().nth(1).is_some() {
        return ExitCode::from(2);
    }

    let input = match read_bounded_stdin() {
        Ok(ReadOutcome::Bytes(bytes)) => bytes,
        Ok(ReadOutcome::LimitExceeded) => {
            let out = render::render_error(parse::Diag::new("input_limit", MAX_INPUT_BYTES));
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
