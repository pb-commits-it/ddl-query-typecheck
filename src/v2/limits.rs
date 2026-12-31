use std::io::{self, Read};

use crate::v2::span::{Diagnostic, RuleTier, Severity, Span};

pub const DEFAULT_MAX_BYTES: usize = 262_144;
pub const HARD_MAX_BYTES: usize = 1_048_576;
pub const MAX_TOKENS: usize = 32_768;
pub const DEFAULT_MAX_DEPTH: usize = 64;
pub const HARD_MAX_DEPTH: usize = 128;
pub const MAX_AST_NODES_CHECK: usize = 16_384;
pub const MAX_AST_NODES_MIGRATE: usize = 65_536;
pub const MAX_WORD_BYTES: usize = 64;
pub const MAX_TABLES: usize = 256;
pub const MAX_COLS_PER_TABLE: usize = 128;
pub const MAX_CTES: usize = 32;
pub const MAX_JOINS: usize = 16;
pub const MAX_SELECT_ITEMS: usize = 256;
pub const MAX_MIGRATIONS: usize = 256;
pub const MAX_QUERIES: usize = 256;
/// Calibrated empirically against a 256-step x 256-query 4-predicate WHERE bundle
/// (1,245,184 units, ~75 ms on release CPU) and sized to 256 x 256 x 64 = 4,194,304
/// so realistic maximum-legal-product workloads stay well under budget while still
/// enforcing a hard anti-DoS cap reachable at the exact constant boundary.
pub const MAX_MIGRATE_WORK_UNITS: usize = 4_194_304;
pub const MAX_DIAGNOSTICS: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_work_units: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_work_units: MAX_MIGRATE_WORK_UNITS,
        }
    }
}

impl Limits {
    pub fn clamped(max_bytes: usize, max_depth: usize, max_work_units: usize) -> Self {
        Self {
            max_bytes: max_bytes.clamp(1, HARD_MAX_BYTES),
            max_depth: max_depth.clamp(1, HARD_MAX_DEPTH),
            max_work_units: max_work_units.max(1),
        }
    }
}

pub enum BoundedRead {
    Bytes(Vec<u8>),
    LimitExceeded(Vec<u8>),
}

/// Read at most `max_bytes + 1` bytes from `reader` so unbounded streams (such as `/dev/zero`)
/// terminate immediately with `BoundedRead::LimitExceeded`.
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

/// Closure-scoped recursion depth guard shared across all AST walkers.
#[inline]
pub fn with_depth<T, E, OnExceed, F>(
    depth: &mut usize,
    max_depth: usize,
    on_exceed: OnExceed,
    f: F,
) -> Result<T, E>
where
    OnExceed: FnOnce() -> E,
    F: FnOnce(&mut usize) -> Result<T, E>,
{
    if *depth >= max_depth {
        return Err(on_exceed());
    }
    *depth += 1;
    let res = f(depth);
    *depth -= 1;
    res
}

#[derive(Debug, Clone, Copy)]
pub struct AstBudget {
    used: usize,
    max: usize,
}

impl AstBudget {
    pub const fn new(max: usize) -> Self {
        Self { used: 0, max }
    }

    pub const fn used(self) -> usize {
        self.used
    }

    pub const fn remaining(self) -> usize {
        self.max.saturating_sub(self.used)
    }

    pub fn debit(&mut self) -> bool {
        self.used = self.used.saturating_add(1);
        self.used <= self.max
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MigrateWorkBudget {
    used: usize,
    max: usize,
}

impl MigrateWorkBudget {
    pub const fn new(max: usize) -> Self {
        Self {
            used: 0,
            max: if max == 0 { 1 } else { max },
        }
    }

    pub const fn used(self) -> usize {
        self.used
    }

    pub const fn max(self) -> usize {
        self.max
    }

    pub fn debit(&mut self, units: usize) -> bool {
        self.used = self.used.saturating_add(units.max(1));
        self.used <= self.max
    }
}

pub struct DiagBudget;

impl DiagBudget {
    /// Truncate sorted diagnostics (blocking items already ordered first) to `max_diags`,
    /// appending a `DQT007` note entry at the tail when truncated.
    pub fn truncate_blocking_first(
        diagnostics: &mut Vec<Diagnostic>,
        default_artifact: &str,
        max_diags: usize,
    ) -> bool {
        if diagnostics.len() <= max_diags {
            return false;
        }
        let keep = max_diags.saturating_sub(1);
        let dropped = diagnostics.len().saturating_sub(keep);
        let artifact = diagnostics
            .first()
            .map_or_else(|| default_artifact.to_string(), |d| d.artifact.clone());
        diagnostics.truncate(keep);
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
}
