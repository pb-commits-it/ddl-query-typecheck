use std::fmt::Write as _;

use crate::v2::check::OutputCol;
use crate::v2::migrate::MigrateResult;
use crate::v2::span::Diagnostic;
use crate::v2::CheckResult;

/// RFC 8259 pure-ASCII JSON string escaper.
/// Every non-ASCII scalar value is encoded via `\uXXXX` (or UTF-16 surrogate pair),
/// guaranteeing 100% printable ASCII stdout.
pub fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) <= 0x7E => {
                out.push(c);
            }
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{:04x}", unit);
                }
            }
        }
    }
    out.push('"');
}

pub fn push_diagnostic_json(out: &mut String, diag: &Diagnostic) {
    out.push_str("{\"rule_id\":");
    push_json_str(out, diag.rule_id);
    out.push_str(",\"code\":");
    push_json_str(out, diag.code);
    out.push_str(",\"severity\":");
    push_json_str(out, diag.severity.as_str());
    out.push_str(",\"effective_severity\":");
    push_json_str(out, diag.effective_severity().as_str());
    out.push_str(",\"tier\":");
    push_json_str(out, diag.tier.as_str());
    let _ = write!(out, ",\"escalated\":{}", diag.escalated);
    out.push_str(",\"message\":");
    push_json_str(out, &diag.message);
    out.push_str(",\"artifact\":");
    push_json_str(out, &diag.artifact);
    if let Some(step) = &diag.step_id {
        out.push_str(",\"step_id\":");
        push_json_str(out, step);
    }
    if let Some(qid) = &diag.query_id {
        out.push_str(",\"query_id\":");
        push_json_str(out, qid);
    }
    if let Some(origin) = &diag.origin {
        out.push_str(",\"origin\":");
        push_json_str(out, origin);
    }
    let sp = &diag.span;
    let _ = write!(
        out,
        ",\"span\":{{\"byte_offset\":{},\"byte_length\":{},\"start_line\":{},\"start_col\":{},\"end_line\":{},\"end_col\":{}}}}}",
        sp.byte_offset, sp.byte_length, sp.start_line, sp.start_col, sp.end_line, sp.end_col
    );
}

pub fn push_column_json(out: &mut String, col: &OutputCol) {
    out.push_str("{\"name\":");
    push_json_str(out, &col.name);
    out.push_str(",\"type\":");
    push_json_str(out, &col.ty.display_name());
    out.push_str(",\"null\":");
    push_json_str(out, if col.fact_never { "never" } else { "maybe" });
    out.push('}');
}

pub fn render_check_json(res: &CheckResult) -> String {
    let mut out = String::with_capacity(256);
    out.push_str(
        "{\"schema_version\":2,\"mode\":\"check\",\"dialect\":\"postgresql-14\",\"artifact\":",
    );
    push_json_str(&mut out, &res.artifact);
    let _ = write!(
        out,
        ",\"column_kind\":\"utf16CodeUnits\",\"ok\":{},\"analysis_complete\":{},\"gate\":{{\"fail_on\":",
        res.ok, res.analysis_complete
    );
    push_json_str(&mut out, res.fail_on.as_str());
    let _ = write!(
        out,
        ",\"strict_coercion\":{},\"blocking_count\":{},\"total_diagnostics\":{},\"truncated\":{}}},\"columns\":[",
        res.strict_coercion, res.blocking_count, res.total_diagnostics, res.truncated
    );
    for (idx, col) in res.columns.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_column_json(&mut out, col);
    }
    out.push_str("],\"diagnostics\":[");
    for (idx, diag) in res.diagnostics.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_diagnostic_json(&mut out, diag);
    }
    out.push_str("]}\n");
    out
}

pub fn render_migrate_json(res: &MigrateResult) -> String {
    let mut out = String::with_capacity(512);
    out.push_str(
        "{\"schema_version\":2,\"mode\":\"migrate\",\"dialect\":\"postgresql-14\",\"schema_name\":",
    );
    push_json_str(&mut out, &res.schema_name);
    let _ = write!(
        out,
        ",\"column_kind\":\"utf16CodeUnits\",\"ok\":{},\"analysis_complete\":{},\"gate\":{{\"fail_on\":",
        res.ok, res.analysis_complete
    );
    push_json_str(&mut out, res.fail_on.as_str());
    let _ = write!(
        out,
        ",\"strict_coercion\":{},\"dual_read\":{},\"blocking_count\":{},\"total_diagnostics\":{},\"truncated\":{}}},\"steps\":[",
        res.strict_coercion,
        res.dual_read,
        res.blocking_count,
        res.total_diagnostics,
        res.truncated
    );
    for (idx, step) in res.steps.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"step_id\":");
        push_json_str(&mut out, &step.step_id);
        out.push_str(",\"artifact\":");
        push_json_str(&mut out, &step.artifact);
        let _ = write!(
            out,
            ",\"compatible\":{},\"blocking_count\":{},\"warning_count\":{}}}",
            step.compatible, step.blocking_count, step.warning_count
        );
    }
    out.push_str("],\"queries\":[");
    for (idx, q) in res.queries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"query_id\":");
        push_json_str(&mut out, &q.query_id);
        out.push_str(",\"artifact\":");
        push_json_str(&mut out, &q.artifact);
        let _ = write!(out, ",\"compatible\":{},\"final_columns\":[", q.compatible);
        for (c_idx, col) in q.final_columns.iter().enumerate() {
            if c_idx > 0 {
                out.push(',');
            }
            push_column_json(&mut out, col);
        }
        out.push_str("]}");
    }
    out.push_str("],\"diagnostics\":[");
    for (idx, diag) in res.diagnostics.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_diagnostic_json(&mut out, diag);
    }
    out.push_str("]}\n");
    out
}
