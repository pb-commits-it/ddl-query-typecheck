use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::v2::migrate::MigrateResult;
use crate::v2::render_json::push_json_str;
use crate::v2::rules::lookup_rule;
use crate::v2::span::Diagnostic;
use crate::v2::CheckResult;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const INFO_URI: &str = "https://github.com/pb-commits-it/ddl-query-typecheck";

/// Deterministic FNV-1a-64 fingerprint prefixed with `'h'` so the 17-char alphanumeric token
/// can never collide with short-code pattern scanners.
pub fn compute_partial_fingerprint(diag: &Diagnostic) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let feed = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x0100_0000_01b3);
        }
        *h ^= 0x1f;
        *h = h.wrapping_mul(0x0100_0000_01b3);
    };
    feed(&mut hash, diag.rule_id.as_bytes());
    feed(&mut hash, diag.artifact.as_bytes());
    feed(&mut hash, diag.step_id.as_deref().unwrap_or("").as_bytes());
    feed(&mut hash, diag.query_id.as_deref().unwrap_or("").as_bytes());
    feed(&mut hash, &diag.span.byte_offset.to_le_bytes());
    feed(&mut hash, &diag.span.byte_length.to_le_bytes());
    feed(&mut hash, diag.message.as_bytes());
    format!("h{hash:016x}")
}

pub fn render_check_sarif(res: &CheckResult) -> String {
    render_sarif_run(
        &res.diagnostics,
        res.ok,
        res.analysis_complete,
        res.truncated,
        res.blocking_count,
        res.total_diagnostics,
    )
}

pub fn render_migrate_sarif(res: &MigrateResult) -> String {
    render_sarif_run(
        &res.diagnostics,
        res.ok,
        res.analysis_complete,
        res.truncated,
        res.blocking_count,
        res.total_diagnostics,
    )
}

fn render_sarif_run(
    diagnostics: &[Diagnostic],
    ok: bool,
    analysis_complete: bool,
    truncated: bool,
    blocking_count: usize,
    total_diagnostics: usize,
) -> String {
    // Collect referenced rule IDs in deterministic ascending order
    let mut rule_set: BTreeSet<&'static str> = BTreeSet::new();
    for d in diagnostics {
        rule_set.insert(d.rule_id);
    }
    let ordered_rules: Vec<&'static str> = rule_set.into_iter().collect();
    let mut rule_index_map: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (idx, &rid) in ordered_rules.iter().enumerate() {
        rule_index_map.insert(rid, idx);
    }

    let mut out = String::with_capacity(1024);
    out.push_str("{\"$schema\":");
    push_json_str(&mut out, SARIF_SCHEMA);
    out.push_str(",\"version\":\"2.1.0\",\"runs\":[{\"columnKind\":\"utf16CodeUnits\",\"tool\":{\"driver\":{\"name\":\"ddl-query-typecheck\",\"version\":");
    push_json_str(&mut out, env!("CARGO_PKG_VERSION"));
    out.push_str(",\"informationUri\":");
    push_json_str(&mut out, INFO_URI);
    out.push_str(",\"rules\":[");

    for (idx, &rid) in ordered_rules.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        if let Some(meta) = lookup_rule(rid) {
            out.push_str("{\"id\":");
            push_json_str(&mut out, meta.id);
            out.push_str(",\"name\":");
            push_json_str(&mut out, meta.name);
            out.push_str(",\"shortDescription\":{\"text\":");
            push_json_str(&mut out, meta.short_desc);
            out.push_str("},\"fullDescription\":{\"text\":");
            push_json_str(&mut out, meta.help_text);
            out.push_str("},\"help\":{\"text\":");
            push_json_str(&mut out, meta.help_text);
            out.push_str("},\"defaultConfiguration\":{\"level\":");
            push_json_str(&mut out, meta.default_level.as_str());
            out.push_str("},\"properties\":{\"code\":");
            push_json_str(&mut out, meta.code);
            out.push_str(",\"tier\":");
            push_json_str(&mut out, meta.tier.as_str());
            out.push_str("}}");
        } else {
            out.push_str("{\"id\":");
            push_json_str(&mut out, rid);
            out.push('}');
        }
    }

    out.push_str("]}},\"results\":[");

    for (idx, d) in diagnostics.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let rule_idx = rule_index_map.get(d.rule_id).copied().unwrap_or(0);
        let fp = compute_partial_fingerprint(d);

        out.push_str("{\"ruleId\":");
        push_json_str(&mut out, d.rule_id);
        let _ = write!(out, ",\"ruleIndex\":{rule_idx},\"level\":");
        push_json_str(&mut out, d.effective_severity().as_str());
        out.push_str(",\"message\":{\"text\":");
        push_json_str(&mut out, &d.message);
        out.push_str("},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":");
        push_json_str(&mut out, &d.artifact);
        // OASIS SARIF 2.1.0 Sec. 3.30.8: zero-length insertion points emit endLine == startLine
        // and endColumn == startColumn (never omitting endColumn).
        let sp = &d.span;
        let _ = write!(
            out,
            "}},\"region\":{{\"startLine\":{},\"startColumn\":{},\"endLine\":{},\"endColumn\":{},\"byteOffset\":{},\"byteLength\":{}}}}}}}],\"partialFingerprints\":{{\"ddlQueryTypecheck/v1\":",
            sp.start_line,
            sp.start_col,
            sp.end_line,
            sp.end_col,
            sp.byte_offset,
            sp.byte_length
        );
        push_json_str(&mut out, &fp);
        out.push_str("},\"properties\":{\"code\":");
        push_json_str(&mut out, d.code);
        out.push_str(",\"tier\":");
        push_json_str(&mut out, d.tier.as_str());
        let _ = write!(out, ",\"escalated\":{}", d.escalated);
        if let Some(step) = &d.step_id {
            out.push_str(",\"stepId\":");
            push_json_str(&mut out, step);
        }
        if let Some(qid) = &d.query_id {
            out.push_str(",\"queryId\":");
            push_json_str(&mut out, qid);
        }
        if let Some(origin) = &d.origin {
            out.push_str(",\"origin\":");
            push_json_str(&mut out, origin);
        }
        out.push_str("}}");
    }

    let exit_code = if ok { 0 } else { 1 };
    let _ = write!(
        out,
        "],\"invocations\":[{{\"executionSuccessful\":{analysis_complete},\"exitCode\":{exit_code},\"properties\":{{\"blockingCount\":{blocking_count},\"totalDiagnostics\":{total_diagnostics},\"truncated\":{truncated}}},\"toolExecutionNotifications\":["
    );

    let mut notif_count = 0usize;
    for d in diagnostics {
        if d.is_incomplete() || d.rule_id == "DQT007" {
            if notif_count > 0 {
                out.push(',');
            }
            notif_count += 1;
            out.push_str("{\"descriptor\":{\"id\":");
            push_json_str(&mut out, d.rule_id);
            out.push_str("},\"level\":");
            push_json_str(&mut out, d.effective_severity().as_str());
            out.push_str(",\"message\":{\"text\":");
            push_json_str(&mut out, &d.message);
            out.push_str("}}");
        }
    }

    out.push_str("]}]}]}\n");
    out
}
