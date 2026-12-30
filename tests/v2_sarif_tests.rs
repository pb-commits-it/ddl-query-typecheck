use ddl_query_typecheck::v2::migrate::{analyze_migration_bundle, FailOn, MigrateConfig};
use ddl_query_typecheck::v2::render_sarif::{
    compute_partial_fingerprint, render_check_sarif, render_migrate_sarif,
};
use ddl_query_typecheck::v2::rules::{lookup_rule, RULES};
use ddl_query_typecheck::v2::span::{Diagnostic, RuleTier, Severity, Span};
use ddl_query_typecheck::v2::{check_sql, CheckConfig};

#[test]
fn c4_rule_catalog_integrity_and_ascii_cleanliness() {
    assert_eq!(RULES.len(), 53);
    for pair in RULES.windows(2) {
        assert!(
            pair[0].id < pair[1].id,
            "RULES must be strictly sorted: {} vs {}",
            pair[0].id,
            pair[1].id
        );
    }
    for rule in RULES {
        assert_eq!(rule.id.len(), 6, "bad rule id {}", rule.id);
        assert!(rule.id.starts_with("DQT"));
        assert!(rule.id[3..].bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(lookup_rule(rule.id), Some(rule));
        for text in [
            rule.id,
            rule.code,
            rule.name,
            rule.short_desc,
            rule.help_text,
        ] {
            assert!(
                text.bytes().all(|b| (0x20..=0x7E).contains(&b)),
                "non-ASCII in rule {}: {:?}",
                rule.id,
                text
            );
        }
    }
}

#[test]
fn c4_sarif_zero_length_insertion_point_eof_clamping_and_incomplete_invocations() {
    // Trailing newline unexpected EOF -> byteLength == 0, endLine == startLine, endColumn == startColumn,
    // and byteOffset matches clamped line/col (byte 8 on "SELECT 1\n")!
    let sql = b"SELECT 1\n";
    let res = check_sql(
        sql,
        &CheckConfig {
            fail_on: FailOn::None,
            ..CheckConfig::default()
        },
    );
    // DQT006 is incomplete-tier, so it MUST still fail even under --fail-on none!
    assert!(!res.ok);
    assert!(!res.analysis_complete);
    let sarif = render_check_sarif(&res);
    assert!(sarif
        .bytes()
        .all(|b| b == b'\n' || (0x20..=0x7E).contains(&b)));
    assert!(sarif.contains("\"columnKind\":\"utf16CodeUnits\""));
    assert!(sarif.contains("\"startLine\":1,\"startColumn\":9,\"endLine\":1,\"endColumn\":9,\"byteOffset\":8,\"byteLength\":0"));
    assert!(sarif.contains("\"executionSuccessful\":false,\"exitCode\":1"));
    assert!(sarif.contains("\"toolExecutionNotifications\":[{\"descriptor\":{\"id\":\"DQT006\"}"));
}

#[test]
fn c4_sarif_escalated_warning_and_safe_prefixed_fingerprint() {
    let sql = b"CREATE TABLE t (n NUMERIC NOT NULL, d DOUBLE PRECISION NOT NULL); SELECT n + d AS s FROM t;";
    let res = check_sql(
        sql,
        &CheckConfig {
            strict_coercion: true,
            ..CheckConfig::default()
        },
    );
    assert!(!res.ok);
    assert!(res.analysis_complete);
    let sarif = render_check_sarif(&res);
    // Driver rule keeps defaultConfiguration.level = "warning", result emits level = "error" + escalated = true
    assert!(sarif.contains("\"defaultConfiguration\":{\"level\":\"warning\"}"));
    assert!(sarif.contains("\"ruleId\":\"DQT309\",\"ruleIndex\":0,\"level\":\"error\""));
    assert!(sarif.contains("\"escalated\":true"));
    assert!(sarif.contains("\"executionSuccessful\":true,\"exitCode\":1"));

    // Fingerprint has non-colliding 'h' prefix + 16 lowercase hex chars, deterministic across calls
    let fp1 = compute_partial_fingerprint(&res.diagnostics[0]);
    let fp2 = compute_partial_fingerprint(&res.diagnostics[0]);
    assert_eq!(fp1, fp2);
    assert_eq!(fp1.len(), 17);
    assert!(fp1.starts_with('h'));
    assert!(fp1[1..]
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    // Synthetic check: even on arbitrary messages, prefix 'h' ensures never bare f[0-9]+
    let synth = Diagnostic::new(
        "DQT301",
        "implicit_numeric_widening",
        Severity::Warning,
        RuleTier::Finding,
        "msg",
        "stdin.sql",
        Span {
            byte_offset: 0,
            byte_length: 1,
            start_line: 1,
            start_col: 1,
            end_line: 1,
            end_col: 2,
        },
    );
    assert!(compute_partial_fingerprint(&synth).starts_with('h'));
}

#[test]
fn c4_sarif_migrate_mode_and_utf8_pure_ascii_escaping() {
    // 4-byte emoji inside comment and UTF-8 message stays 100% pure ASCII in SARIF
    let bundle = concat!(
        "-- \u{1F600} schema\n",
        "-- @schema app\n",
        "CREATE TABLE t (id INT NOT NULL, v NUMERIC(10, 2) NOT NULL);\n",
        "-- @migration 001_break\n",
        "ALTER TABLE t ALTER COLUMN v TYPE DOUBLE PRECISION;\n",
        "-- @query q1\n",
        "SELECT id, v FROM t;\n"
    );
    let res = analyze_migration_bundle(bundle.as_bytes(), &MigrateConfig::default());
    assert!(!res.ok);
    let sarif = render_migrate_sarif(&res);
    assert!(sarif
        .bytes()
        .all(|b| b == b'\n' || (0x20..=0x7E).contains(&b)));
    assert!(sarif.contains("\"ruleId\":\"DQT205\""));
    assert!(sarif.contains("\"ruleId\":\"DQT213\""));
    assert!(sarif.contains("\"stepId\":\"001_break\""));
    assert!(sarif.contains("\"queryId\":\"q1\""));
}
