use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ddl_query_typecheck::v2::migrate::{
    analyze_migration_bundle, analyze_migration_files, natural_cmp, FailOn, MigrateConfig,
    MultiFileCliError,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "dqt-v2-migrate-{}-{}-{}",
        tag,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn c3_safe_expand_and_select_star_dual_read_policy() {
    let bundle = concat!(
        "-- @schema app\n",
        "CREATE TABLE users (id INT NOT NULL, email TEXT NOT NULL);\n",
        "-- @migration 001_expand\n",
        "ALTER TABLE users ADD COLUMN bio TEXT;\n",
        "ALTER TABLE users ADD COLUMN score INT NOT NULL DEFAULT 0;\n",
        "-- @query explicit_list\n",
        "SELECT id, email FROM users;\n",
        "-- @query star_list\n",
        "SELECT * FROM users;\n"
    );

    // Default mode: safe expand + SELECT * trailing append -> DQT215 warning, ok=true!
    let res = analyze_migration_bundle(bundle.as_bytes(), &MigrateConfig::default());
    assert!(res.ok, "unexpected failure: {:?}", res.diagnostics);
    let rules: Vec<&str> = res.diagnostics.iter().map(|d| d.rule_id).collect();
    assert_eq!(rules, vec!["DQT215"]);
    assert_eq!(res.diagnostics[0].step_id.as_deref(), Some("001_expand"));
    assert_eq!(res.diagnostics[0].query_id.as_deref(), Some("star_list"));

    // --dual-read escalates DQT215 to blocking error!
    let dual = analyze_migration_bundle(
        bundle.as_bytes(),
        &MigrateConfig {
            dual_read: true,
            ..MigrateConfig::default()
        },
    );
    assert!(!dual.ok);
    assert_eq!(dual.blocking_count, 1);
    assert!(dual.diagnostics[0].escalated);
}

#[test]
fn c3_breaking_ddl_hazards_and_lossy_type_changes() {
    // NOT NULL DEFAULT NULL -> DQT201
    let add_null = concat!(
        "-- @schema s\n",
        "CREATE TABLE t (id INT NOT NULL);\n",
        "-- @migration m_null_def\n",
        "ALTER TABLE t ADD COLUMN bad INT NOT NULL DEFAULT NULL;\n"
    );
    let r_null = analyze_migration_bundle(add_null.as_bytes(), &MigrateConfig::default());
    assert!(!r_null.ok);
    assert!(r_null.diagnostics.iter().any(|d| d.rule_id == "DQT201"));

    // Lossy ALTER COLUMN TYPE cases ALL trigger blocking DQT205
    let lossy_cases = [
        ("NUMERIC(10, 2)", "DOUBLE PRECISION"),
        ("BIGINT", "DOUBLE PRECISION"),
        ("INT", "REAL"),
        ("DOUBLE PRECISION", "REAL"),
        ("NUMERIC(10, 4)", "NUMERIC(10, 2)"),
        ("NUMERIC(10, 4)", "NUMERIC(8, 4)"),
        ("NUMERIC", "NUMERIC(10, 2)"),
        ("TEXT", "VARCHAR(64)"),
        ("VARCHAR(64)", "VARCHAR(32)"),
        ("TIMESTAMP", "TIMESTAMPTZ"),
    ];
    for (from_ty, to_ty) in lossy_cases {
        let bundle = format!(
            "-- @schema s\nCREATE TABLE t (v {from_ty} NOT NULL);\n-- @migration step_a\nALTER TABLE t ALTER COLUMN v TYPE {to_ty};\n"
        );
        let res = analyze_migration_bundle(bundle.as_bytes(), &MigrateConfig::default());
        assert!(
            !res.ok && res.diagnostics.iter().any(|d| d.rule_id == "DQT205"),
            "expected DQT205 for {from_ty} -> {to_ty}, got {:?}",
            res.diagnostics
        );
    }

    // Strictly lossless widening -> DQT207 warning (ok=true under default gate)
    let widen_cases = [
        ("INT", "BIGINT"),
        ("INT", "DOUBLE PRECISION"),
        ("BIGINT", "NUMERIC"),
        ("REAL", "DOUBLE PRECISION"),
        ("NUMERIC(8, 2)", "NUMERIC(10, 4)"),
        ("VARCHAR(32)", "VARCHAR(64)"),
        ("VARCHAR(32)", "TEXT"),
    ];
    for (from_ty, to_ty) in widen_cases {
        let bundle = format!(
            "-- @schema s\nCREATE TABLE t (v {from_ty} NOT NULL);\n-- @migration step_a\nALTER TABLE t ALTER COLUMN v TYPE {to_ty};\n"
        );
        let res = analyze_migration_bundle(bundle.as_bytes(), &MigrateConfig::default());
        assert!(
            res.ok && res.diagnostics.iter().any(|d| d.rule_id == "DQT207"),
            "expected non-blocking DQT207 for {from_ty} -> {to_ty}, got {:?}",
            res.diagnostics
        );
    }
}

#[test]
fn c3_multi_step_first_appearance_and_baseline_vs_new_coercion() {
    let bundle = concat!(
        "-- @schema shop\n",
        "CREATE TABLE orders (id INT NOT NULL, amount INT NOT NULL, cnt INT NOT NULL, note TEXT NOT NULL);\n",
        "-- @migration 001_widen_amount\n",
        "ALTER TABLE orders ALTER COLUMN amount TYPE BIGINT;\n",
        "-- @migration 002_drop_not_null_note\n",
        "ALTER TABLE orders ALTER COLUMN note DROP NOT NULL;\n",
        "-- @migration 003_drop_note\n",
        "ALTER TABLE orders DROP COLUMN note;\n",
        "-- @migration 004_noop_expand\n",
        "ALTER TABLE orders ADD COLUMN extra TEXT;\n",
        "-- @query avg_div\n",
        "SELECT id, id / cnt AS base_div, amount + id AS mixed_sum, note FROM orders;\n"
    );

    let res = analyze_migration_bundle(
        bundle.as_bytes(),
        &MigrateConfig {
            strict_coercion: true,
            ..MigrateConfig::default()
        },
    );
    assert!(!res.ok);

    // Baseline DQT311 (id / cnt) tagged origin="baseline" and NOT escalated!
    let base_311: Vec<_> = res
        .diagnostics
        .iter()
        .filter(|d| d.rule_id == "DQT311" && d.origin.as_deref() == Some("baseline"))
        .collect();
    assert_eq!(base_311.len(), 1);
    assert!(!base_311[0].escalated);

    // Step 001 widens amount INT -> BIGINT: DQT207 + DQT213 (mixed_sum changed int -> bigint) + NEW DQT214 (amount + id now mixes BIGINT + INT!)
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.rule_id == "DQT207" && d.step_id.as_deref() == Some("001_widen_amount")));
    assert!(res.diagnostics.iter().any(|d| d.rule_id == "DQT214"
        && d.step_id.as_deref() == Some("001_widen_amount")
        && d.escalated));

    // Step 002 drops NOT NULL on note -> DQT208 + DQT212 (nullability weakened)
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.rule_id == "DQT208" && d.step_id.as_deref() == Some("002_drop_not_null_note")));
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.rule_id == "DQT212" && d.step_id.as_deref() == Some("002_drop_not_null_note")));

    // Step 003 drops note -> DQT203 + DQT211 attributed ONCE at step 003 (NOT repeated at step 004!)
    let d211: Vec<_> = res
        .diagnostics
        .iter()
        .filter(|d| d.rule_id == "DQT211")
        .collect();
    assert_eq!(d211.len(), 1);
    assert_eq!(d211[0].step_id.as_deref(), Some("003_drop_note"));
}

#[test]
fn c3_all_seven_malformed_bundle_cases_and_comment_string_immunity() {
    // Markers inside strings and block comments MUST NOT split sections!
    let immune = concat!(
        "-- @schema s\n",
        "CREATE TABLE t (id INT NOT NULL, label TEXT NOT NULL DEFAULT '-- @migration fake');\n",
        "/*\n-- @query fake_in_block\nSELECT 1 AS x;\n*/\n",
        "-- @migration 001_ok\n",
        "ALTER TABLE t ADD COLUMN extra TEXT; -- @query trailing_comment_ignored\n",
        "-- @query q_ok\n",
        "SELECT id, label FROM t;\n"
    );
    let r_ok = analyze_migration_bundle(immune.as_bytes(), &MigrateConfig::default());
    assert!(r_ok.ok, "unexpected failure: {:?}", r_ok.diagnostics);
    assert_eq!(r_ok.steps.len(), 1);
    assert_eq!(r_ok.queries.len(), 1);

    let malformed_cases = [
        // 1. unknown directive
        "-- @schema s\nCREATE TABLE t (id INT);\n-- @bogus x\nSELECT 1 AS x;\n",
        // 2a. missing ID
        "-- @schema\nCREATE TABLE t (id INT);\n",
        // 2b. trailing junk on directive
        "-- @schema s extra\nCREATE TABLE t (id INT);\n",
        // 3. SQL before first @schema
        "CREATE TABLE t (id INT);\n-- @schema s\nCREATE TABLE u (id INT);\n",
        // 4a. missing @schema
        "-- @migration m_only\nCREATE TABLE t (id INT);\n",
        // 4b. duplicate @schema
        "-- @schema s1\nCREATE TABLE t (id INT);\n-- @schema s2\nCREATE TABLE u (id INT);\n",
        // 5. wrong section order (@migration after @query)
        "-- @schema s\nCREATE TABLE t (id INT);\n-- @query q1\nSELECT id FROM t;\n-- @migration m_late\nALTER TABLE t ADD COLUMN x INT;\n",
        // 6a. duplicate migration ID
        "-- @schema s\nCREATE TABLE t (id INT);\n-- @migration dup\nALTER TABLE t ADD COLUMN a INT;\n-- @migration dup\nALTER TABLE t ADD COLUMN b INT;\n",
        // 6b. duplicate query ID
        "-- @schema s\nCREATE TABLE t (id INT);\n-- @query dup\nSELECT id FROM t;\n-- @query dup\nSELECT id FROM t;\n",
        // 7a. empty section
        "-- @schema s\nCREATE TABLE t (id INT);\n-- @migration empty_step\n-- @query q1\nSELECT id FROM t;\n",
        // 7b. multi-statement @query
        "-- @schema s\nCREATE TABLE t (id INT);\n-- @query q_multi\nSELECT id FROM t; SELECT id FROM t;\n",
    ];
    for case in malformed_cases {
        let r = analyze_migration_bundle(
            case.as_bytes(),
            &MigrateConfig {
                fail_on: FailOn::None,
                ..MigrateConfig::default()
            },
        );
        // Incomplete-tier DQT009 MUST ALWAYS block even under --fail-on none!
        assert!(
            !r.ok && !r.analysis_complete && r.diagnostics.iter().any(|d| d.rule_id == "DQT009"),
            "expected always-blocking DQT009 for case:\n{case}\ngot: {:?}",
            r.diagnostics
        );
    }

    // Unsupported statements inside migration -> always-blocking DQT008 even under --fail-on none
    let with_begin = "-- @schema s\nCREATE TABLE t (id INT);\n-- @migration m_tx\nBEGIN;\nALTER TABLE t ADD COLUMN x INT;\nCOMMIT;\n";
    let r_tx = analyze_migration_bundle(
        with_begin.as_bytes(),
        &MigrateConfig {
            fail_on: FailOn::None,
            ..MigrateConfig::default()
        },
    );
    assert!(!r_tx.ok && !r_tx.analysis_complete);
    assert_eq!(r_tx.diagnostics[0].rule_id, "DQT008");
}

#[test]
fn c3_multifile_natural_sort_non_sql_reporting_and_aggregate_budget() {
    assert_eq!(
        natural_cmp("2_add.sql", "10_drop.sql"),
        std::cmp::Ordering::Less
    );
    assert_eq!(
        natural_cmp("001_a.sql", "002_b.sql"),
        std::cmp::Ordering::Less
    );

    let root = fresh_temp_dir("multifile");
    let schema_p = root.join("schema.sql");
    let mig_dir = root.join("migrations");
    let queries_p = root.join("queries.sql");
    fs::create_dir_all(&mig_dir).expect("mkdir");

    fs::write(&schema_p, "CREATE TABLE t (id INT NOT NULL);\n").expect("write schema");
    // Step 2 adds `a`, Step 10 drops `a` -> succeeds ONLY if natural sort orders 2 before 10!
    fs::write(
        mig_dir.join("10_drop_a.sql"),
        "ALTER TABLE t DROP COLUMN a;\n",
    )
    .expect("w10");
    fs::write(
        mig_dir.join("2_add_a.sql"),
        "ALTER TABLE t ADD COLUMN a INT;\n",
    )
    .expect("w2");
    fs::write(&queries_p, "SELECT id FROM t;\n").expect("write queries");

    let res = analyze_migration_files(
        &schema_p,
        &mig_dir,
        Some(&queries_p),
        &MigrateConfig::default(),
    )
    .expect("multifile result");
    let step_ids: Vec<&str> = res.steps.iter().map(|s| s.step_id.as_str()).collect();
    assert_eq!(step_ids, vec!["2_add_a", "10_drop_a"]);
    assert!(res.diagnostics.iter().any(|d| d.rule_id == "DQT203"));

    // Aggregate --max-bytes overflow across files -> DQT001
    let tiny_cfg = MigrateConfig {
        max_bytes: 50,
        ..MigrateConfig::default()
    };
    let over = analyze_migration_files(&schema_p, &mig_dir, Some(&queries_p), &tiny_cfg);
    match over {
        Err(MultiFileCliError::Result(r)) => {
            assert!(!r.ok && !r.analysis_complete);
            assert_eq!(r.diagnostics[0].rule_id, "DQT001");
        }
        other => panic!("expected DQT001 aggregate budget result, got {:?}", other),
    }

    // Non-*.sql file inside --migrations dir MUST be reported with DQT009 (never silently skipped!)
    fs::write(
        mig_dir.join("0003_upper.SQL"),
        "ALTER TABLE t ADD COLUMN z INT;\n",
    )
    .expect("wbad");
    let bad_dir = analyze_migration_files(
        &schema_p,
        &mig_dir,
        Some(&queries_p),
        &MigrateConfig::default(),
    )
    .expect("non-sql report");
    assert!(!bad_dir.ok && !bad_dir.analysis_complete);
    assert_eq!(bad_dir.diagnostics[0].rule_id, "DQT009");
    assert!(bad_dir.diagnostics[0].artifact.ends_with("0003_upper.SQL"));

    let _ = fs::remove_dir_all(&root);
}
