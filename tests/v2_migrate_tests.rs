use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ddl_query_typecheck::v2::migrate::{
    analyze_migration_bundle, analyze_migration_files, natural_cmp, FailOn, MigrateConfig,
    MultiFileCliError,
};
use ddl_query_typecheck::v2::render_sarif::render_migrate_sarif;
use ddl_query_typecheck::v2::span::RuleTier;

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

#[test]
fn migrate_baseline_query_parse_errors_emit_dqt200_and_report_ddl_hazards() {
    let bad_queries = [
        (
            "recursive_cte",
            "WITH RECURSIVE r AS (SELECT id FROM t) SELECT id FROM r;",
        ),
        ("nullif_arity", "SELECT NULLIF(id, 1, 2) AS x FROM t;"),
        ("coalesce_over", "SELECT COALESCE(id) OVER () AS x FROM t;"),
        ("baseline_typecheck", "SELECT missing_col FROM t;"),
    ];

    for (label, bad_q) in bad_queries {
        let bundle = format!(
            concat!(
                "-- @schema app\n",
                "CREATE TABLE t (id INT NOT NULL, v INT NOT NULL);\n",
                "CREATE TABLE u (id INT NOT NULL);\n",
                "-- @migration m_drop_and_lossy\n",
                "DROP TABLE u;\n",
                "ALTER TABLE t ALTER COLUMN v TYPE REAL;\n",
                "-- @query q_ok\n",
                "SELECT id FROM t;\n",
                "-- @query q_bad\n",
                "{bad_q}\n"
            ),
            bad_q = bad_q
        );

        for fail_on in [FailOn::Breaking, FailOn::None] {
            let res = analyze_migration_bundle(
                bundle.as_bytes(),
                &MigrateConfig {
                    fail_on,
                    ..MigrateConfig::default()
                },
            );
            assert!(
                !res.ok,
                "{label} ({fail_on:?}): expected ok=false, got {:?}",
                res.diagnostics
            );
            assert!(
                !res.analysis_complete,
                "{label} ({fail_on:?}): expected analysis_complete=false"
            );
            assert!(
                res.diagnostics.iter().any(|d| d.rule_id == "DQT200"
                    && d.tier == RuleTier::Incomplete
                    && d.origin.as_deref() == Some("baseline")
                    && d.query_id.as_deref() == Some("q_bad")),
                "{label} ({fail_on:?}): expected incomplete-tier DQT200 for q_bad, got {:?}",
                res.diagnostics
            );
            // DDL hazards in m_drop_and_lossy MUST still be analyzed and reported!
            assert!(
                res.diagnostics
                    .iter()
                    .any(|d| d.rule_id == "DQT202"
                        && d.step_id.as_deref() == Some("m_drop_and_lossy")),
                "{label} ({fail_on:?}): expected DQT202 DDL hazard alongside bad query, got {:?}",
                res.diagnostics
            );
            assert!(
                res.diagnostics
                    .iter()
                    .any(|d| d.rule_id == "DQT205"
                        && d.step_id.as_deref() == Some("m_drop_and_lossy")),
                "{label} ({fail_on:?}): expected DQT205 DDL hazard alongside bad query, got {:?}",
                res.diagnostics
            );
            assert_eq!(
                res.steps.len(),
                1,
                "{label}: migration step must be replayed"
            );
            assert_eq!(res.queries.len(), 2);
            assert!(res.queries[0].compatible);
            assert!(!res.queries[1].compatible);

            let sarif = render_migrate_sarif(&res);
            assert!(
                sarif.contains("\"executionSuccessful\":false,\"exitCode\":1"),
                "{label} ({fail_on:?}): SARIF must mark executionSuccessful=false & exitCode=1"
            );
            assert!(sarif.contains("\"ruleId\":\"DQT200\""));
            assert!(sarif.contains("\"ruleId\":\"DQT202\""));
            assert!(sarif.contains("\"ruleId\":\"DQT205\""));
            assert!(sarif
                .contains("\"toolExecutionNotifications\":[{\"descriptor\":{\"id\":\"DQT200\"}"));
        }
    }
}

#[test]
fn migrate_rename_then_add_not_null_same_step_and_multifile_delimiters() {
    // Renaming a pre-existing table and adding NOT NULL without DEFAULT in the same step
    // must emit both DQT204 and DQT201.
    let bundle = concat!(
        "-- @schema s\n",
        "CREATE TABLE old_tbl (id INT NOT NULL);\n",
        "-- @migration step_rename_add\n",
        "ALTER TABLE old_tbl RENAME TO new_tbl;\n",
        "ALTER TABLE new_tbl ADD COLUMN req INT NOT NULL;\n"
    );
    let res = analyze_migration_bundle(bundle.as_bytes(), &MigrateConfig::default());
    assert!(!res.ok);
    assert!(res.diagnostics.iter().any(|d| d.rule_id == "DQT204"));
    assert!(
        res.diagnostics.iter().any(|d| d.rule_id == "DQT201"),
        "expected DQT201 after same-step table rename, got {:?}",
        res.diagnostics
    );

    // Multi-file single-file --migrations (with and without directives) and --queries delimiters
    let root = fresh_temp_dir("delimiters");
    let schema_p = root.join("app_schema.sql");
    fs::write(
        &schema_p,
        "CREATE TABLE t (id INT NOT NULL, v INT NOT NULL);\n",
    )
    .expect("schema");

    // (a) Directive-delimited single migrations file + directive-delimited queries file
    let mig_dir_file = root.join("all_migs.sql");
    fs::write(
        &mig_dir_file,
        "-- @migration step_one\nALTER TABLE t ADD COLUMN a INT;\n-- @migration step_two\nALTER TABLE t ADD COLUMN b TEXT;\n",
    )
    .expect("mig dir file");
    let q_dir_file = root.join("named_queries.sql");
    fs::write(
        &q_dir_file,
        "-- @query read_id\nSELECT id FROM t;\n-- @query read_val\nSELECT id, v FROM t;\n",
    )
    .expect("q dir file");
    let r_dir = analyze_migration_files(
        &schema_p,
        &mig_dir_file,
        Some(&q_dir_file),
        &MigrateConfig::default(),
    )
    .expect("dir-delimited multifile");
    assert!(r_dir.ok, "unexpected failure: {:?}", r_dir.diagnostics);
    let s_ids: Vec<&str> = r_dir.steps.iter().map(|s| s.step_id.as_str()).collect();
    let q_ids: Vec<&str> = r_dir.queries.iter().map(|q| q.query_id.as_str()).collect();
    assert_eq!(s_ids, vec!["step_one", "step_two"]);
    assert_eq!(q_ids, vec!["read_id", "read_val"]);

    // (b) Directive-free single migrations file (filename stem as step ID) + semicolon-delimited queries (q001, q002)
    let mig_plain = root.join("001_add_note.sql");
    fs::write(&mig_plain, "ALTER TABLE t ADD COLUMN note TEXT;\n").expect("mig plain");
    let q_plain = root.join("plain_queries.sql");
    fs::write(&q_plain, "SELECT id FROM t;\nSELECT id, v FROM t;\n").expect("q plain");
    let r_plain = analyze_migration_files(
        &schema_p,
        &mig_plain,
        Some(&q_plain),
        &MigrateConfig::default(),
    )
    .expect("plain multifile");
    assert!(r_plain.ok, "unexpected failure: {:?}", r_plain.diagnostics);
    assert_eq!(
        r_plain
            .steps
            .iter()
            .map(|s| s.step_id.as_str())
            .collect::<Vec<_>>(),
        vec!["001_add_note"]
    );
    assert_eq!(
        r_plain
            .queries
            .iter()
            .map(|q| q.query_id.as_str())
            .collect::<Vec<_>>(),
        vec!["q001", "q002"]
    );

    let _ = fs::remove_dir_all(&root);
}
