use std::fmt::Write as _;

use ddl_query_typecheck::v2::ast::expr_height;
use ddl_query_typecheck::v2::coercion::CoercionSink;
use ddl_query_typecheck::v2::lex::lex;
use ddl_query_typecheck::v2::limits::{
    DEFAULT_MAX_BYTES, HARD_MAX_BYTES, HARD_MAX_DEPTH, MAX_AST_NODES_CHECK, MAX_CTES,
    MAX_DIAGNOSTICS, MAX_MIGRATE_WORK_UNITS,
};
use ddl_query_typecheck::v2::migrate::{analyze_migration_bundle, MigrateConfig};
use ddl_query_typecheck::v2::parse::parse_check_document;
use ddl_query_typecheck::v2::render_json::{render_check_json, render_migrate_json};
use ddl_query_typecheck::v2::render_sarif::{render_check_sarif, render_migrate_sarif};
use ddl_query_typecheck::v2::{check_sql, CheckConfig};
use ddl_query_typecheck::{check as legacy_check, parse as legacy_parse};

const FUZZ_SEED: u64 = 0x5EED_D072_0200_0001;

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

fn assert_ascii_json_line(label: &str, text: &str) {
    assert!(
        text.ends_with('\n'),
        "{label}: output missing trailing newline"
    );
    assert!(
        text.starts_with('{') && text.trim_end_matches('\n').ends_with('}'),
        "{label}: output not JSON object"
    );
    assert!(
        text.bytes()
            .all(|b| b == b'\n' || (0x20..=0x7E).contains(&b)),
        "{label}: output contained non-ASCII bytes"
    );
}

#[test]
fn c5_binary_chains_tied_to_ast_budget_zero_stack_overflow() {
    // Exact AST node formula for `SELECT <lit> <op> <lit> ... AS x;`:
    // SelectQuery(1) + SelectItem(1) + Chain(1) + N literals(N) + (N-1) ops(N-1) = 2*N + 2.
    let max_terms = (MAX_AST_NODES_CHECK - 2) / 2;
    let cfg = CheckConfig {
        max_bytes: HARD_MAX_BYTES,
        max_depth: HARD_MAX_DEPTH,
        ..CheckConfig::default()
    };

    for (label, atom, op) in [
        ("add", "1", "+"),
        ("sub", "1", "-"),
        ("mul", "1", "*"),
        ("div", "1", "/"),
        ("concat", "'a'", "||"),
        ("and", "TRUE", "AND"),
        ("or", "FALSE", "OR"),
    ] {
        // Exact budget -> MUST pass with zero stack overflow (even in debug 2 MiB test thread!)
        let mut exact_sql = String::with_capacity(max_terms * (atom.len() + op.len() + 2) + 32);
        exact_sql.push_str("SELECT ");
        for idx in 0..max_terms {
            if idx > 0 {
                exact_sql.push(' ');
                exact_sql.push_str(op);
                exact_sql.push(' ');
            }
            exact_sql.push_str(atom);
        }
        exact_sql.push_str(" AS x;");

        let toks = lex(exact_sql.as_bytes(), HARD_MAX_DEPTH).expect("lex exact chain");
        let doc = parse_check_document(&toks, HARD_MAX_DEPTH, MAX_AST_NODES_CHECK)
            .expect("parse exact chain");
        assert_eq!(doc.ast_nodes, MAX_AST_NODES_CHECK, "{label} exact nodes");
        if let ddl_query_typecheck::v2::ast::SelectItem::Expr { expr, .. } = &doc.query.items[0] {
            assert_eq!(expr_height(expr), 2, "{label} flat chain height");
            assert!(CoercionSink::audit_expr_depth(expr, HARD_MAX_DEPTH).is_ok());
        }
        let res = check_sql(exact_sql.as_bytes(), &cfg);
        assert!(
            res.ok,
            "{label}: exact budget failed: {:?}",
            res.diagnostics
        );

        // Budget + 1 -> MUST fail with DQT005
        let mut over_sql = exact_sql[..exact_sql.len() - 6].to_string();
        over_sql.push(' ');
        over_sql.push_str(op);
        over_sql.push(' ');
        over_sql.push_str(atom);
        over_sql.push_str(" AS x;");
        let res_over = check_sql(over_sql.as_bytes(), &cfg);
        assert!(!res_over.ok && !res_over.analysis_complete);
        assert_eq!(
            res_over.diagnostics[0].rule_id, "DQT005",
            "{label} budget+1 expected DQT005"
        );
    }

    // Comparison chain `1 = 1 AND 1 = 1 AND ...`:
    // SelectQuery(1) + SelectItem(1) + AndChain(1) + K*(Compare+1+1=3) + (K-1) AND ops = 4*K + 2
    let max_cmps = (MAX_AST_NODES_CHECK - 2) / 4;
    let mut cmp_sql = String::with_capacity(max_cmps * 10 + 32);
    cmp_sql.push_str("SELECT ");
    for idx in 0..max_cmps {
        if idx > 0 {
            cmp_sql.push_str(" AND ");
        }
        cmp_sql.push_str("1=1");
    }
    cmp_sql.push_str(" AS x;");
    let r_cmp = check_sql(cmp_sql.as_bytes(), &cfg);
    assert!(
        r_cmp.ok,
        "comparison chain exact budget failed: {:?}",
        r_cmp.diagnostics
    );

    let cmp_over = format!("{} AND 1=1 AS x;", &cmp_sql[..cmp_sql.len() - 6]);
    let r_cmp_over = check_sql(cmp_over.as_bytes(), &cfg);
    assert_eq!(r_cmp_over.diagnostics[0].rule_id, "DQT005");
}

#[test]
fn c5_exact_hard_max_depth_on_1mib_stack_thread() {
    let handle = std::thread::Builder::new()
        .name("exact-depth-1mib".to_string())
        .stack_size(1_048_576)
        .spawn(|| {
            let cfg = CheckConfig {
                max_depth: HARD_MAX_DEPTH,
                max_bytes: HARD_MAX_BYTES,
                ..CheckConfig::default()
            };

            let make_parens = |n: usize| {
                format!(
                    "SELECT {}1{} AS x;",
                    "(".repeat(n),
                    ")".repeat(n)
                )
            };
            let make_neg = |n: usize| format!("SELECT {}1 AS x;", "- ".repeat(n));
            let make_not = |n: usize| format!("SELECT {}TRUE AS x;", "NOT ".repeat(n));
            let make_case = |n: usize| {
                format!(
                    "SELECT {}1{} AS x;",
                    "CASE WHEN TRUE THEN ".repeat(n),
                    " ELSE 0 END".repeat(n)
                )
            };
            let make_coalesce = |n: usize| {
                format!(
                    "SELECT {}1{} AS x;",
                    "COALESCE(".repeat(n),
                    ", 0)".repeat(n)
                )
            };
            let make_cast = |n: usize| {
                format!(
                    "SELECT {}1{} AS x;",
                    "CAST(".repeat(n),
                    " AS INT)".repeat(n)
                )
            };
            let make_window = |n: usize| {
                format!(
                    "CREATE TABLE t (id INT NOT NULL); SELECT COUNT(*) OVER (ORDER BY {}id{}) AS x FROM t;",
                    "(".repeat(n),
                    ")".repeat(n)
                )
            };
            let make_where = |n: usize| {
                // Each `(TRUE AND ...)` adds 2 levels (Paren + AndChain), so 63 pairs + leaf = 127 <= 128;
                // 64 pairs + leaf = 129 > 128.
                format!(
                    "CREATE TABLE t (id INT NOT NULL); SELECT id FROM t WHERE {}TRUE{};",
                    "(TRUE AND ".repeat(n),
                    ")".repeat(n)
                )
            };
            let make_right_sub = |n: usize| {
                // Each `1 - (...)` adds 2 levels (AddChain + Paren)
                format!("SELECT {}1{} AS x;", "1 - (".repeat(n), ")".repeat(n))
            };
            let make_nullif = |n: usize| {
                format!(
                    "SELECT {}1{} AS x;",
                    "NULLIF(".repeat(n),
                    ", 0)".repeat(n)
                )
            };
            let make_nested_cte = |n: usize| {
                format!(
                    "CREATE TABLE t (a INT NOT NULL); {}SELECT a FROM t{} AS out_col;",
                    "WITH c AS (".repeat(n),
                    ") SELECT a FROM c".repeat(n)
                )
                .replace(" AS out_col;", ";")
            };
            let make_mixed_legal = |n: usize| {
                // Each `1 + 2 * (` adds 3 levels (AddChain -> MulChain -> Paren):
                // 42 reps = 126 + leaf(1) = 127 <= 128; adding outer `-` reaches exact 128.
                format!(
                    "SELECT {}1{} AS x;",
                    "1 + 2 * (".repeat(n),
                    ")".repeat(n)
                )
            };
            let make_mixed_all_tiers = |n: usize| {
                format!(
                    "CREATE TABLE t (a INT NOT NULL, b BOOL NOT NULL, s TEXT NOT NULL); SELECT {}a{} AS x FROM t;",
                    "b OR b AND a = a || s + a * (".repeat(n),
                    ")".repeat(n)
                )
            };

            let exact_cases: Vec<(&str, String, String)> = vec![
                (
                    "parens",
                    make_parens(HARD_MAX_DEPTH - 1),
                    make_parens(HARD_MAX_DEPTH),
                ),
                (
                    "unary_neg",
                    make_neg(HARD_MAX_DEPTH - 1),
                    make_neg(HARD_MAX_DEPTH),
                ),
                (
                    "unary_not",
                    make_not(HARD_MAX_DEPTH - 1),
                    make_not(HARD_MAX_DEPTH),
                ),
                (
                    "case",
                    make_case(HARD_MAX_DEPTH - 1),
                    make_case(HARD_MAX_DEPTH),
                ),
                (
                    "coalesce",
                    make_coalesce(HARD_MAX_DEPTH - 1),
                    make_coalesce(HARD_MAX_DEPTH),
                ),
                (
                    "nullif",
                    make_nullif(HARD_MAX_DEPTH - 1),
                    make_nullif(HARD_MAX_DEPTH),
                ),
                (
                    "cast",
                    make_cast(HARD_MAX_DEPTH - 1),
                    make_cast(HARD_MAX_DEPTH),
                ),
                (
                    "window",
                    make_window(HARD_MAX_DEPTH - 2),
                    make_window(HARD_MAX_DEPTH - 1),
                ),
                ("where_tree", make_where(63), make_where(64)),
                ("right_sub", make_right_sub(63), make_right_sub(64)),
                (
                    "nested_cte_127",
                    make_nested_cte(HARD_MAX_DEPTH - 1),
                    make_nested_cte(HARD_MAX_DEPTH),
                ),
                (
                    "mixed_add_mul_paren_128",
                    format!(
                        "SELECT -({}1{}) AS x;",
                        "1 + 2 * (".repeat(41),
                        ")".repeat(41)
                    ),
                    make_mixed_legal(43),
                ),
            ];

            for (label, ok_sql, over_sql) in exact_cases {
                let r_ok = check_sql(ok_sql.as_bytes(), &cfg);
                assert!(
                    r_ok.ok,
                    "{label}: exact max depth failed: {:?}",
                    r_ok.diagnostics
                );
                let r_over = check_sql(over_sql.as_bytes(), &cfg);
                assert!(
                    !r_over.ok && r_over.diagnostics[0].rule_id == "DQT004",
                    "{label}: depth+1 expected DQT004, got {:?}",
                    r_over.diagnostics
                );
            }

            // Full 7-tier mixed-precedence nesting at 128 levels must return DQT004 without overflowing
            let mixed_128 = make_mixed_all_tiers(HARD_MAX_DEPTH);
            let r_mixed = check_sql(mixed_128.as_bytes(), &cfg);
            assert!(
                !r_mixed.ok && r_mixed.diagnostics[0].rule_id == "DQT004",
                "128-level mixed-precedence expected DQT004, got {:?}",
                r_mixed.diagnostics
            );

            // 127-level nested function calls and 128-level nested OVER (ORDER BY / PARTITION BY)
            // must not overflow a 1 MiB debug stack thread
            let nested_sum = format!(
                "CREATE TABLE t (id INT NOT NULL); SELECT {}id{} AS x FROM t;",
                "SUM(".repeat(HARD_MAX_DEPTH - 1),
                ")".repeat(HARD_MAX_DEPTH - 1)
            );
            let r_sum = check_sql(nested_sum.as_bytes(), &cfg);
            assert!(!r_sum.ok && r_sum.diagnostics[0].rule_id == "DQT112");

            let nested_over_order = format!(
                "CREATE TABLE t (id INT NOT NULL); SELECT {}id{} AS x FROM t;",
                "COUNT(*) OVER (ORDER BY ".repeat(HARD_MAX_DEPTH),
                ")".repeat(HARD_MAX_DEPTH)
            );
            let r_oo = check_sql(nested_over_order.as_bytes(), &cfg);
            assert!(
                !r_oo.ok && r_oo.diagnostics[0].rule_id == "DQT004",
                "nested OVER ORDER BY 128 expected DQT004, got {:?}",
                r_oo.diagnostics
            );

            let nested_over_part = format!(
                "CREATE TABLE t (id INT NOT NULL); SELECT {}id{} AS x FROM t;",
                "COUNT(*) OVER (PARTITION BY ".repeat(HARD_MAX_DEPTH),
                ")".repeat(HARD_MAX_DEPTH)
            );
            let r_op = check_sql(nested_over_part.as_bytes(), &cfg);
            assert!(
                !r_op.ok && r_op.diagnostics[0].rule_id == "DQT004",
                "nested OVER PARTITION BY 128 expected DQT004, got {:?}",
                r_op.diagnostics
            );

            // Also verify 127-level nested CTE and 128-level mixed precedence through migrate mode on 1 MiB stack
            let cte_mig = format!(
                "-- @schema s\nCREATE TABLE t (a INT NOT NULL);\n-- @migration m_ok\nALTER TABLE t ADD COLUMN b INT;\n-- @query q_cte\n{}SELECT a FROM t{};\n",
                "WITH c AS (".repeat(HARD_MAX_DEPTH - 1),
                ") SELECT a FROM c".repeat(HARD_MAX_DEPTH - 1)
            );
            let mig_cfg = MigrateConfig {
                max_depth: HARD_MAX_DEPTH,
                max_bytes: HARD_MAX_BYTES,
                ..MigrateConfig::default()
            };
            let r_cmig = analyze_migration_bundle(cte_mig.as_bytes(), &mig_cfg);
            assert!(
                r_cmig.ok,
                "127-level nested CTE in migrate failed: {:?}",
                r_cmig.diagnostics
            );

            let mixed_mig = format!(
                "-- @schema s\nCREATE TABLE t (a INT NOT NULL, b BOOL NOT NULL, s TEXT NOT NULL);\n-- @query q_mix\nSELECT {}a{} AS x FROM t;\n",
                "b OR b AND a = a || s + a * (".repeat(HARD_MAX_DEPTH),
                ")".repeat(HARD_MAX_DEPTH)
            );
            let r_mmig = analyze_migration_bundle(mixed_mig.as_bytes(), &mig_cfg);
            assert!(
                !r_mmig.ok && r_mmig.diagnostics[0].rule_id == "DQT004",
                "128-level mixed-precedence in migrate expected DQT004, got {:?}",
                r_mmig.diagnostics
            );
        })
        .expect("spawn 1 MiB stack thread");

    handle.join().expect("1 MiB stack thread must not overflow");
}

#[test]
fn c5_pathological_torture_payloads_star_bomb_cte_doubling_and_truncation() {
    let cfg = CheckConfig::default();

    // 1. 10,000 nested parens / unary / 2,000 CASE / COALESCE / CAST -> DQT004
    let p10k = format!("SELECT {}1{} AS x;", "(".repeat(10_000), ")".repeat(10_000));
    assert_eq!(
        check_sql(p10k.as_bytes(), &cfg).diagnostics[0].rule_id,
        "DQT004"
    );

    let u10k = format!("SELECT {}1 AS x;", "- ".repeat(10_000));
    assert_eq!(
        check_sql(u10k.as_bytes(), &cfg).diagnostics[0].rule_id,
        "DQT004"
    );

    let c2k = format!(
        "SELECT {}1{} AS x;",
        "CASE WHEN TRUE THEN ".repeat(2_000),
        " ELSE 0 END".repeat(2_000)
    );
    assert_eq!(
        check_sql(c2k.as_bytes(), &cfg).diagnostics[0].rule_id,
        "DQT004"
    );

    let nest_comment = format!("{} 1 {} SELECT 1 AS x;", "/*".repeat(500), "*/".repeat(500));
    assert_eq!(
        check_sql(nest_comment.as_bytes(), &cfg).diagnostics[0].rule_id,
        "DQT004"
    );

    // 2. 128-col SELECT *, *, *, * star-bomb -> DQT005
    let mut star_sql = String::from("CREATE TABLE wide (");
    for i in 0..128 {
        if i > 0 {
            star_sql.push_str(", ");
        }
        let _ = write!(star_sql, "c{i} INT NOT NULL");
    }
    star_sql.push_str("); SELECT *, *, *, * FROM wide;");
    // Duplicate output name hits at col 129 unless distinct tables; test 3 distinct 100-col tables (300 > 256)
    let mut star_300 = String::new();
    for t in 0..3 {
        let _ = write!(star_300, "CREATE TABLE t{t} (");
        for c in 0..100 {
            if c > 0 {
                star_300.push_str(", ");
            }
            let _ = write!(star_300, "t{t}_c{c} INT NOT NULL");
        }
        star_300.push_str("); ");
    }
    star_300.push_str("SELECT * FROM t0 CROSS JOIN t1 CROSS JOIN t2;");
    assert_eq!(
        check_sql(star_300.as_bytes(), &cfg).diagnostics[0].rule_id,
        "DQT005"
    );
    let _ = star_sql;

    // 3. MAX_CTES (32) CTE doubling chain (each CTE self-joins previous CTE twice -> O(MAX_CTES)!)
    let mut cte_sql = String::from("CREATE TABLE base (id INT NOT NULL); WITH ");
    for i in 0..MAX_CTES {
        if i > 0 {
            cte_sql.push_str(", ");
        }
        if i == 0 {
            cte_sql.push_str("c0 AS (SELECT id FROM base)");
        } else {
            let prev = i - 1;
            let _ = write!(
                cte_sql,
                "c{i} AS (SELECT a.id FROM c{prev} AS a JOIN c{prev} AS b ON a.id = b.id)"
            );
        }
    }
    let _ = write!(cte_sql, " SELECT id FROM c{};", MAX_CTES - 1);
    let cte_res = check_sql(cte_sql.as_bytes(), &cfg);
    assert!(
        cte_res.ok,
        "32-CTE doubling chain failed: {:?}",
        cte_res.diagnostics
    );

    // 500-CTE chain -> DQT005
    let mut cte_500 = String::from("CREATE TABLE base (id INT NOT NULL); WITH ");
    for i in 0..500 {
        if i > 0 {
            cte_500.push_str(", ");
        }
        let _ = write!(cte_500, "c{i} AS (SELECT id FROM base)");
    }
    cte_500.push_str(" SELECT id FROM c0;");
    assert_eq!(
        check_sql(cte_500.as_bytes(), &cfg).diagnostics[0].rule_id,
        "DQT005"
    );

    // 4. Oversized byte limits -> DQT001
    let over_default = vec![b' '; DEFAULT_MAX_BYTES + 1];
    assert_eq!(
        check_sql(&over_default, &cfg).diagnostics[0].rule_id,
        "DQT001"
    );
    let over_hard = vec![b' '; HARD_MAX_BYTES + 1];
    let hard_cfg = CheckConfig {
        max_bytes: HARD_MAX_BYTES,
        ..CheckConfig::default()
    };
    assert_eq!(
        check_sql(&over_hard, &hard_cfg).diagnostics[0].rule_id,
        "DQT001"
    );

    // 5. All 256 byte values + invalid UTF-8 + unterminated constructs -> zero panics, pure ASCII
    for byte in 0u8..=255u8 {
        let res = check_sql(&[byte], &cfg);
        assert_ascii_json_line("single-byte-json", &render_check_json(&res));
        assert_ascii_json_line("single-byte-sarif", &render_check_sarif(&res));
    }
    for bad_utf8 in [
        b"-- \x80\nSELECT 1 AS x;".as_slice(),
        b"SELECT '\xff' AS x;".as_slice(),
        b"SELECT '\xf0\x9f\x98' AS x;".as_slice(),
        b"/* \xc0\xaf */ SELECT 1 AS x;".as_slice(),
        b"SELECT 'unterminated".as_slice(),
        b"/* unterminated".as_slice(),
    ] {
        let r = check_sql(bad_utf8, &cfg);
        assert_eq!(r.diagnostics[0].rule_id, "DQT003");
    }

    // 6. >1,024 diagnostics with blocking error at the very end (#1,500) -> blocking-first retains it!
    let mut trunc_bundle = String::from("-- @schema s\nCREATE TABLE t (id INT NOT NULL);\n");
    for s in 0..20 {
        let _ = write!(
            trunc_bundle,
            "-- @migration m{s:03}\nALTER TABLE t ADD COLUMN col_{s} INT;\n"
        );
    }
    // Final step introduces a blocking DROP COLUMN (DQT203 + DQT211)!
    trunc_bundle.push_str("-- @migration m_final\nALTER TABLE t DROP COLUMN id;\n");
    for q in 0..80 {
        let _ = write!(trunc_bundle, "-- @query q{q:03}\nSELECT * FROM t;\n");
    }
    let tr = analyze_migration_bundle(trunc_bundle.as_bytes(), &MigrateConfig::default());
    assert!(
        !tr.ok,
        "blocking error after >1024 warnings MUST NOT be dropped"
    );
    assert!(tr.truncated);
    assert!(tr.total_diagnostics > MAX_DIAGNOSTICS);
    assert!(tr.blocking_count >= 1);
    assert_eq!(tr.diagnostics.len(), MAX_DIAGNOSTICS);
    assert!(
        tr.diagnostics[0].rule_id == "DQT203" || tr.diagnostics[0].rule_id == "DQT211",
        "blocking error must be sorted first, got {:?}",
        tr.diagnostics[0]
    );
    assert_eq!(tr.diagnostics.last().expect("last diag").rule_id, "DQT007");

    // 7. 300-step migration storm -> DQT005
    let mut storm = String::from("-- @schema s\nCREATE TABLE t (id INT NOT NULL);\n");
    for s in 0..300 {
        let _ = write!(
            storm,
            "-- @migration s{s:03}\nALTER TABLE t ADD COLUMN c{s} INT;\n"
        );
    }
    let r_storm = analyze_migration_bundle(storm.as_bytes(), &MigrateConfig::default());
    assert!(!r_storm.ok && r_storm.diagnostics[0].rule_id == "DQT005");
}

#[test]
fn c5_migrate_work_budget_exact_boundary_and_linearity() {
    // 10 steps x 10 queries; each `SELECT id FROM t;` has exactly 3 AST nodes -> 300 work units total.
    let mut bundle = String::from("-- @schema s\nCREATE TABLE t (id INT NOT NULL);\n");
    for s in 0..10 {
        let _ = write!(
            bundle,
            "-- @migration s{s:02}\nALTER TABLE t ADD COLUMN c{s} INT;\n"
        );
    }
    for q in 0..10 {
        let _ = write!(bundle, "-- @query q{q:02}\nSELECT id FROM t;\n");
    }
    let exact_ok = analyze_migration_bundle(
        bundle.as_bytes(),
        &MigrateConfig {
            max_work_units: 300,
            ..MigrateConfig::default()
        },
    );
    assert!(
        exact_ok.ok,
        "exact work budget must pass: {:?}",
        exact_ok.diagnostics
    );

    let over_one = analyze_migration_bundle(
        bundle.as_bytes(),
        &MigrateConfig {
            max_work_units: 299,
            ..MigrateConfig::default()
        },
    );
    assert!(!over_one.ok && !over_one.analysis_complete);
    assert_eq!(over_one.diagnostics[0].rule_id, "DQT005");

    // Verify real MAX_MIGRATE_WORK_UNITS constant directly (exact budget passes, budget+1 -> DQT005):
    // 1. Realistic 256-step x 256-query 4-predicate WHERE bundle (1,245,184 units << 4,194,304) passes!
    const {
        assert!(MAX_MIGRATE_WORK_UNITS == 4_194_304);
        assert!(256 * 256 * 19 < MAX_MIGRATE_WORK_UNITS);
    }
    let mut where4 = String::from(concat!(
        "-- @schema cal\n",
        "CREATE TABLE t0 (id INT NOT NULL, c1 INT NOT NULL, c2 INT NOT NULL, c3 INT NOT NULL, c4 INT NOT NULL);\n",
        "CREATE TABLE t1 (id INT NOT NULL);\n",
        "CREATE TABLE t2 (id INT NOT NULL);\n",
        "CREATE TABLE t3 (id INT NOT NULL);\n"
    ));
    for s in 0..256 {
        let _ = write!(
            where4,
            "-- @migration s{s:03}\nALTER TABLE t{} ADD COLUMN e{s:03} INT;\n",
            s % 4
        );
    }
    for q in 0..256 {
        let _ = write!(
            where4,
            "-- @query q{q:03}\nSELECT id FROM t0 WHERE c1 = 1 AND c2 = 2 AND c3 = 3 AND c4 = 4;\n"
        );
    }
    let r_w4 = analyze_migration_bundle(where4.as_bytes(), &MigrateConfig::default());
    assert!(
        r_w4.ok,
        "256x256 4-predicate WHERE bundle must pass under calibrated MAX_MIGRATE_WORK_UNITS: {:?}",
        r_w4.diagnostics
    );

    // 2. Exact MAX_MIGRATE_WORK_UNITS (4,194,304 = 256 steps x 4 queries of 4,096 AST nodes) passes!
    let make_chain_query = |target_nodes: usize| {
        // `SELECT 1+1+...+1 AS x FROM t0;`: 2*terms + 2 nodes (even).
        // `SELECT (1)+1+...+1 AS x FROM t0;`: 2*terms + 3 nodes (odd).
        if target_nodes % 2 == 0 {
            let terms = (target_nodes - 2) / 2;
            let mut s = String::from("SELECT ");
            for i in 0..terms {
                if i > 0 {
                    s.push('+');
                }
                s.push('1');
            }
            s.push_str(" AS x FROM t0;\n");
            s
        } else {
            let terms = (target_nodes - 3) / 2;
            let mut s = String::from("SELECT (1)");
            for _ in 1..terms {
                s.push_str("+1");
            }
            s.push_str(" AS x FROM t0;\n");
            s
        }
    };

    let mut exact_real = String::from(concat!(
        "-- @schema exact_budget\n",
        "CREATE TABLE t0 (id INT NOT NULL);\n",
        "CREATE TABLE t1 (id INT NOT NULL);\n",
        "CREATE TABLE t2 (id INT NOT NULL);\n",
        "CREATE TABLE t3 (id INT NOT NULL);\n"
    ));
    for s in 0..256 {
        let _ = write!(
            exact_real,
            "-- @migration s{s:03}\nALTER TABLE t{} ADD COLUMN e{s:03} INT;\n",
            s % 4
        );
    }
    let q_4096 = make_chain_query(4_096);
    for q in 0..4 {
        let _ = write!(exact_real, "-- @query q{q}\n{q_4096}");
    }
    let r_exact_real = analyze_migration_bundle(exact_real.as_bytes(), &MigrateConfig::default());
    assert!(
        r_exact_real.ok,
        "exact MAX_MIGRATE_WORK_UNITS ({MAX_MIGRATE_WORK_UNITS}) must pass: {:?}",
        r_exact_real.diagnostics
    );

    // 3. Exact MAX_MIGRATE_WORK_UNITS + 1 (4,194,305 = 255 * 16,448 + 65) raises DQT005!
    let mut over_real = String::from(concat!(
        "-- @schema over_budget\n",
        "CREATE TABLE t0 (id INT NOT NULL);\n",
        "CREATE TABLE t1 (id INT NOT NULL);\n",
        "CREATE TABLE t2 (id INT NOT NULL);\n",
        "CREATE TABLE t3 (id INT NOT NULL);\n"
    ));
    for s in 0..256 {
        let _ = write!(
            over_real,
            "-- @migration s{s:03}\nALTER TABLE t{} ADD COLUMN e{s:03} INT;\n",
            s % 4
        );
    }
    let q_65 = make_chain_query(65);
    let q_4095 = make_chain_query(4_095);
    let _ = write!(over_real, "-- @query q0\n{q_65}");
    let _ = write!(over_real, "-- @query q1\n{q_4096}");
    let _ = write!(over_real, "-- @query q2\n{q_4096}");
    let _ = write!(over_real, "-- @query q3\n{q_4096}");
    let _ = write!(over_real, "-- @query q4\n{q_4095}");
    let r_over_real = analyze_migration_bundle(over_real.as_bytes(), &MigrateConfig::default());
    assert!(!r_over_real.ok && !r_over_real.analysis_complete);
    assert_eq!(r_over_real.diagnostics[0].rule_id, "DQT005");
    assert!(
        r_over_real.diagnostics[0]
            .message
            .contains("4194305 > 4194304"),
        "expected exact budget+1 message, got {:?}",
        r_over_real.diagnostics[0].message
    );

    // Deterministic O(N) token & AST operation-count linearity check (zero wall-clock assertions)
    let make_n_tables = |n: usize| {
        let mut s = String::new();
        for i in 0..n {
            let _ = write!(
                s,
                "CREATE TABLE tbl_{i} (id INT NOT NULL, val INT NOT NULL, tag TEXT);"
            );
        }
        s.push_str("SELECT id, val + 1 AS v FROM tbl_0;");
        s
    };
    let s1 = make_n_tables(50);
    let s2 = make_n_tables(100);
    let d1 = parse_check_document(
        &lex(s1.as_bytes(), HARD_MAX_DEPTH).expect("lex n"),
        HARD_MAX_DEPTH,
        MAX_AST_NODES_CHECK,
    )
    .expect("parse n");
    let d2 = parse_check_document(
        &lex(s2.as_bytes(), HARD_MAX_DEPTH).expect("lex 2n"),
        HARD_MAX_DEPTH,
        MAX_AST_NODES_CHECK,
    )
    .expect("parse 2n");
    assert!(d2.token_count * 10 <= d1.token_count * 21);
    assert!(d2.ast_nodes * 10 <= d1.ast_nodes * 21);
}

#[test]
fn c5_deterministic_2000_case_grammar_and_mutation_fuzz() {
    let mut rng = XorShift64(FUZZ_SEED);
    let templates: &[&[u8]] = &[
        b"CREATE TABLE t (id INT NOT NULL, v NUMERIC(8,2), ts TIMESTAMPTZ); SELECT id, LAG(v, 1, 0) OVER (ORDER BY id) AS p FROM t;",
        b"CREATE TABLE a (id INT NOT NULL); CREATE TABLE b (pid INT); SELECT a.id FROM a LEFT JOIN b ON a.id = b.pid WHERE b.pid IS NOT NULL;",
        b"SELECT COALESCE(NULL, 1, 2) AS c, CASE WHEN TRUE THEN 1 ELSE 2.5 END AS k;",
        b"-- @schema s\nCREATE TABLE t (id INT NOT NULL, v INT);\n-- @migration m1\nALTER TABLE t ALTER COLUMN v TYPE BIGINT;\n-- @query q1\nSELECT id, v FROM t;\n",
        b"CREATE TABLE t (x VARCHAR(8) DEFAULT 'abc'); SELECT CAST(x AS TEXT) AS s FROM t;",
    ];
    let atoms = [
        "SELECT ",
        "FROM ",
        "WHERE ",
        "JOIN ",
        "ON ",
        "WITH ",
        "AS ",
        "OVER (",
        "PARTITION BY ",
        "ORDER BY ",
        "LAG(",
        "COUNT(*)",
        "COALESCE(",
        "CASE WHEN ",
        "THEN ",
        "ELSE ",
        "END ",
        "CAST(",
        "CREATE TABLE ",
        "ALTER TABLE ",
        "DROP TABLE ",
        "INT ",
        "BIGINT ",
        "NUMERIC(8,2) ",
        "VARCHAR(4) ",
        "TIMESTAMPTZ ",
        "TIMESTAMP ",
        "NOT NULL ",
        "DEFAULT ",
        "1 ",
        "1.5 ",
        "'abc' ",
        "NULL ",
        "+ ",
        "- ",
        "* ",
        "/ ",
        "|| ",
        "= ",
        "<> ",
        "AND ",
        "OR ",
        "NOT ",
        "(",
        ")",
        ",",
        ";",
        "-- @schema s\n",
        "-- @migration m0\n",
        "-- @query q0\n",
    ];

    let check_cfg = CheckConfig::default();
    let mig_cfg = MigrateConfig::default();

    for case_idx in 0..2_000usize {
        let payload: Vec<u8> = if case_idx % 2 == 0 {
            // Grammar-aware random SQL assembly
            let count = 1 + rng.next_usize(18);
            let mut s = String::new();
            for _ in 0..count {
                s.push_str(atoms[rng.next_usize(atoms.len())]);
            }
            s.into_bytes()
        } else {
            // Byte-mutated template
            let mut buf = templates[rng.next_usize(templates.len())].to_vec();
            let mutations = 1 + rng.next_usize(6);
            for _ in 0..mutations {
                if buf.is_empty() {
                    buf.push((rng.next_u64() & 0xff) as u8);
                    continue;
                }
                let pos = rng.next_usize(buf.len());
                match rng.next_usize(3) {
                    0 => buf[pos] = (rng.next_u64() & 0xff) as u8,
                    1 => {
                        buf.remove(pos);
                    }
                    _ => buf.insert(pos, (rng.next_u64() & 0xff) as u8),
                }
            }
            buf
        };

        // 1. Legacy v0.1 parser+checker must never panic
        if let Ok(file) = legacy_parse::parse(&payload) {
            let _ = legacy_check::check(&file);
        }

        // 2. v2 check (JSON + SARIF + bounds + determinism)
        let r1 = check_sql(&payload, &check_cfg);
        let j1 = render_check_json(&r1);
        let s1 = render_check_sarif(&r1);
        assert_ascii_json_line("fuzz-check-json", &j1);
        assert_ascii_json_line("fuzz-check-sarif", &s1);
        for d in &r1.diagnostics {
            assert!(
                d.span.byte_offset + d.span.byte_length <= payload.len(),
                "check span OOB on case {case_idx}"
            );
        }
        if case_idx < 200 {
            let r2 = check_sql(&payload, &check_cfg);
            assert_eq!(j1, render_check_json(&r2), "check JSON nondeterministic");
            assert_eq!(s1, render_check_sarif(&r2), "check SARIF nondeterministic");
        }

        // 3. v2 migrate (JSON + SARIF + bounds + determinism)
        let m1 = analyze_migration_bundle(&payload, &mig_cfg);
        let mj1 = render_migrate_json(&m1);
        let ms1 = render_migrate_sarif(&m1);
        assert_ascii_json_line("fuzz-migrate-json", &mj1);
        assert_ascii_json_line("fuzz-migrate-sarif", &ms1);
        for d in &m1.diagnostics {
            assert!(
                d.span.byte_offset + d.span.byte_length <= payload.len(),
                "migrate span OOB on case {case_idx}"
            );
        }
        if case_idx < 200 {
            let m2 = analyze_migration_bundle(&payload, &mig_cfg);
            assert_eq!(
                mj1,
                render_migrate_json(&m2),
                "migrate JSON nondeterministic"
            );
            assert_eq!(
                ms1,
                render_migrate_sarif(&m2),
                "migrate SARIF nondeterministic"
            );
        }
    }
}
