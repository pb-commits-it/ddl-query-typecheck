use ddl_query_typecheck::v2::span::Severity;
use ddl_query_typecheck::v2::{check_sql, CheckConfig};

fn run_coercion(sql: &str, strict: bool) -> ddl_query_typecheck::v2::CheckResult {
    check_sql(
        sql.as_bytes(),
        &CheckConfig {
            strict_coercion: strict,
            ..CheckConfig::default()
        },
    )
}

fn rule_ids(res: &ddl_query_typecheck::v2::CheckResult) -> Vec<&'static str> {
    res.diagnostics.iter().map(|d| d.rule_id).collect()
}

#[test]
fn c2_clean_zero_false_positive_controls_pass_strict() {
    let sql = concat!(
        "CREATE TABLE t (",
        "  id BIGINT NOT NULL DEFAULT 0, ",
        "  amt NUMERIC(8, 2) NOT NULL DEFAULT 12.34, ",
        "  code VARCHAR(10) NOT NULL DEFAULT 'ok', ",
        "  ts TIMESTAMP NOT NULL DEFAULT TIMESTAMP '2026-01-01 00:00:00', ",
        "  tz TIMESTAMPTZ NOT NULL DEFAULT TIMESTAMPTZ '2026-01-01 00:00:00Z', ",
        "  flt DOUBLE PRECISION NOT NULL DEFAULT 1, ",
        "  opt INT, ",
        "  opt2 INT",
        ");",
        "SELECT id, amt, code, ",
        "  COALESCE(opt2, 0) AS safe_opt, ",
        "  CAST(id AS NUMERIC) / 2 AS exact_div, ",
        "  LAG(id, 1, 0) OVER (ORDER BY id) AS prev_id, ",
        "  CASE WHEN id = 1 THEN id ELSE 0 END AS picked ",
        "FROM t ",
        "WHERE id = 1 AND amt = 10 AND amt >= 12.34 ",
        "  AND ts > TIMESTAMP '2026-01-01 00:00:00' ",
        "  AND tz >= TIMESTAMPTZ '2026-01-01 00:00:00Z' ",
        "  AND NOT (opt IS NULL);"
    );
    let res = run_coercion(sql, true);
    assert!(
        res.ok && res.diagnostics.is_empty(),
        "expected zero warnings under strict coercion, got: {:?}",
        res.diagnostics
    );
}

#[test]
fn c2_all_11_rules_across_all_8_sites() {
    // DQT301: lossless widening + column-promoted index-defeat (int_col = 1.5, int_col = numeric_col, NULLIF, LAG)
    let r301_a = run_coercion(
        "CREATE TABLE t (a INT NOT NULL, b NUMERIC(8, 2) NOT NULL); SELECT a FROM t WHERE a = 1.5 AND a = b;",
        true,
    );
    assert!(!r301_a.ok);
    assert_eq!(rule_ids(&r301_a), vec!["DQT301", "DQT301"]);
    assert!(r301_a.diagnostics[0].escalated);
    assert_eq!(r301_a.diagnostics[0].severity, Severity::Warning);
    assert_eq!(r301_a.diagnostics[0].effective_severity(), Severity::Error);

    // Non-strict mode: warnings do not block
    let r301_non_strict = run_coercion(
        "CREATE TABLE t (a INT NOT NULL); SELECT a FROM t WHERE a = 1.5;",
        false,
    );
    assert!(r301_non_strict.ok);
    assert_eq!(r301_non_strict.blocking_count, 0);
    assert_eq!(rule_ids(&r301_non_strict), vec!["DQT301"]);

    // Site 4 (NULLIF) & Site 6 (LAG default)
    let r_sites = run_coercion(
        "CREATE TABLE t (id INT NOT NULL, a INT NOT NULL); SELECT NULLIF(a, 1.5) AS ni, LAG(a, 1, 0.5) OVER (ORDER BY id) AS lg FROM t;",
        true,
    );
    assert_eq!(rule_ids(&r_sites), vec!["DQT301", "DQT301"]);

    // DQT302: lossy string cast
    let r302 = run_coercion(
        "CREATE TABLE t (s TEXT NOT NULL); SELECT CAST(s AS INT) AS x, CAST(s AS TIMESTAMPTZ) AS y FROM t;",
        true,
    );
    assert_eq!(rule_ids(&r302), vec!["DQT302", "DQT302"]);

    // DQT303: narrowing/lossy explicit casts (including BIGINT->DOUBLE, INT->REAL, DOUBLE->REAL, modifier narrowing)
    let r303 = run_coercion(
        concat!(
            "CREATE TABLE t (i INT NOT NULL, bi BIGINT NOT NULL, d DOUBLE PRECISION NOT NULL, ",
            "n NUMERIC(10, 4) NOT NULL, nu NUMERIC NOT NULL, s TEXT NOT NULL, vc VARCHAR(64) NOT NULL);",
            "SELECT ",
            "  CAST(bi AS INT) AS c1, ",
            "  CAST(bi AS DOUBLE PRECISION) AS c2, ",
            "  CAST(i AS REAL) AS c3, ",
            "  CAST(d AS REAL) AS c4, ",
            "  CAST(n AS NUMERIC(10, 2)) AS c5, ",
            "  CAST(nu AS NUMERIC(8, 2)) AS c6, ",
            "  CAST(s AS VARCHAR(16)) AS c7, ",
            "  CAST(vc AS VARCHAR(32)) AS c8 ",
            "FROM t;"
        ),
        true,
    );
    assert_eq!(rule_ids(&r303), vec!["DQT303"; 8]);

    // DQT304: nullable join key
    let r304 = run_coercion(
        "CREATE TABLE a (id INT NOT NULL); CREATE TABLE b (pid INT); SELECT a.id FROM a JOIN b ON a.id = b.pid;",
        true,
    );
    assert_eq!(rule_ids(&r304), vec!["DQT304"]);

    // DQT305: nullable <> / NOT (col = ...) / = NULL / <> NULL
    let r305 = run_coercion(
        "CREATE TABLE t (x INT, y INT NOT NULL); SELECT y FROM t WHERE x <> 1 AND NOT (x = 2) AND y = NULL AND y <> NULL;",
        true,
    );
    assert_eq!(rule_ids(&r305), vec!["DQT305"; 4]);

    // DQT306: nullable arithmetic and string concat
    let r306 = run_coercion(
        "CREATE TABLE t (x INT, s TEXT); SELECT x + 1 + 2 AS a, s || 'z' AS b FROM t;",
        true,
    );
    assert_eq!(rule_ids(&r306), vec!["DQT306", "DQT306"]);

    // DQT307: lossless mixed CASE branch promotion (and DQT309 when CASE mixes lossy types)
    let r307 = run_coercion(
        "CREATE TABLE t (ok BOOL NOT NULL, i INT NOT NULL, bi BIGINT NOT NULL); SELECT CASE WHEN ok THEN i ELSE bi END AS v FROM t;",
        true,
    );
    assert_eq!(rule_ids(&r307), vec!["DQT307"]);

    let r309_case = run_coercion(
        "CREATE TABLE t (ok BOOL NOT NULL, bi BIGINT NOT NULL, d DOUBLE PRECISION NOT NULL); SELECT CASE WHEN ok THEN bi ELSE d END AS v FROM t;",
        true,
    );
    assert_eq!(rule_ids(&r309_case), vec!["DQT309"]);

    // DQT308: redundant COALESCE on non-null first argument
    let r308 = run_coercion(
        "CREATE TABLE t (x INT NOT NULL); SELECT COALESCE(x, 0) AS v FROM t;",
        true,
    );
    assert_eq!(rule_ids(&r308), vec!["DQT308"]);

    // DQT309: implicit precision loss in expressions + DDL DEFAULTs
    let r309 = run_coercion(
        concat!(
            "CREATE TABLE t (",
            "  a INT DEFAULT 1.5, ",
            "  b NUMERIC(5, 2) DEFAULT 1.234, ",
            "  c VARCHAR(3) DEFAULT 'abcd', ",
            "  d DOUBLE PRECISION NOT NULL, ",
            "  n NUMERIC NOT NULL",
            ");",
            "SELECT d + n AS s FROM t;"
        ),
        true,
    );
    assert_eq!(rule_ids(&r309), vec!["DQT309"; 4]);

    // DQT310: timestamp <-> timestamptz across comparison, CAST, and DEFAULT
    let r310 = run_coercion(
        concat!(
            "CREATE TABLE t (ts TIMESTAMP NOT NULL DEFAULT TIMESTAMPTZ '2026-01-01 00:00:00Z', tz TIMESTAMPTZ NOT NULL);",
            "SELECT CAST(ts AS TIMESTAMPTZ) AS c FROM t WHERE ts = tz;"
        ),
        true,
    );
    assert_eq!(rule_ids(&r310), vec!["DQT310"; 3]);

    // DQT311: integer division truncation
    let r311 = run_coercion(
        "CREATE TABLE t (a INT NOT NULL, b INT NOT NULL); SELECT a / b AS q FROM t;",
        true,
    );
    assert_eq!(rule_ids(&r311), vec!["DQT311"]);
}
