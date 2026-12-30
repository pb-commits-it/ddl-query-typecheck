use ddl_query_typecheck::v2::span::{encode_uri_path, validate_artifact_uri, LineIndex, RawSpan};
use ddl_query_typecheck::v2::{check_sql, CheckConfig};

fn run(sql: &str) -> ddl_query_typecheck::v2::CheckResult {
    check_sql(sql.as_bytes(), &CheckConfig::default())
}

#[test]
fn c1_lag_lead_offset_and_anycompatible_rules() {
    let sql = concat!(
        "CREATE TABLE t (id INT NOT NULL, off INT, big_off BIGINT NOT NULL, v INT NOT NULL, ts TIMESTAMPTZ NOT NULL);",
        "WITH c AS (SELECT id, off, v, ts FROM t WHERE ts > TIMESTAMPTZ '2026-01-01 00:00:00Z') ",
        "SELECT id, ",
        "LAG(v, 1, 0) OVER (ORDER BY id) AS exact_prev, ",
        "LAG(v, off, 0) OVER (ORDER BY id) AS nullable_off_prev, ",
        "LAG(v, NULL, 0) OVER (ORDER BY id) AS null_lit_prev, ",
        "LAG(v, 1, 0.5) OVER (ORDER BY id) AS promoted_prev, ",
        "LEAD(v, 1) OVER (ORDER BY id) AS two_arg_next, ",
        "LEAD(v) OVER (ORDER BY id) AS one_arg_next ",
        "FROM c;"
    );
    let res = run(sql);
    assert!(res.ok, "unexpected failure: {:?}", res.diagnostics);
    assert_eq!(res.columns.len(), 7);
    assert_eq!(
        (
            res.columns[1].name.as_str(),
            res.columns[1].ty.display_name().as_str(),
            res.columns[1].fact_never
        ),
        ("exact_prev", "int", true)
    );
    assert_eq!(
        (
            res.columns[2].name.as_str(),
            res.columns[2].ty.display_name().as_str(),
            res.columns[2].fact_never
        ),
        ("nullable_off_prev", "int", false)
    );
    assert_eq!(
        (
            res.columns[3].name.as_str(),
            res.columns[3].ty.display_name().as_str(),
            res.columns[3].fact_never
        ),
        ("null_lit_prev", "int", false)
    );
    assert_eq!(
        (
            res.columns[4].name.as_str(),
            res.columns[4].ty.display_name().as_str(),
            res.columns[4].fact_never
        ),
        ("promoted_prev", "numeric", true)
    );
    assert!(!res.columns[5].fact_never);
    assert!(!res.columns[6].fact_never);

    // BigInt offset MUST be rejected with DQT109 (no implicit int8 -> int4 cast in PostgreSQL)
    let bad_big = concat!(
        "CREATE TABLE t (id INT NOT NULL, bo BIGINT NOT NULL, v INT NOT NULL);",
        "SELECT LAG(v, bo, 0) OVER (ORDER BY id) AS p FROM t;"
    );
    let res_big = run(bad_big);
    assert!(!res_big.ok);
    assert_eq!(res_big.diagnostics[0].rule_id, "DQT109");

    // 4-arg LAG -> DQT117
    let bad_arity = concat!(
        "CREATE TABLE t (id INT NOT NULL, v INT NOT NULL);",
        "SELECT LAG(v, 1, 0, 9) OVER (ORDER BY id) AS p FROM t;"
    );
    let res_arity = run(bad_arity);
    assert!(!res_arity.ok);
    assert_eq!(res_arity.diagnostics[0].rule_id, "DQT117");
}

#[test]
fn c1_window_aggregate_does_not_trigger_grouping_error() {
    let sql = concat!(
        "CREATE TABLE t (id INT NOT NULL, dept TEXT NOT NULL, v INT);",
        "SELECT id, COUNT(*) OVER () AS total_rows, SUM(v) OVER (PARTITION BY dept) AS dept_sum FROM t;"
    );
    let res = run(sql);
    assert!(res.ok, "unexpected failure: {:?}", res.diagnostics);
    assert_eq!(res.columns[0].name, "id");
    assert_eq!(res.columns[1].ty.display_name(), "bigint");
    assert!(res.columns[1].fact_never);
    assert_eq!(res.columns[2].ty.display_name(), "bigint");
    assert!(!res.columns[2].fact_never);

    // Non-window aggregate with ungrouped column MUST still fail with DQT112
    let bad = "CREATE TABLE t (id INT NOT NULL, v INT); SELECT id, COUNT(*) AS n FROM t;";
    let bad_res = run(bad);
    assert!(!bad_res.ok);
    assert_eq!(bad_res.diagnostics[0].rule_id, "DQT112");
}

#[test]
fn c1_projected_bare_literals_report_postgresql_output_types() {
    let sql = "SELECT 12.34 AS dec_col, 'abc' AS str_col, 1e3 AS sci_col, 99999999999999999999 AS huge_int, -2147483648 AS min_i32, -9223372036854775808 AS min_i64;";
    let res = run(sql);
    assert!(res.ok, "unexpected failure: {:?}", res.diagnostics);
    let got: Vec<(&str, String, bool)> = res
        .columns
        .iter()
        .map(|c| (c.name.as_str(), c.ty.display_name(), c.fact_never))
        .collect();
    assert_eq!(
        got,
        vec![
            ("dec_col", "numeric".to_string(), true),
            ("str_col", "text".to_string(), true),
            ("sci_col", "numeric".to_string(), true),
            ("huge_int", "numeric".to_string(), true),
            ("min_i32", "int".to_string(), true),
            ("min_i64", "bigint".to_string(), true),
        ]
    );
}

#[test]
fn c1_pg14_types_modifiers_and_aggregates() {
    let sql = concat!(
        "CREATE TABLE m (",
        "  a INT NOT NULL, b BIGINT NOT NULL, c REAL NOT NULL, d DOUBLE PRECISION NOT NULL, ",
        "  e NUMERIC(10, 2) NOT NULL, s VARCHAR(32) NOT NULL, ",
        "  ts TIMESTAMP NOT NULL, tz TIMESTAMPTZ NOT NULL",
        ");",
        "SELECT ",
        "  SUM(a) AS sum_i, SUM(b) AS sum_b, SUM(c) AS sum_r, SUM(d) AS sum_d, SUM(e) AS sum_n, ",
        "  AVG(a) AS avg_i, AVG(b) AS avg_b, AVG(c) AS avg_r, AVG(d) AS avg_d, AVG(e) AS avg_n, ",
        "  MIN(s) AS min_s, MAX(tz) AS max_tz, COUNT(*) AS cnt ",
        "FROM m;"
    );
    let res = run(sql);
    assert!(res.ok, "unexpected failure: {:?}", res.diagnostics);
    let types: Vec<(&str, String, bool)> = res
        .columns
        .iter()
        .map(|c| (c.name.as_str(), c.ty.display_name(), c.fact_never))
        .collect();
    assert_eq!(
        types,
        vec![
            ("sum_i", "bigint".to_string(), false),
            ("sum_b", "numeric".to_string(), false),
            ("sum_r", "real".to_string(), false),
            ("sum_d", "double precision".to_string(), false),
            ("sum_n", "numeric".to_string(), false),
            ("avg_i", "numeric".to_string(), false),
            ("avg_b", "numeric".to_string(), false),
            ("avg_r", "double precision".to_string(), false),
            ("avg_d", "double precision".to_string(), false),
            ("avg_n", "numeric".to_string(), false),
            ("min_s", "varchar(32)".to_string(), false),
            ("max_tz", "timestamptz".to_string(), false),
            ("cnt", "bigint".to_string(), true),
        ]
    );
}

#[test]
fn c1_self_join_where_narrowing_and_cte_shadowing() {
    let sql = concat!(
        "CREATE TABLE nodes (id INT NOT NULL, pid INT, label TEXT);",
        "WITH nodes AS (SELECT id, pid, label FROM nodes WHERE pid IS NOT NULL) ",
        "SELECT a.pid AS a_pid, b.pid AS b_pid, a.label AS a_lbl, b.label AS b_lbl ",
        "FROM nodes AS a ",
        "LEFT JOIN nodes AS b ON a.id = b.id ",
        "WHERE a.label IS NOT NULL AND (COALESCE(b.label, 'x') = 'x');"
    );
    let res = run(sql);
    assert!(res.ok, "unexpected failure: {:?}", res.diagnostics);
    assert!(res.columns[0].fact_never); // a.pid narrowed by CTE WHERE
    assert!(!res.columns[1].fact_never); // b.pid nulled by LEFT JOIN
    assert!(res.columns[2].fact_never); // a.label narrowed by WHERE IS NOT NULL
    assert!(!res.columns[3].fact_never); // COALESCE(b.label, 'x') = 'x' MUST NOT narrow b.label

    // Self-join WHERE narrowing strictly keyed by (binding_idx, col_idx)
    let sj = concat!(
        "CREATE TABLE t (id INT NOT NULL, pid INT);",
        "SELECT a.pid AS ap, b.pid AS bp FROM t AS a JOIN t AS b ON a.id = b.id WHERE a.pid IS NOT NULL;"
    );
    let sj_res = run(sj);
    assert!(sj_res.ok, "unexpected failure: {:?}", sj_res.diagnostics);
    assert!(sj_res.columns[0].fact_never);
    assert!(!sj_res.columns[1].fact_never);

    // CTE forward reference -> DQT102; duplicate CTE -> DQT113; WITH RECURSIVE -> DQT115
    let fwd = "CREATE TABLE t (id INT); WITH a AS (SELECT id FROM b), b AS (SELECT id FROM t) SELECT id FROM a;";
    assert_eq!(run(fwd).diagnostics[0].rule_id, "DQT102");

    let dup = "CREATE TABLE t (id INT); WITH a AS (SELECT id FROM t), a AS (SELECT id FROM t) SELECT id FROM a;";
    assert_eq!(run(dup).diagnostics[0].rule_id, "DQT113");

    let rec = "CREATE TABLE t (id INT); WITH RECURSIVE a AS (SELECT id FROM t) SELECT id FROM a;";
    assert_eq!(run(rec).diagnostics[0].rule_id, "DQT115");
}

#[test]
fn c1_fail_closed_unsupported_types_statements_and_typed_timestamps() {
    for bad_type in [
        "CREATE TABLE t (x UUID); SELECT x FROM t;",
        "CREATE TABLE t (x JSONB); SELECT x FROM t;",
        "CREATE TABLE t (x INT[]); SELECT x FROM t;",
        "CREATE TABLE t (x INT(11)); SELECT x FROM t;",
        "CREATE TABLE t (x TIMESTAMP(6)); SELECT x FROM t;",
        "CREATE TABLE t (x CHAR(4)); SELECT x FROM t;",
    ] {
        let r = run(bad_type);
        assert!(!r.ok);
        assert!(!r.analysis_complete);
        assert_eq!(r.diagnostics[0].rule_id, "DQT119", "sql={bad_type}");
    }

    for bad_stmt in [
        "BEGIN; CREATE TABLE t (x INT); SELECT x FROM t;",
        "CREATE VIEW v AS SELECT 1 AS x; SELECT x FROM v;",
        "CREATE INDEX idx ON t (x); SELECT 1 AS x;",
        "CREATE TABLE t (x INT PRIMARY KEY); SELECT x FROM t;",
        "CREATE TABLE t (x INT); ALTER TABLE t ADD COLUMN a INT, DROP COLUMN x; SELECT 1 AS x;",
        "CREATE TABLE t (x INT); SELECT SUM(x) OVER (ORDER BY x ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) AS s FROM t;",
    ] {
        let r = run(bad_stmt);
        assert!(!r.ok);
        assert!(!r.analysis_complete);
        assert_eq!(r.diagnostics[0].rule_id, "DQT008", "sql={bad_stmt}");
    }

    // Typed timestamp literals: ISO T, infinity, short +HH rejected with DQT003
    for bad_ts in [
        "SELECT TIMESTAMP '2026-01-01T00:00:00' AS ts;",
        "SELECT TIMESTAMP 'infinity' AS ts;",
        "SELECT TIMESTAMPTZ '2026-01-01 00:00:00+02' AS ts;",
        "SELECT TIMESTAMP '2026-02-29 00:00:00' AS ts;",
        "SELECT TIMESTAMPTZ '2026-01-01 00:00:00' AS ts;",
        "SELECT TIMESTAMP '2026-01-01 00:00:00Z' AS ts;",
    ] {
        let r = run(bad_ts);
        assert!(!r.ok);
        assert_eq!(r.diagnostics[0].rule_id, "DQT003", "sql={bad_ts}");
    }

    // Valid leap-year & fractional seconds & bare DOUBLE alias
    let ok_ts = "CREATE TABLE t (d DOUBLE NOT NULL); SELECT d, TIMESTAMP '2024-02-29 23:59:59.123456' AS ts, TIMESTAMPTZ '2026-06-15 12:30:00+05:30' AS tz FROM t;";
    let r_ok = run(ok_ts);
    assert!(r_ok.ok, "unexpected failure: {:?}", r_ok.diagnostics);
    assert_eq!(r_ok.columns[0].ty.display_name(), "double precision");
    assert_eq!(r_ok.columns[1].ty.display_name(), "timestamp");
    assert_eq!(r_ok.columns[2].ty.display_name(), "timestamptz");
}

#[test]
fn c1_utf8_spans_eof_clamping_and_rfc3986_uris() {
    // 4-byte emoji U+1F600 occupies 4 UTF-8 bytes and 2 UTF-16 code units.
    let sql = "SELECT '\u{1F600}' AS ok, bad_col FROM t;\n";
    let res = run(sql);
    assert!(!res.ok);
    let d = &res.diagnostics[0];
    assert_eq!(d.rule_id, "DQT102");
    assert_eq!(d.span.start_line, 1);
    let slice = &sql.as_bytes()[d.span.byte_offset..d.span.byte_offset + d.span.byte_length];
    assert_eq!(slice, b"t");

    // Trailing newline EOF clamping keeps byte_offset consistent with (start_line, start_col)
    let trailing = b"SELECT 1\n";
    let li = LineIndex::new(trailing);
    let eof_span = li.resolve(trailing, RawSpan::point(trailing.len()));
    assert_eq!(eof_span.start_line, 1);
    assert_eq!(eof_span.start_col, 9);
    assert_eq!(eof_span.end_line, 1);
    assert_eq!(eof_span.end_col, 9);
    assert_eq!(eof_span.byte_offset, 8);
    assert_eq!(eof_span.byte_length, 0);

    // RFC 3986 path encoding + ':' first-segment ./ prefix + --artifact validation
    assert_eq!(
        encode_uri_path(b"dir/my file#1?a=100%<>{}[].sql"),
        "dir/my%20file%231%3Fa%3D100%25%3C%3E%7B%7D%5B%5D.sql"
    );
    assert_eq!(encode_uri_path(b"foo:bar/q.sql"), "./foo%3Abar/q.sql");
    assert_eq!(encode_uri_path(b"/foo:bar/q.sql"), "/foo%3Abar/q.sql");
    assert_eq!(
        validate_artifact_uri("dir/my%20file.sql"),
        Some("dir/my%20file.sql".to_string())
    );
    assert_eq!(validate_artifact_uri("dir/bad%2G.sql"), None);
    assert_eq!(validate_artifact_uri("dir/has space.sql"), None);
    assert_eq!(validate_artifact_uri("123:bad"), None);
    assert_eq!(
        validate_artifact_uri("file:///tmp/query.sql"),
        Some("file:///tmp/query.sql".to_string())
    );
}
