#!/usr/bin/env python3
"""Offline black-box contract harness and PostgreSQL 14+ witness oracle for v0.2."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


class V2ContractError(RuntimeError):
    """Raised on any v0.2 contract violation."""


def find_default_bin(repo_root):
    env_target = os.environ.get("CARGO_TARGET_DIR")
    candidates = []
    if env_target:
        t = Path(env_target)
        candidates.append(t / "release" / "ddl-query-typecheck")
        candidates.append(t / "debug" / "ddl-query-typecheck")
    candidates.append(repo_root / "target" / "release" / "ddl-query-typecheck")
    candidates.append(repo_root / "target" / "debug" / "ddl-query-typecheck")
    for cand in candidates:
        if cand.is_file():
            return cand
    raise V2ContractError("ddl-query-typecheck binary not found; pass --bin <path>")


def run_bin(bin_path, args, stdin_bytes, timeout_s=10.0, stdout_file=None):
    proc = subprocess.run(
        [str(bin_path), *args],
        input=stdin_bytes,
        stdout=stdout_file if stdout_file is not None else subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout_s,
        check=False,
    )
    out = b"" if stdout_file is not None else proc.stdout
    return proc.returncode, out, proc.stderr


def ensure_ascii_json(label, out_bytes, err_bytes):
    if err_bytes != b"":
        raise V2ContractError(f"{label}: expected empty stderr, got {err_bytes!r}")
    for idx, b in enumerate(out_bytes):
        if b != 0x0A and not (0x20 <= b <= 0x7E):
            raise V2ContractError(
                f"{label}: non-ASCII byte 0x{b:02x} at offset {idx} in stdout"
            )
    if not out_bytes.endswith(b"\n"):
        raise V2ContractError(f"{label}: stdout missing trailing newline")
    try:
        return json.loads(out_bytes.decode("ascii"))
    except json.JSONDecodeError as exc:
        raise V2ContractError(f"{label}: invalid JSON stdout: {exc}") from exc


def expect_columns(label, bin_path, sql_bytes, expected_cols, extra_args=()):
    rc, out, err = run_bin(bin_path, ["check", *extra_args], sql_bytes)
    payload = ensure_ascii_json(label, out, err)
    if rc != 0:
        raise V2ContractError(f"{label}: expected rc=0, got {rc}: {payload!r}")
    if payload.get("ok") is not True or payload.get("analysis_complete") is not True:
        raise V2ContractError(f"{label}: unexpected ok/analysis_complete: {payload!r}")
    if payload.get("column_kind") != "utf16CodeUnits":
        raise V2ContractError(f"{label}: missing utf16CodeUnits column_kind: {payload!r}")
    got = [(c["name"], c["type"], c["null"]) for c in payload.get("columns", [])]
    if got != expected_cols:
        raise V2ContractError(
            f"{label}: column mismatch:\n  expected: {expected_cols!r}\n  got:      {got!r}"
        )
    # Repeat determinism proof
    rc2, out2, err2 = run_bin(bin_path, ["check", *extra_args], sql_bytes)
    if rc2 != rc or out2 != out or err2 != err:
        raise V2ContractError(f"{label}: nondeterministic output across repeat runs")
    return payload


def expect_rule(label, bin_path, sql_bytes, rule_id, expect_complete=None, extra_args=()):
    rc, out, err = run_bin(bin_path, ["check", *extra_args], sql_bytes)
    payload = ensure_ascii_json(label, out, err)
    if rc != 1:
        raise V2ContractError(f"{label}: expected rc=1, got {rc}: {payload!r}")
    diags = payload.get("diagnostics", [])
    rules = [d["rule_id"] for d in diags]
    if rule_id not in rules:
        raise V2ContractError(f"{label}: expected rule {rule_id}, got {rules!r}: {payload!r}")
    if expect_complete is not None and payload.get("analysis_complete") is not expect_complete:
        raise V2ContractError(
            f"{label}: expected analysis_complete={expect_complete}, got {payload.get('analysis_complete')!r}"
        )
    for d in diags:
        sp = d["span"]
        if sp["byte_offset"] + sp["byte_length"] > len(sql_bytes):
            raise V2ContractError(f"{label}: out-of-bounds span {sp!r} for len={len(sql_bytes)}")
    return payload


# ---- Independent PostgreSQL 14+ Witness Oracle ----


def oracle_lag(rows, val_key, off_val, def_val, has_def):
    """Evaluate PostgreSQL 14+ LAG(e [, off [, def]]) over ordered rows."""
    out = []
    for idx in range(len(rows)):
        off = off_val(rows[idx]) if callable(off_val) else off_val
        if off is None:
            # PostgreSQL leadlag_common returns NULL whenever offset evaluates to NULL.
            out.append(None)
        elif off < 0:
            target = idx - off
            if 0 <= target < len(rows):
                out.append(rows[target][val_key])
            else:
                out.append(def_val if has_def else None)
        else:
            target = idx - off
            if 0 <= target < len(rows):
                out.append(rows[target][val_key])
            else:
                out.append(def_val if has_def else None)
    return out


def run_pg14_witness_oracle(bin_path):
    """Cross-check nullability and PostgreSQL 14+ return types against executable bags."""
    # World rows with deterministic ordering by id
    rows = [
        {"id": 1, "dept": "a", "off": 1, "v": 10, "pid": None},
        {"id": 2, "dept": "a", "off": None, "v": 20, "pid": 1},
        {"id": 3, "dept": "b", "off": 2, "v": 30, "pid": None},
    ]

    # 1. LAG witness cases: derive expected nullability directly from executed rows
    lag_exact = oracle_lag(rows, "v", 1, 0, True)
    lag_nullable_off = oracle_lag(rows, "v", lambda row: row["off"], 0, True)
    lag_null_lit = oracle_lag(rows, "v", None, 0, True)
    lag_promoted = oracle_lag(rows, "v", 1, 0.5, True)

    def nullability_of(vals):
        return "never" if all(x is not None for x in vals) else "maybe"

    sql_lag = (
        "CREATE TABLE t (id INT NOT NULL, off INT, v INT NOT NULL, ts TIMESTAMPTZ NOT NULL);"
        "WITH c AS (SELECT id, off, v, ts FROM t WHERE ts > TIMESTAMPTZ '2026-01-01 00:00:00Z') "
        "SELECT id, "
        "LAG(v, 1, 0) OVER (ORDER BY id) AS exact_prev, "
        "LAG(v, off, 0) OVER (ORDER BY id) AS nullable_off_prev, "
        "LAG(v, NULL, 0) OVER (ORDER BY id) AS null_lit_prev, "
        "LAG(v, 1, 0.5) OVER (ORDER BY id) AS promoted_prev "
        "FROM c;"
    ).encode("ascii")
    expect_columns(
        "oracle-lag",
        bin_path,
        sql_lag,
        [
            ("id", "int", nullability_of([row["id"] for row in rows])),
            ("exact_prev", "int", nullability_of(lag_exact)),
            ("nullable_off_prev", "int", nullability_of(lag_nullable_off)),
            ("null_lit_prev", "int", nullability_of(lag_null_lit)),
            ("promoted_prev", "numeric", nullability_of(lag_promoted)),
        ],
    )

    # 2. Window aggregate over ungrouped query (must not trigger DQT112)
    sql_win_agg = (
        "CREATE TABLE t (id INT NOT NULL, dept TEXT NOT NULL, v INT NOT NULL);"
        "SELECT id, COUNT(*) OVER () AS n, SUM(v) OVER (PARTITION BY dept) AS ds FROM t;"
    ).encode("ascii")
    expect_columns(
        "oracle-window-agg",
        bin_path,
        sql_win_agg,
        [
            ("id", "int", "never"),
            ("n", "bigint", "never"),
            ("ds", "bigint", "never"),
        ],
    )

    # 3. Self-join + WHERE narrowing witness (only a.pid narrowed, not b.pid)
    world2 = [
        {"id": 1, "grp": 1, "pid": 10},
        {"id": 2, "grp": 1, "pid": None},
    ]
    sj_world2 = [
        (a, b)
        for a in world2
        for b in world2
        if a["grp"] == b["grp"] and a["pid"] is not None
    ]
    ap_null = nullability_of([a["pid"] for a, _ in sj_world2])
    bp_null = nullability_of([b["pid"] for _, b in sj_world2])

    sql_sj = (
        "CREATE TABLE t (id INT NOT NULL, grp INT NOT NULL, pid INT);"
        "SELECT a.pid AS ap, b.pid AS bp "
        "FROM t AS a JOIN t AS b ON a.grp = b.grp "
        "WHERE a.pid IS NOT NULL;"
    ).encode("ascii")
    expect_columns(
        "oracle-self-join-where",
        bin_path,
        sql_sj,
        [("ap", "int", ap_null), ("bp", "int", bp_null)],
    )

    # 4. CTE shadowing & non-recursive self-reference
    sql_cte = (
        "CREATE TABLE t (id INT NOT NULL, v INT);"
        "WITH t AS (SELECT id, v FROM t WHERE v IS NOT NULL) "
        "SELECT id, v FROM t;"
    ).encode("ascii")
    expect_columns(
        "oracle-cte-shadow",
        bin_path,
        sql_cte,
        [("id", "int", "never"), ("v", "int", "never")],
    )

    # 5. RIGHT / FULL / CROSS JOIN nullability witness
    sql_joins = (
        "CREATE TABLE a (id INT NOT NULL, av INT NOT NULL);"
        "CREATE TABLE b (id INT NOT NULL, bv INT NOT NULL);"
        "CREATE TABLE c (id INT NOT NULL, cv INT NOT NULL);"
        "SELECT a.av AS aa, b.bv AS bb, c.cv AS cc "
        "FROM a RIGHT JOIN b ON a.id = b.id CROSS JOIN c;"
    ).encode("ascii")
    expect_columns(
        "oracle-right-cross-join",
        bin_path,
        sql_joins,
        [
            ("aa", "int", "maybe"),
            ("bb", "int", "never"),
            ("cc", "int", "never"),
        ],
    )

    sql_full = (
        "CREATE TABLE a (id INT NOT NULL, av INT NOT NULL);"
        "CREATE TABLE b (id INT NOT NULL, bv INT NOT NULL);"
        "SELECT a.av AS aa, b.bv AS bb FROM a FULL OUTER JOIN b ON a.id = b.id;"
    ).encode("ascii")
    expect_columns(
        "oracle-full-join",
        bin_path,
        sql_full,
        [("aa", "int", "maybe"), ("bb", "int", "maybe")],
    )

    # 6. PostgreSQL 14+ aggregate return types & bare literal output types
    sql_pg = (
        "CREATE TABLE m (bi BIGINT NOT NULL, num NUMERIC(8, 2) NOT NULL, fl REAL NOT NULL);"
        "SELECT SUM(bi) AS s_bi, AVG(bi) AS a_bi, AVG(fl) AS a_fl, "
        "12.34 AS lit_dec, 'abc' AS lit_str, 1e3 AS lit_sci FROM m;"
    ).encode("ascii")
    expect_columns(
        "oracle-pg14-types",
        bin_path,
        sql_pg,
        [
            ("s_bi", "numeric", "maybe"),
            ("a_bi", "numeric", "maybe"),
            ("a_fl", "double precision", "maybe"),
            ("lit_dec", "numeric", "never"),
            ("lit_str", "text", "never"),
            ("lit_sci", "numeric", "never"),
        ],
    )

    return 7


def run_check_contract(bin_path):
    cases = 0

    # Fail-closed unsupported types (DQT119) & unsupported statements (DQT008)
    expect_rule(
        "unsupported-uuid",
        bin_path,
        b"CREATE TABLE t (id UUID); SELECT id FROM t;",
        "DQT119",
        expect_complete=False,
    )
    cases += 1

    expect_rule(
        "unsupported-begin",
        bin_path,
        b"BEGIN; CREATE TABLE t (id INT); SELECT id FROM t;",
        "DQT008",
        expect_complete=False,
    )
    cases += 1

    expect_rule(
        "unsupported-create-view",
        bin_path,
        b"CREATE VIEW v AS SELECT 1 AS x; SELECT x FROM v;",
        "DQT008",
        expect_complete=False,
    )
    cases += 1

    # BigInt offset in LAG rejected (DQT109)
    expect_rule(
        "lag-bigint-offset",
        bin_path,
        b"CREATE TABLE t (id INT NOT NULL, bo BIGINT NOT NULL, v INT NOT NULL); SELECT LAG(v, bo, 0) OVER (ORDER BY id) AS p FROM t;",
        "DQT109",
        expect_complete=True,
    )
    cases += 1

    # UTF-8 comment & string literal -> pure-ASCII JSON output + exact UTF-16 cols
    utf8_sql = (
        "-- \u00e9\u2603\U0001f600\n"
        "CREATE TABLE t (id INT NOT NULL);\n"
        "SELECT '\U0001f600' AS tag, missing_col FROM t;\n"
    ).encode("utf-8")
    payload = expect_rule("utf8-span-check", bin_path, utf8_sql, "DQT104", expect_complete=True)
    sp = payload["diagnostics"][0]["span"]
    if sp["start_line"] != 3:
        raise V2ContractError(f"utf8-span-check: expected line 3, got {sp!r}")
    if utf8_sql[sp["byte_offset"] : sp["byte_offset"] + sp["byte_length"]] != b"missing_col":
        raise V2ContractError(f"utf8-span-check: byte slice mismatch: {sp!r}")
    # "SELECT '" (8) + U+1F600 (2 UTF-16 units) + "' AS tag, " (10) = 20 -> col 21
    if sp["start_col"] != 21:
        raise V2ContractError(f"utf8-span-check: expected UTF-16 col 21, got {sp['start_col']}")
    cases += 1

    # CLI validation: --max-depth, --max-bytes, --artifact, --file /dev/zero
    for lbl, bad_args in (
        ("depth-0", ["check", "--max-depth", "0"]),
        ("depth-129", ["check", "--max-depth", "129"]),
        ("bytes-0", ["check", "--max-bytes", "0"]),
        ("bytes-huge", ["check", "--max-bytes", "1048577"]),
        ("bad-artifact-space", ["check", "--artifact", "a b.sql"]),
        ("bad-artifact-pct", ["check", "--artifact", "a%2G.sql"]),
    ):
        rc, out, err = run_bin(bin_path, bad_args, b"SELECT 1 AS x;")
        if rc != 2 or out != b"" or err != b"":
            raise V2ContractError(
                f"{lbl}: expected rc=2 empty out/err, got rc={rc} out={out!r} err={err!r}"
            )
        cases += 1

    # --artifact URI preserved without double-encoding '%'
    p_uri = expect_columns(
        "artifact-uri-preserve",
        bin_path,
        b"SELECT 1 AS x;",
        [("x", "int", "never")],
        extra_args=("--artifact", "dir/my%20file.sql"),
    )
    if p_uri["artifact"] != "dir/my%20file.sql":
        raise V2ContractError(f"artifact-uri-preserve: got {p_uri['artifact']!r}")
    cases += 1

    # Bounded file read on --file /dev/zero -> DQT001
    dev_zero = Path("/dev/zero")
    if dev_zero.exists():
        rc, out, err = run_bin(
            bin_path, ["check", "--max-bytes", "64", "--file", "/dev/zero"], b""
        )
        p_zero = ensure_ascii_json("file-dev-zero", out, err)
        if rc != 1 or p_zero["diagnostics"][0]["rule_id"] != "DQT001":
            raise V2ContractError(f"file-dev-zero: unexpected rc={rc} payload={p_zero!r}")
        cases += 1

    # --file with special characters -> RFC 3986 percent-encoded URI
    with tempfile.TemporaryDirectory() as tmpdir:
        special = Path(tmpdir) / "q#1 100%.sql"
        special.write_bytes(b"SELECT 1 AS x;")
        rc, out, err = run_bin(bin_path, ["check", "--file", str(special)], b"")
        p_sp = ensure_ascii_json("file-special-uri", out, err)
        if rc != 0 or not p_sp["artifact"].endswith("/q%231%20100%25.sql"):
            raise V2ContractError(f"file-special-uri: unexpected rc={rc} artifact={p_sp.get('artifact')!r}")
        cases += 1

    # /dev/full stdout write failure in v2 check mode -> exit 2, empty stderr
    dev_full = Path("/dev/full")
    if sys.platform.startswith("linux") and not dev_full.exists():
        raise V2ContractError("/dev/full missing on Linux host")
    if dev_full.exists():
        with dev_full.open("wb") as sink:
            rc, _, err = run_bin(
                bin_path, ["check"], b"SELECT 1 AS x;", stdout_file=sink
            )
        if rc != 2 or err != b"":
            raise V2ContractError(f"dev-full-v2: expected rc=2 err=b'', got rc={rc} err={err!r}")
        cases += 1

    return cases


def run_coercion_contract(bin_path):
    cases = 0

    # Clean typed query with bigint_col = 1 and typed TIMESTAMP literal passes --strict-coercion
    clean_sql = (
        "CREATE TABLE t (id BIGINT NOT NULL DEFAULT 0, amt NUMERIC(8, 2) NOT NULL DEFAULT 12.34, "
        "ts TIMESTAMP NOT NULL, code VARCHAR(10) NOT NULL DEFAULT 'ok');"
        "SELECT id, amt FROM t WHERE id = 1 AND amt = 10 AND ts > TIMESTAMP '2026-01-01 00:00:00';"
    ).encode("ascii")
    p_clean = expect_columns(
        "coercion-clean-strict",
        bin_path,
        clean_sql,
        [("id", "bigint", "never"), ("amt", "numeric(8,2)", "never")],
        extra_args=("--strict-coercion",),
    )
    if p_clean["gate"]["strict_coercion"] is not True or p_clean["gate"]["blocking_count"] != 0:
        raise V2ContractError(f"coercion-clean-strict: bad gate {p_clean['gate']!r}")
    if p_clean["diagnostics"]:
        raise V2ContractError(f"coercion-clean-strict: unexpected diagnostics {p_clean['diagnostics']!r}")
    cases += 1

    # NUMERIC vs DOUBLE -> DQT309 (exit 0 default, exit 1 under --strict-coercion)
    lossy_sql = (
        "CREATE TABLE t (n NUMERIC NOT NULL, d DOUBLE PRECISION NOT NULL);"
        "SELECT n + d AS s FROM t;"
    ).encode("ascii")
    rc0, out0, err0 = run_bin(bin_path, ["check"], lossy_sql)
    p0 = ensure_ascii_json("coercion-dqt309-default", out0, err0)
    if rc0 != 0 or [d["rule_id"] for d in p0["diagnostics"]] != ["DQT309"]:
        raise V2ContractError(f"coercion-dqt309-default: rc={rc0} payload={p0!r}")
    p1 = expect_rule(
        "coercion-dqt309-strict",
        bin_path,
        lossy_sql,
        "DQT309",
        expect_complete=True,
        extra_args=("--strict-coercion",),
    )
    if p1["diagnostics"][0]["escalated"] is not True or p1["gate"]["blocking_count"] != 1:
        raise V2ContractError(f"coercion-dqt309-strict: bad escalation {p1!r}")
    cases += 2

    # TIMESTAMP vs TIMESTAMPTZ -> DQT310
    tz_sql = (
        "CREATE TABLE t (ts TIMESTAMP NOT NULL, tz TIMESTAMPTZ NOT NULL);"
        "SELECT ts FROM t WHERE ts = tz;"
    ).encode("ascii")
    expect_rule(
        "coercion-dqt310-strict",
        bin_path,
        tz_sql,
        "DQT310",
        expect_complete=True,
        extra_args=("--strict-coercion",),
    )
    cases += 1

    # INT DEFAULT 1.5 -> DQT309
    def_sql = b"CREATE TABLE t (a INT DEFAULT 1.5); SELECT a FROM t;"
    expect_rule(
        "coercion-default-dqt309",
        bin_path,
        def_sql,
        "DQT309",
        expect_complete=True,
        extra_args=("--strict-coercion",),
    )
    cases += 1

    # x = NULL -> DQT305
    null_cmp = b"CREATE TABLE t (x INT NOT NULL); SELECT x FROM t WHERE x = NULL;"
    expect_rule(
        "coercion-eq-null-dqt305",
        bin_path,
        null_cmp,
        "DQT305",
        expect_complete=True,
        extra_args=("--strict-coercion",),
    )
    cases += 1

    # int / int -> DQT311
    div_sql = b"CREATE TABLE t (a INT NOT NULL, b INT NOT NULL); SELECT a / b AS q FROM t;"
    expect_rule(
        "coercion-int-div-dqt311",
        bin_path,
        div_sql,
        "DQT311",
        expect_complete=True,
        extra_args=("--strict-coercion",),
    )
    cases += 1

    return cases


def run_migrate_contract(bin_path):
    cases = 0

    # 1. Safe expand with SELECT * -> exit 0 default (DQT215 warning), exit 1 under --dual-read
    expand_bundle = (
        "-- @schema app\n"
        "CREATE TABLE users (id INT NOT NULL, email TEXT NOT NULL);\n"
        "-- @migration 001_expand\n"
        "ALTER TABLE users ADD COLUMN bio TEXT;\n"
        "ALTER TABLE users ADD COLUMN rank_score INT NOT NULL DEFAULT 0;\n"
        "-- @query all_users\n"
        "SELECT * FROM users;\n"
    ).encode("ascii")
    rc, out, err = run_bin(bin_path, ["migrate"], expand_bundle)
    p = ensure_ascii_json("migrate-safe-expand", out, err)
    if rc != 0 or p["ok"] is not True or [d["rule_id"] for d in p["diagnostics"]] != ["DQT215"]:
        raise V2ContractError(f"migrate-safe-expand: rc={rc} payload={p!r}")
    cases += 1

    rc_dr, out_dr, err_dr = run_bin(bin_path, ["migrate", "--dual-read"], expand_bundle)
    p_dr = ensure_ascii_json("migrate-dual-read", out_dr, err_dr)
    if rc_dr != 1 or p_dr["ok"] is not False or p_dr["diagnostics"][0]["escalated"] is not True:
        raise V2ContractError(f"migrate-dual-read: rc={rc_dr} payload={p_dr!r}")
    cases += 1

    # 2. Lossy NUMERIC -> DOUBLE PRECISION -> blocking DQT205 (exit 1)
    lossy_bundle = (
        "-- @schema app\n"
        "CREATE TABLE ledger (amount NUMERIC(10, 2) NOT NULL);\n"
        "-- @migration 001_lossy\n"
        "ALTER TABLE ledger ALTER COLUMN amount TYPE DOUBLE PRECISION;\n"
    ).encode("ascii")
    rc_l, out_l, err_l = run_bin(bin_path, ["migrate"], lossy_bundle)
    p_l = ensure_ascii_json("migrate-lossy-dqt205", out_l, err_l)
    if rc_l != 1 or "DQT205" not in [d["rule_id"] for d in p_l["diagnostics"]]:
        raise V2ContractError(f"migrate-lossy-dqt205: rc={rc_l} payload={p_l!r}")
    cases += 1

    # 3. BEGIN; -> always-blocking DQT008 even with --fail-on none
    tx_bundle = (
        "-- @schema app\n"
        "CREATE TABLE t (id INT NOT NULL);\n"
        "-- @migration 001_tx\n"
        "BEGIN;\n"
        "ALTER TABLE t ADD COLUMN x INT;\n"
        "COMMIT;\n"
    ).encode("ascii")
    rc_t, out_t, err_t = run_bin(bin_path, ["migrate", "--fail-on", "none"], tx_bundle)
    p_t = ensure_ascii_json("migrate-tx-dqt008", out_t, err_t)
    if rc_t != 1 or p_t["analysis_complete"] is not False or p_t["diagnostics"][0]["rule_id"] != "DQT008":
        raise V2ContractError(f"migrate-tx-dqt008: rc={rc_t} payload={p_t!r}")
    cases += 1

    # 4. Malformed bundle -> DQT009
    rc_m, out_m, err_m = run_bin(bin_path, ["migrate"], b"CREATE TABLE t (id INT);")
    p_m = ensure_ascii_json("migrate-malformed-dqt009", out_m, err_m)
    if rc_m != 1 or p_m["diagnostics"][0]["rule_id"] != "DQT009":
        raise V2ContractError(f"migrate-malformed-dqt009: rc={rc_m} payload={p_m!r}")
    cases += 1

    # 5. --strict-coercion + --fail-on none AND --dual-read + --fail-on none -> exit 2
    for lbl, bad_flags in (
        ("migrate-strict-none", ["migrate", "--strict-coercion", "--fail-on", "none"]),
        ("migrate-dual-read-none", ["migrate", "--dual-read", "--fail-on", "none"]),
    ):
        rc_bad, out_bad, err_bad = run_bin(bin_path, bad_flags, expand_bundle)
        if rc_bad != 2 or out_bad != b"" or err_bad != b"":
            raise V2ContractError(f"{lbl}: expected rc=2, got {rc_bad}")
        cases += 1

    # 5b. Parse-failing queries (WITH RECURSIVE, 3-arg NULLIF, COALESCE OVER) MUST emit incomplete DQT200
    # AND still report DDL hazards (DQT202, DQT205) even under --fail-on none!
    for lbl, bad_q in (
        ("migrate-parse-err-recursive", "WITH RECURSIVE r AS (SELECT id FROM t) SELECT id FROM r;"),
        ("migrate-parse-err-nullif", "SELECT NULLIF(id, 1, 2) AS x FROM t;"),
        ("migrate-parse-err-coalesce-over", "SELECT COALESCE(id) OVER () AS x FROM t;"),
    ):
        b_parse = (
            "-- @schema app\n"
            "CREATE TABLE t (id INT NOT NULL, v INT NOT NULL);\n"
            "CREATE TABLE u (id INT NOT NULL);\n"
            "-- @migration m_hazards\n"
            "DROP TABLE u;\n"
            "ALTER TABLE t ALTER COLUMN v TYPE REAL;\n"
            "-- @query q_ok\n"
            "SELECT id FROM t;\n"
            "-- @query q_bad\n"
            f"{bad_q}\n"
        ).encode("ascii")
        rc_p, out_p, err_p = run_bin(bin_path, ["migrate", "--fail-on", "none"], b_parse)
        p_p = ensure_ascii_json(lbl, out_p, err_p)
        rules_p = {d["rule_id"] for d in p_p["diagnostics"]}
        if (
            rc_p != 1
            or p_p["analysis_complete"] is not False
            or not {"DQT200", "DQT202", "DQT205"}.issubset(rules_p)
        ):
            raise V2ContractError(
                f"{lbl}: expected rc=1 incomplete + DQT200/DQT202/DQT205, got rc={rc_p} rules={rules_p!r}"
            )
        cases += 1

    # 6. Multi-file directory natural sorting + symlink rejection + --artifact conflict
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        sp = root / "schema.sql"
        mdir = root / "migs"
        qp = root / "queries.sql"
        mdir.mkdir()
        sp.write_text("CREATE TABLE t (id INT NOT NULL);\n", encoding="ascii")
        (mdir / "10_second.sql").write_text("ALTER TABLE t ADD COLUMN b INT;\n", encoding="ascii")
        (mdir / "2_first.sql").write_text("ALTER TABLE t ADD COLUMN a INT;\n", encoding="ascii")
        qp.write_text("SELECT id FROM t;\n", encoding="ascii")

        rc_mf, out_mf, err_mf = run_bin(
            bin_path,
            ["migrate", "--schema", str(sp), "--migrations", str(mdir), "--queries", str(qp)],
            b"",
        )
        p_mf = ensure_ascii_json("migrate-multifile", out_mf, err_mf)
        steps = [s["step_id"] for s in p_mf["steps"]]
        if rc_mf != 0 or steps != ["2_first", "10_second"]:
            raise V2ContractError(f"migrate-multifile: rc={rc_mf} steps={steps!r} payload={p_mf!r}")
        cases += 1

        # Single-file --migrations with -- @migration directives & --queries semicolon q001/q002 IDs
        mig_single = root / "steps_bundle.sql"
        mig_single.write_text(
            "-- @migration first_step\nALTER TABLE t ADD COLUMN c_a INT;\n"
            "-- @migration second_step\nALTER TABLE t ADD COLUMN c_b TEXT;\n",
            encoding="ascii",
        )
        q_multi = root / "semi_queries.sql"
        q_multi.write_text("SELECT id FROM t;\nSELECT id AS k FROM t;\n", encoding="ascii")
        rc_sf, out_sf, err_sf = run_bin(
            bin_path,
            [
                "migrate",
                "--schema",
                str(sp),
                "--migrations",
                str(mig_single),
                "--queries",
                str(q_multi),
            ],
            b"",
        )
        p_sf = ensure_ascii_json("migrate-single-file-delims", out_sf, err_sf)
        sf_steps = [s["step_id"] for s in p_sf["steps"]]
        sf_queries = [q["query_id"] for q in p_sf["queries"]]
        if rc_sf != 0 or sf_steps != ["first_step", "second_step"] or sf_queries != ["q001", "q002"]:
            raise V2ContractError(
                f"migrate-single-file-delims: rc={rc_sf} steps={sf_steps!r} queries={sf_queries!r}"
            )
        cases += 1

        # --artifact conflict with multi-file -> exit 2
        rc_cf, out_cf, err_cf = run_bin(
            bin_path,
            [
                "migrate",
                "--schema",
                str(sp),
                "--migrations",
                str(mdir),
                "--artifact",
                "bundle.sql",
            ],
            b"",
        )
        if rc_cf != 2 or out_cf != b"" or err_cf != b"":
            raise V2ContractError(f"migrate-artifact-conflict: expected rc=2, got {rc_cf}")
        cases += 1

        # Symlink inside --migrations dir -> exit 2
        sym = mdir / "3_link.sql"
        sym.symlink_to(mdir / "2_first.sql")
        rc_sy, out_sy, err_sy = run_bin(
            bin_path,
            ["migrate", "--schema", str(sp), "--migrations", str(mdir)],
            b"",
        )
        if rc_sy != 2 or out_sy != b"" or err_sy != b"":
            raise V2ContractError(f"migrate-symlink-reject: expected rc=2, got {rc_sy}")
        cases += 1

    return cases


def validate_sarif_structure(label, sarif, source_bytes=None):
    if sarif.get("version") != "2.1.0":
        raise V2ContractError(f"{label}: expected SARIF version 2.1.0, got {sarif.get('version')!r}")
    if "$schema" not in sarif:
        raise V2ContractError(f"{label}: missing $schema")
    runs = sarif.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        raise V2ContractError(f"{label}: expected 1 run, got {runs!r}")
    run = runs[0]
    if run.get("columnKind") != "utf16CodeUnits":
        raise V2ContractError(f"{label}: expected columnKind=utf16CodeUnits, got {run.get('columnKind')!r}")
    driver = run["tool"]["driver"]
    rules = driver["rules"]
    rule_ids = [r["id"] for r in rules]
    if rule_ids != sorted(rule_ids) or len(rule_ids) != len(set(rule_ids)):
        raise V2ContractError(f"{label}: driver.rules not strictly sorted unique: {rule_ids!r}")
    for res in run["results"]:
        rid = res["ruleId"]
        ridx = res["ruleIndex"]
        if not (0 <= ridx < len(rules)) or rules[ridx]["id"] != rid:
            raise V2ContractError(f"{label}: ruleIndex bijection broken: {res!r}")
        fp = res.get("partialFingerprints", {}).get("ddlQueryTypecheck/v1", "")
        if len(fp) != 17 or not fp.startswith("h"):
            raise V2ContractError(f"{label}: bad partialFingerprint {fp!r}")
        reg = res["locations"][0]["physicalLocation"]["region"]
        for req_k in ("startLine", "startColumn", "endLine", "endColumn", "byteOffset", "byteLength"):
            if req_k not in reg:
                raise V2ContractError(f"{label}: missing region key {req_k} in {reg!r}")
        if reg["byteLength"] == 0:
            if reg["endLine"] != reg["startLine"] or reg["endColumn"] != reg["startColumn"]:
                raise V2ContractError(f"{label}: zero-length region must have end==start: {reg!r}")
        if source_bytes is not None:
            if reg["byteOffset"] + reg["byteLength"] > len(source_bytes):
                raise V2ContractError(f"{label}: region out of bounds for len={len(source_bytes)}: {reg!r}")
    return run


def run_sarif_contract(bin_path):
    cases = 0

    # 1. Multibyte UTF-8 (2/3/4-byte emoji) check SARIF + exact byte slice + UTF-16 col + determinism
    utf8_sql = (
        "-- \u00e9\u2603\U0001f600\n"
        "CREATE TABLE t (id INT NOT NULL);\n"
        "SELECT '\U0001f600' AS tag, missing_col FROM t;\n"
    ).encode("utf-8")
    rc, out, err = run_bin(bin_path, ["check", "--format", "sarif"], utf8_sql)
    sarif = ensure_ascii_json("sarif-utf8-check", out, err)
    if rc != 1:
        raise V2ContractError(f"sarif-utf8-check: expected rc=1, got {rc}")
    run = validate_sarif_structure("sarif-utf8-check", sarif, utf8_sql)
    reg = run["results"][0]["locations"][0]["physicalLocation"]["region"]
    if reg["startLine"] != 3 or reg["startColumn"] != 21:
        raise V2ContractError(f"sarif-utf8-check: unexpected region {reg!r}")
    if utf8_sql[reg["byteOffset"] : reg["byteOffset"] + reg["byteLength"]] != b"missing_col":
        raise V2ContractError(f"sarif-utf8-check: byte slice mismatch {reg!r}")
    rc2, out2, err2 = run_bin(bin_path, ["check", "--format", "sarif"], utf8_sql)
    if (rc2, out2, err2) != (rc, out, err):
        raise V2ContractError("sarif-utf8-check: nondeterministic SARIF output")
    cases += 1

    # 2. Zero-length EOF insertion point after trailing '\n' + --fail-on none STILL exits 1 on incomplete DQT006
    eof_sql = b"SELECT 1\n"
    rc_e, out_e, err_e = run_bin(
        bin_path, ["check", "--format", "sarif", "--fail-on", "none"], eof_sql
    )
    sarif_e = ensure_ascii_json("sarif-eof-incomplete", out_e, err_e)
    if rc_e != 1:
        raise V2ContractError(f"sarif-eof-incomplete: expected rc=1, got {rc_e}")
    run_e = validate_sarif_structure("sarif-eof-incomplete", sarif_e, eof_sql)
    inv_e = run_e["invocations"][0]
    if inv_e["executionSuccessful"] is not False or inv_e["exitCode"] != 1:
        raise V2ContractError(f"sarif-eof-incomplete: bad invocation {inv_e!r}")
    if not inv_e["toolExecutionNotifications"]:
        raise V2ContractError("sarif-eof-incomplete: expected toolExecutionNotifications")
    reg_e = run_e["results"][0]["locations"][0]["physicalLocation"]["region"]
    if (reg_e["startLine"], reg_e["startColumn"], reg_e["endLine"], reg_e["endColumn"], reg_e["byteOffset"], reg_e["byteLength"]) != (1, 9, 1, 9, 8, 0):
        raise V2ContractError(f"sarif-eof-incomplete: bad clamped EOF region {reg_e!r}")
    cases += 1

    # 3. --fail-on none STILL exits 1 on DQT008, DQT119, DQT009, DQT200
    for lbl, subcmd, payload, expected_rule in (
        ("failon-none-dqt008", "check", b"BEGIN; SELECT 1 AS x;", "DQT008"),
        ("failon-none-dqt119", "check", b"CREATE TABLE t (u UUID); SELECT u FROM t;", "DQT119"),
        ("failon-none-dqt009", "migrate", b"CREATE TABLE t (id INT);", "DQT009"),
        (
            "failon-none-dqt200",
            "migrate",
            b"-- @schema s\nCREATE TABLE t (id INT);\n-- @query q1\nSELECT missing FROM t;\n",
            "DQT200",
        ),
    ):
        rc_i, out_i, err_i = run_bin(
            bin_path, [subcmd, "--format", "sarif", "--fail-on", "none"], payload
        )
        s_i = ensure_ascii_json(lbl, out_i, err_i)
        run_i = validate_sarif_structure(lbl, s_i, payload)
        if rc_i != 1 or run_i["invocations"][0]["executionSuccessful"] is not False:
            raise V2ContractError(f"{lbl}: incomplete error must always fail: rc={rc_i} inv={run_i['invocations'][0]!r}")
        if run_i["results"][0]["ruleId"] != expected_rule:
            raise V2ContractError(f"{lbl}: expected {expected_rule}, got {run_i['results'][0]['ruleId']!r}")
        cases += 1

    # 4. --strict-coercion + --fail-on none -> exit 2 on check
    rc_x, out_x, err_x = run_bin(
        bin_path, ["check", "--strict-coercion", "--fail-on", "none"], b"SELECT 1 AS x;"
    )
    if rc_x != 2 or out_x != b"" or err_x != b"":
        raise V2ContractError(f"check-strict-none: expected rc=2, got {rc_x}")
    cases += 1

    # 5. RFC 3986 URI encoding in SARIF artifactLocation.uri + --artifact preserved without double-encoding
    with tempfile.TemporaryDirectory() as tmpdir:
        weird = Path(tmpdir) / "my file#1?a=100%.sql"
        weird.write_bytes(b"CREATE TABLE t (a INT NOT NULL, b INT NOT NULL); SELECT a / b AS q FROM t;")
        rc_u, out_u, err_u = run_bin(
            bin_path, ["check", "--format", "sarif", "--strict-coercion", "--file", str(weird)], b""
        )
        s_u = ensure_ascii_json("sarif-uri-encode", out_u, err_u)
        if rc_u != 1:
            raise V2ContractError(f"sarif-uri-encode: expected rc=1 under strict-coercion, got {rc_u}")
        run_u = validate_sarif_structure("sarif-uri-encode", s_u)
        uri = run_u["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        if not uri.endswith("/my%20file%231%3Fa%3D100%25.sql"):
            raise V2ContractError(f"sarif-uri-encode: bad URI {uri!r}")
        if run_u["results"][0]["level"] != "error":
            raise V2ContractError(f"sarif-uri-encode: escalated warning must emit level=error")
        if run_u["tool"]["driver"]["rules"][0]["defaultConfiguration"]["level"] != "warning":
            raise V2ContractError("sarif-uri-encode: driver rule defaultConfiguration must stay warning")
        cases += 1

    # 6. Migrate SARIF mode
    mig_bundle = (
        "-- @schema app\n"
        "CREATE TABLE t (id INT NOT NULL, v NUMERIC(10, 2) NOT NULL);\n"
        "-- @migration 001_lossy\n"
        "ALTER TABLE t ALTER COLUMN v TYPE DOUBLE PRECISION;\n"
        "-- @query q1\n"
        "SELECT id, v FROM t;\n"
    ).encode("ascii")
    rc_ms, out_ms, err_ms = run_bin(bin_path, ["migrate", "--format", "sarif"], mig_bundle)
    s_ms = ensure_ascii_json("sarif-migrate", out_ms, err_ms)
    if rc_ms != 1:
        raise V2ContractError(f"sarif-migrate: expected rc=1, got {rc_ms}")
    validate_sarif_structure("sarif-migrate", s_ms, mig_bundle)
    cases += 1

    # 6b. Migrate SARIF --fail-on none with WITH RECURSIVE query -> executionSuccessful=false + DQT200/202/205
    rec_bundle = (
        "-- @schema app\n"
        "CREATE TABLE t (id INT NOT NULL, v INT NOT NULL);\n"
        "CREATE TABLE u (id INT NOT NULL);\n"
        "-- @migration m_haz\n"
        "DROP TABLE u;\n"
        "ALTER TABLE t ALTER COLUMN v TYPE REAL;\n"
        "-- @query q_rec\n"
        "WITH RECURSIVE r AS (SELECT id FROM t) SELECT id FROM r;\n"
    ).encode("ascii")
    rc_rm, out_rm, err_rm = run_bin(
        bin_path, ["migrate", "--format", "sarif", "--fail-on", "none"], rec_bundle
    )
    s_rm = ensure_ascii_json("sarif-migrate-parse-err-none", out_rm, err_rm)
    run_rm = validate_sarif_structure("sarif-migrate-parse-err-none", s_rm, rec_bundle)
    rm_rules = {r["ruleId"] for r in run_rm["results"]}
    if (
        rc_rm != 1
        or run_rm["invocations"][0]["executionSuccessful"] is not False
        or not {"DQT200", "DQT202", "DQT205"}.issubset(rm_rules)
    ):
        raise V2ContractError(
            f"sarif-migrate-parse-err-none: rc={rc_rm} inv={run_rm['invocations'][0]!r} rules={rm_rules!r}"
        )
    cases += 1

    # 7. /dev/full exit 2 in SARIF mode
    dev_full = Path("/dev/full")
    if sys.platform.startswith("linux") and not dev_full.exists():
        raise V2ContractError("/dev/full missing on Linux host")
    if dev_full.exists():
        with dev_full.open("wb") as sink:
            rc_df, _, err_df = run_bin(
                bin_path, ["check", "--format", "sarif"], b"SELECT 1 AS x;", stdout_file=sink
            )
        if rc_df != 2 or err_df != b"":
            raise V2ContractError(f"sarif-dev-full: expected rc=2 err=b'', got rc={rc_df} err={err_df!r}")
        cases += 1

    return cases


def main(argv):
    parser = argparse.ArgumentParser(
        description="Offline v0.2 black-box contract and witness oracle suite."
    )
    parser.add_argument("--bin", dest="bin_path", default=None, help="Path to binary")
    parser.add_argument(
        "--coercion",
        action="store_true",
        help="Run coercion diagnostics suite only",
    )
    parser.add_argument(
        "--migrate",
        action="store_true",
        help="Run migration analyzer suite only",
    )
    parser.add_argument(
        "--sarif",
        action="store_true",
        help="Run SARIF 2.1.0 suite only",
    )
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parent.parent
    bin_path = Path(args.bin_path).resolve() if args.bin_path else find_default_bin(repo_root)
    if not bin_path.is_file():
        print(f"FAIL binary not found: {bin_path}", file=sys.stderr)
        return 1

    try:
        if args.coercion:
            coercion_count = run_coercion_contract(bin_path)
            print(f"PASS ddl-query-typecheck v2 coercion cases={coercion_count}")
            return 0
        if args.migrate:
            migrate_count = run_migrate_contract(bin_path)
            print(f"PASS ddl-query-typecheck v2 migrate cases={migrate_count}")
            return 0
        if args.sarif:
            sarif_count = run_sarif_contract(bin_path)
            print(f"PASS ddl-query-typecheck v2 sarif cases={sarif_count}")
            return 0
        oracle_count = run_pg14_witness_oracle(bin_path)
        check_count = run_check_contract(bin_path)
        coercion_count = run_coercion_contract(bin_path)
        migrate_count = run_migrate_contract(bin_path)
        sarif_count = run_sarif_contract(bin_path)
    except V2ContractError as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1

    print(
        f"PASS ddl-query-typecheck v2 contract oracle={oracle_count} "
        f"check_cases={check_count} coercion_cases={coercion_count} "
        f"migrate_cases={migrate_count} sarif_cases={sarif_count}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
