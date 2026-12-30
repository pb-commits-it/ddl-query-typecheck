#!/usr/bin/env python3
"""Offline black-box contract harness for ddl-query-typecheck."""

import argparse
from collections import Counter
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

EXPECTED_FIXTURES_SHA256 = (
    "3cadfdd10008f8d45723beb33709800a2dcc179a065653500497f37142156a3b"
)
JOIN_CASES = ("inner", "left", "fallback", "self", "inner-untested", "inner-self")
EXPECTED_WORLDS = ("mixed", "covered", "absent", "keyed")
EXPECTED_BAG_STATS = {
    ("mixed", "inner"): (2, 0),
    ("mixed", "left"): (3, 4),
    ("mixed", "fallback"): (3, 1),
    ("mixed", "self"): (5, 3),
    ("covered", "left"): (3, 0),
    ("absent", "inner"): (0, 0),
    ("absent", "left"): (2, 7),
    ("keyed", "inner-untested"): (1, 2),
    ("keyed", "inner-self"): (1, 1),
}
INNER_FIRST_KEY_SQL = "SELECT c.pid AS k FROM child AS c INNER JOIN parent AS p ON c.pid = p.id;"
INNER_FIRST_KEY_EXPECT = {
    "columns": [
        {
            "name": "k",
            "type": "int",
            "null": "never",
            "source": ["ref", "c", "child", "pid", "optional"],
        }
    ]
}


class ContractError(Exception):
    pass


def compact_json_bytes(obj):
    return (json.dumps(obj, separators=(",", ":"), ensure_ascii=True) + "\n").encode(
        "ascii"
    )


def reject_duplicate_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ContractError(f"duplicate JSON key in fixtures: {k!r}")
        out[k] = v
    return out


def load_fixtures():
    fixtures_path = Path(__file__).resolve().parent / "fixtures.json"
    raw = fixtures_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != EXPECTED_FIXTURES_SHA256:
        raise ContractError(
            f"fixtures.json SHA-256 mismatch: expected {EXPECTED_FIXTURES_SHA256}, got {digest}"
        )
    data = json.loads(raw.decode("ascii"), object_pairs_hook=reject_duplicate_keys)
    cases = data.get("cases", [])
    worlds = data.get("worlds", [])
    if len(cases) != 35:
        raise ContractError(f"expected 35 frozen cases, got {len(cases)}")
    success_count = sum(1 for c in cases if "columns" in c["expect"])
    error_count = sum(1 for c in cases if "error" in c["expect"])
    if success_count != 7 or error_count != 28:
        raise ContractError(
            f"expected 7 successes and 28 diagnostics, got {success_count}/{error_count}"
        )
    world_ids = tuple(w["id"] for w in worlds)
    if world_ids != EXPECTED_WORLDS:
        raise ContractError(
            f"expected worlds {EXPECTED_WORLDS}, got {world_ids}"
        )
    return data


def resolve_bin_path(cli_bin):
    if cli_bin is not None:
        p = Path(cli_bin)
        if not p.is_file():
            raise ContractError(f"binary not found: {p}")
        return p
    candidates = []
    cargo_target = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target:
        t = Path(cargo_target)
        candidates.append(t / "release" / "ddl-query-typecheck")
        candidates.append(t / "debug" / "ddl-query-typecheck")
    repo_root = Path(__file__).resolve().parent.parent
    candidates.append(repo_root / "target" / "release" / "ddl-query-typecheck")
    candidates.append(repo_root / "target" / "debug" / "ddl-query-typecheck")
    for p in candidates:
        if p.is_file():
            return p
    raise ContractError(
        "could not locate ddl-query-typecheck binary; pass --bin or set CARGO_TARGET_DIR"
    )


def run_bin(bin_path, stdin_bytes, timeout_s, extra_args=(), stdout_file=None):
    argv = [os.fsencode(str(bin_path))]
    for arg in extra_args:
        argv.append(arg if isinstance(arg, bytes) else os.fsencode(arg))
    try:
        proc = subprocess.run(
            argv,
            input=stdin_bytes,
            stdout=stdout_file if stdout_file is not None else subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ContractError(f"binary timed out after {timeout_s}s") from exc
    return proc.returncode, proc.stdout, proc.stderr


def assert_case_result(label, bin_path, stdin_bytes, expected_rc, expected_stdout, timeout_s, repeat=1):
    first_stdout = None
    for idx in range(1, repeat + 1):
        rc, stdout, stderr = run_bin(bin_path, stdin_bytes, timeout_s)
        if rc != expected_rc or stderr != b"" or stdout != expected_stdout:
            raise ContractError(
                f"FAIL {label} (repeat {idx}/{repeat}): "
                f"expected rc={expected_rc} stdout={expected_stdout!r} stderr=b''; "
                f"actual rc={rc} stdout={stdout!r} stderr={stderr!r}"
            )
        if first_stdout is None:
            first_stdout = stdout
        elif stdout != first_stdout:
            raise ContractError(
                f"FAIL {label}: repeat {idx} output differed from repeat 1"
            )
    return first_stdout


def sql_eq(a, b):
    return (a is not None) and (b is not None) and (a == b)


def sql_coalesce(a, b):
    return a if a is not None else b


def eval_world_query(case_id, parent, child):
    rows = []
    if case_id == "inner":
        for p in parent:
            for c in child:
                if sql_eq(p[0], c[1]):
                    rows.append([
                        p[0],
                        c[0],
                        c[1],
                        c[2],
                        sql_coalesce(c[2], "none"),
                        sql_coalesce(c[2], p[1]),
                    ])
    elif case_id == "left":
        for p in parent:
            matches = [c for c in child if sql_eq(p[0], c[1])]
            if matches:
                for c in matches:
                    rows.append([
                        p[0],
                        c[0],
                        c[1],
                        c[2],
                        sql_coalesce(c[2], "none"),
                        sql_coalesce(c[2], p[1]),
                    ])
            else:
                rows.append([
                    p[0],
                    None,
                    None,
                    None,
                    sql_coalesce(None, "none"),
                    sql_coalesce(None, p[1]),
                ])
    elif case_id == "fallback":
        for p in parent:
            matches = [c for c in child if sql_eq(c[1], p[0])]
            if matches:
                for c in matches:
                    rows.append([
                        sql_coalesce(c[0], p[0]),
                        sql_coalesce(c[0], 0),
                        p[1],
                    ])
            else:
                rows.append([
                    sql_coalesce(None, p[0]),
                    sql_coalesce(None, 0),
                    p[1],
                ])
    elif case_id == "self":
        for a in child:
            matches = [b for b in child if sql_eq(b[1], a[1])]
            if matches:
                for b in matches:
                    rows.append([a[0], b[0], a[1], b[1]])
            else:
                rows.append([a[0], None, a[1], None])
    elif case_id == "inner-untested":
        for p in parent:
            for c in child:
                if sql_eq(p[0], c[0]):
                    rows.append([p[1], c[1]])
    elif case_id == "inner-self":
        for a in child:
            for b in child:
                if sql_eq(a[0], b[1]):
                    rows.append([a[1], b[1]])
    elif case_id == "inner-first-key":
        for c in child:
            for p in parent:
                if sql_eq(c[1], p[0]):
                    rows.append([c[1]])
    else:
        raise ContractError(f"unknown oracle query: {case_id}")
    return rows


def check_oracle(case_id, columns, worlds):
    """Deterministic file-order scan over worlds and rows."""
    witnessed = [False] * len(columns)
    for world in worlds:
        bags = world["bags"]
        if case_id not in bags:
            continue
        for row_idx, row in enumerate(bags[case_id], 1):
            if len(row) != len(columns):
                return (
                    "width_mismatch",
                    world["id"],
                    row_idx,
                    len(columns),
                    len(row),
                )
            for col_idx, (col_spec, val) in enumerate(zip(columns, row), 1):
                if val is None:
                    if col_spec["null"] == "never":
                        return (
                            "null_under_never",
                            world["id"],
                            row_idx,
                            col_idx,
                            col_spec["name"],
                        )
                    witnessed[col_idx - 1] = True
    for col_idx, col_spec in enumerate(columns, 1):
        if col_spec["null"] == "maybe" and not witnessed[col_idx - 1]:
            return ("unwitnessed_maybe", col_spec["name"], col_idx)
    return ("ok",)


def run_frozen_cases(bin_path, data, case_ids, repeat, timeout_s):
    prefixes = data["prefixes"]
    by_id = {c["id"]: c for c in data["cases"]}
    for cid in case_ids:
        if cid not in by_id:
            raise ContractError(f"unknown fixture case id: {cid!r}")
        case = by_id[cid]
        stdin_bytes = (prefixes[case["prefix"]] + case["sql"]).encode("ascii")
        expected_bytes = compact_json_bytes(case["expect"])
        expected_rc = 0 if "columns" in case["expect"] else 1
        assert_case_result(
            f"case={cid}",
            bin_path,
            stdin_bytes,
            expected_rc,
            expected_bytes,
            timeout_s,
            repeat=repeat,
        )
    print(f"OK cases={len(case_ids)} repeat={repeat}")


def run_witness_checks(bin_path, data, timeout_s):
    prefixes = data["prefixes"]
    worlds = data["worlds"]
    by_id = {c["id"]: c for c in data["cases"]}

    # 1. Independently evaluate every frozen bag and verify multiset & stats.
    bag_count = 0
    for world in worlds:
        wid = world["id"]
        parent = world["parent"]
        child = world["child"]
        for cid, frozen_bag in world["bags"].items():
            computed = eval_world_query(cid, parent, child)
            if Counter(tuple(r) for r in computed) != Counter(
                tuple(r) for r in frozen_bag
            ):
                raise ContractError(
                    f"frozen bag mismatch for {wid}/{cid}: computed={computed!r} frozen={frozen_bag!r}"
                )
            null_cells = sum(1 for r in frozen_bag for cell in r if cell is None)
            expected_stats = EXPECTED_BAG_STATS.get((wid, cid))
            if expected_stats != (len(frozen_bag), null_cells):
                raise ContractError(
                    f"bag stats mismatch for {wid}/{cid}: expected {expected_stats}, "
                    f"got {(len(frozen_bag), null_cells)}"
                )
            bag_count += 1

    # 2. Query the actual binary for all 6 join cases and run the oracle.
    binary_outputs = {}
    for cid in JOIN_CASES:
        case = by_id[cid]
        stdin_bytes = (prefixes[case["prefix"]] + case["sql"]).encode("ascii")
        expected_bytes = compact_json_bytes(case["expect"])
        raw = assert_case_result(
            f"witness-bin={cid}", bin_path, stdin_bytes, 0, expected_bytes, timeout_s
        )
        cols = json.loads(raw.decode("ascii"))["columns"]
        binary_outputs[cid] = cols
        res = check_oracle(cid, cols, worlds)
        if res != ("ok",):
            raise ContractError(f"oracle failed on {cid}: {res!r}")

    # 3. Verify fold with legal row (1, NULL).
    fold_case = by_id["fold"]
    fold_raw = assert_case_result(
        "witness-bin=fold",
        bin_path,
        (prefixes[fold_case["prefix"]] + fold_case["sql"]).encode("ascii"),
        0,
        compact_json_bytes(fold_case["expect"]),
        timeout_s,
    )
    fold_cols = json.loads(fold_raw.decode("ascii"))["columns"]
    fold_res = check_oracle(
        "fold", fold_cols, [{"id": "fold-legal", "bags": {"fold": [[1, None]]}}]
    )
    if fold_res != ("ok",):
        raise ContractError(f"oracle failed on fold legal row: {fold_res!r}")

    # 4. Negative control 1: change ONLY `raw` to `never` in a copy of `left`.
    left_cols = binary_outputs["left"]
    neg1 = copy.deepcopy(left_cols)
    if neg1[3]["name"] != "raw" or neg1[3]["null"] != "maybe":
        raise ContractError(f"unexpected col 4 in left: {neg1[3]!r}")
    neg1[3]["null"] = "never"
    neg1_res = check_oracle("left", neg1, worlds)
    if neg1_res != ("null_under_never", "mixed", 3, 4, "raw"):
        raise ContractError(
            f"negative control 1 (raw->never) gave unexpected result: {neg1_res!r}"
        )

    # 5. Negative control 2: change ONLY `shown` to `maybe` in a copy of `left`.
    neg2 = copy.deepcopy(left_cols)
    if neg2[4]["name"] != "shown" or neg2[4]["null"] != "never":
        raise ContractError(f"unexpected col 5 in left: {neg2[4]!r}")
    neg2[4]["null"] = "maybe"
    neg2_res = check_oracle("left", neg2, worlds)
    if neg2_res != ("unwitnessed_maybe", "shown", 5):
        raise ContractError(
            f"negative control 2 (shown->maybe) gave unexpected result: {neg2_res!r}"
        )

    # 6. Original unmodified `left` columns must still pass.
    if check_oracle("left", left_cols, worlds) != ("ok",):
        raise ContractError("restored left columns failed oracle")

    # 7. INNER join optional first ON-key check against `keyed` world.
    inner_first_key_raw = assert_case_result(
        "witness-inner-first-key",
        bin_path,
        (prefixes["pc"] + INNER_FIRST_KEY_SQL).encode("ascii"),
        0,
        compact_json_bytes(INNER_FIRST_KEY_EXPECT),
        timeout_s,
    )
    inner_first_key_cols = json.loads(inner_first_key_raw.decode("ascii"))["columns"]
    keyed_world = next(w for w in worlds if w["id"] == "keyed")
    inner_first_key_bag = eval_world_query(
        "inner-first-key", keyed_world["parent"], keyed_world["child"]
    )
    if inner_first_key_bag != [[9]]:
        raise ContractError(
            f"unexpected inner-first-key keyed bag: {inner_first_key_bag!r}"
        )
    inner_first_key_res = check_oracle(
        "inner-first-key",
        inner_first_key_cols,
        [{"id": "keyed", "bags": {"inner-first-key": inner_first_key_bag}}],
    )
    if inner_first_key_res != ("ok",):
        raise ContractError(f"oracle failed on inner-first-key: {inner_first_key_res!r}")

    print(
        f"OK witness worlds={len(worlds)} bags={bag_count} "
        f"join_queries={len(JOIN_CASES)} neg_controls=2 inner_first_key=1"
    )


def run_boundary_checks(bin_path, data, timeout_s):
    prefixes = data["prefixes"]
    pc = prefixes["pc"]
    by_id = {c["id"]: c for c in data["cases"]}
    fold_sql = by_id["fold"]["sql"]
    fold_expect = compact_json_bytes(by_id["fold"]["expect"])
    fallback_sql = pc + by_id["fallback"]["sql"]
    fallback_expect = compact_json_bytes(by_id["fallback"]["expect"])

    checks = 0

    # 1. Input size boundaries (16384 ok, 16385 -> input_limit at 16384 even with '!' at byte 0).
    pad_16384 = fold_sql.encode("ascii").ljust(16384, b" ")
    if len(pad_16384) != 16384:
        raise ContractError(f"internal boundary setup error: len={len(pad_16384)}")
    assert_case_result("boundary=pad-16384", bin_path, pad_16384, 0, fold_expect, timeout_s)
    checks += 1

    pad_16385 = pad_16384 + b" "
    if len(pad_16385) != 16385:
        raise ContractError(f"internal boundary setup error: len={len(pad_16385)}")
    assert_case_result(
        "boundary=pad-16385",
        bin_path,
        pad_16385,
        1,
        compact_json_bytes({"error": "input_limit", "at": 16384}),
        timeout_s,
    )
    checks += 1

    pad_16385_bang = b"!" + pad_16385[1:]
    if len(pad_16385_bang) != 16385:
        raise ContractError(f"internal boundary setup error: len={len(pad_16385_bang)}")
    assert_case_result(
        "boundary=pad-16385-bang0",
        bin_path,
        pad_16385_bang,
        1,
        compact_json_bytes({"error": "input_limit", "at": 16384}),
        timeout_s,
    )
    checks += 1

    # 2. Empty stdin -> syntax at 0.
    assert_case_result(
        "boundary=empty-stdin",
        bin_path,
        b"",
        1,
        compact_json_bytes({"error": "syntax", "at": 0}),
        timeout_s,
    )
    checks += 1

    # 3. Extra CLI arg and non-UTF-8 CLI arg -> exit 2, empty stdout & stderr.
    for lbl, extra in (
        ("extra-cli-arg", (b"--extra",)),
        ("non-utf8-cli-arg", (b"\xff",)),
    ):
        rc, out, err = run_bin(
            bin_path, fold_sql.encode("ascii"), timeout_s, extra_args=extra
        )
        if rc != 2 or out != b"" or err != b"":
            raise ContractError(
                f"FAIL boundary={lbl}: expected rc=2 out=b'' err=b'', "
                f"got rc={rc} out={out!r} err={err!r}"
            )
        checks += 1

    # 4. /dev/full stdout write failure -> exit 2, empty stderr (both success and error paths).
    dev_full = Path("/dev/full")
    if sys.platform.startswith("linux") and not dev_full.exists():
        raise ContractError("/dev/full missing on Linux host")
    if dev_full.exists():
        for lbl, payload in (
            ("dev-full-success", fold_sql.encode("ascii")),
            ("dev-full-error", b""),
        ):
            with dev_full.open("wb") as sink:
                rc, _, err = run_bin(bin_path, payload, timeout_s, stdout_file=sink)
            if rc != 2 or err != b"":
                raise ContractError(
                    f"FAIL boundary={lbl}: expected rc=2 err=b'', got rc={rc} err={err!r}"
                )
            checks += 1

    # 5. Word length boundary (31 ok, 32 -> word_limit at 91).
    word31_sql = fold_sql.replace("Label", "a" * 31).encode("ascii")
    word31_expect = copy.deepcopy(by_id["fold"]["expect"])
    word31_expect["columns"][1]["name"] = "a" * 31
    assert_case_result(
        "boundary=word-31",
        bin_path,
        word31_sql,
        0,
        compact_json_bytes(word31_expect),
        timeout_s,
    )
    checks += 1

    word32_sql = fold_sql.replace("Label", "a" * 32).encode("ascii")
    assert_case_result(
        "boundary=word-32",
        bin_path,
        word32_sql,
        1,
        compact_json_bytes({"error": "word_limit", "at": 91}),
        timeout_s,
    )
    checks += 1

    # 6. Integer max boundary (2147483647 & leading zeros).
    max_nat_sql = fallback_sql.replace(",0)", ",2147483647)").encode("ascii")
    assert_case_result(
        "boundary=nat-max", bin_path, max_nat_sql, 0, fallback_expect, timeout_s
    )
    checks += 1

    lz_nat_sql = fallback_sql.replace(",0)", ",00000000002147483647)").encode("ascii")
    assert_case_result(
        "boundary=nat-leading-zeros",
        bin_path,
        lz_nat_sql,
        0,
        fallback_expect,
        timeout_s,
    )
    checks += 1

    # 7. DDL limit (32 ok, 33 -> ddl_limit at 791).
    ddl_32_prefix = "".join(f"CREATE TABLE t{i} (v INT);" for i in range(1, 33))
    ddl_32_expect = compact_json_bytes({
        "columns": [
            {
                "name": "v",
                "type": "int",
                "null": "maybe",
                "source": ["ref", "t1", "t1", "v", "optional"],
            }
        ]
    })
    assert_case_result(
        "boundary=ddl-32",
        bin_path,
        (ddl_32_prefix + "SELECT v FROM t1;").encode("ascii"),
        0,
        ddl_32_expect,
        timeout_s,
    )
    checks += 1

    assert_case_result(
        "boundary=ddl-33",
        bin_path,
        (ddl_32_prefix + "CREATE TABLE t33 (v INT);SELECT v FROM t1;").encode("ascii"),
        1,
        compact_json_bytes({"error": "ddl_limit", "at": 791}),
        timeout_s,
    )
    checks += 1

    # 8. Column limit (32 ok, 33 -> column_limit at 263; also column_limit before duplicate_column).
    cols_32 = ",".join(f"c{i} INT" for i in range(1, 33))
    col_32_expect = compact_json_bytes({
        "columns": [
            {
                "name": "c1",
                "type": "int",
                "null": "maybe",
                "source": ["ref", "t", "t", "c1", "optional"],
            }
        ]
    })
    assert_case_result(
        "boundary=col-32",
        bin_path,
        f"CREATE TABLE t ({cols_32}); SELECT c1 FROM t;".encode("ascii"),
        0,
        col_32_expect,
        timeout_s,
    )
    checks += 1

    assert_case_result(
        "boundary=col-33",
        bin_path,
        f"CREATE TABLE t ({cols_32},c33 INT); SELECT c1 FROM t;".encode("ascii"),
        1,
        compact_json_bytes({"error": "column_limit", "at": 263}),
        timeout_s,
    )
    checks += 1

    assert_case_result(
        "boundary=col-33-before-dup",
        bin_path,
        f"CREATE TABLE t ({cols_32},c1 INT); SELECT c1 FROM t;".encode("ascii"),
        1,
        compact_json_bytes({"error": "column_limit", "at": 263}),
        timeout_s,
    )
    checks += 1

    assert_case_result(
        "boundary=alter-col-33-before-dup",
        bin_path,
        f"CREATE TABLE t ({cols_32}); ALTER TABLE t ADD COLUMN c1 INT; SELECT c1 FROM t;".encode(
            "ascii"
        ),
        1,
        compact_json_bytes({"error": "column_limit", "at": 290}),
        timeout_s,
    )
    checks += 1

    # 9. Item limit (32 ok, 33 -> item_limit at 310).
    items_32 = ",".join(f"v AS a{i}" for i in range(1, 33))
    items_32_expect = compact_json_bytes({
        "columns": [
            {
                "name": f"a{i}",
                "type": "int",
                "null": "maybe",
                "source": ["ref", "t", "t", "v", "optional"],
            }
            for i in range(1, 33)
        ]
    })
    assert_case_result(
        "boundary=item-32",
        bin_path,
        f"CREATE TABLE t (v INT); SELECT {items_32} FROM t;".encode("ascii"),
        0,
        items_32_expect,
        timeout_s,
    )
    checks += 1

    assert_case_result(
        "boundary=item-33",
        bin_path,
        f"CREATE TABLE t (v INT); SELECT {items_32},v AS a33 FROM t;".encode("ascii"),
        1,
        compact_json_bytes({"error": "item_limit", "at": 310}),
        timeout_s,
    )
    checks += 1

    # 10. Cross-phase and within-phase error-precedence edges.
    assert_case_result(
        "precedence=parse-before-fold",
        bin_path,
        b"ALTER TABLE ghost ADD COLUMN x INT; SELECT x FROM t WHERE y;",
        1,
        compact_json_bytes({"error": "syntax", "at": 52}),
        timeout_s,
    )
    checks += 1

    precedence_items = ",".join(f"v AS a{i}" for i in range(2, 34))
    assert_case_result(
        "precedence=resolve-before-item-limit",
        bin_path,
        f"CREATE TABLE t (v INT); SELECT bogus,{precedence_items} FROM t;".encode("ascii"),
        1,
        compact_json_bytes({"error": "unknown_column", "at": 31}),
        timeout_s,
    )
    checks += 1

    precedence_ddls = (
        "CREATE TABLE t0 (v INT);CREATE TABLE t0 (v INT);"
        + "".join(f"CREATE TABLE t{i} (v INT);" for i in range(2, 33))
        + "SELECT v FROM t0;"
    )
    assert_case_result(
        "precedence=dup-table-before-ddl-limit",
        bin_path,
        precedence_ddls.encode("ascii"),
        1,
        compact_json_bytes({"error": "duplicate_table", "at": 37}),
        timeout_s,
    )
    checks += 1

    assert_case_result(
        "precedence=dup-output-before-later-resolve",
        bin_path,
        (pc + "SELECT p.id AS x, p.id AS x, p.bogus FROM parent AS p;").encode("ascii"),
        1,
        compact_json_bytes({"error": "duplicate_output", "at": 142}),
        timeout_s,
    )
    checks += 1

    # 11. String whitespace strictness (0x20 allowed; tab, CR, LF, unterminated -> bad_string at 139).
    for lbl, ch in (("tab", "\t"), ("cr", "\r"), ("lf", "\n")):
        assert_case_result(
            f"str-bad-{lbl}",
            bin_path,
            (pc + f"SELECT COALESCE(p.nick,'a{ch}b') AS n FROM parent AS p;").encode(
                "ascii"
            ),
            1,
            compact_json_bytes({"error": "bad_string", "at": 139}),
            timeout_s,
        )
        checks += 1

    assert_case_result(
        "str-unterminated",
        bin_path,
        (pc + "SELECT COALESCE(p.nick,'abc) AS n FROM parent AS p;").encode("ascii"),
        1,
        compact_json_bytes({"error": "bad_string", "at": 139}),
        timeout_s,
    )
    checks += 1

    assert_case_result(
        "str-space-ok",
        bin_path,
        (pc + "SELECT COALESCE(p.nick,'a b') AS n FROM parent AS p;").encode("ascii"),
        0,
        compact_json_bytes({
            "columns": [
                {
                    "name": "n",
                    "type": "text",
                    "null": "never",
                    "source": [
                        "coalesce",
                        ["ref", "p", "parent", "nick", "optional"],
                        ["lit", "text"],
                    ],
                }
            ]
        }),
        timeout_s,
    )
    checks += 1

    # 12. INNER join optional first ON-key check.
    assert_case_result(
        "boundary=inner-first-key",
        bin_path,
        (pc + INNER_FIRST_KEY_SQL).encode("ascii"),
        0,
        compact_json_bytes(INNER_FIRST_KEY_EXPECT),
        timeout_s,
    )
    checks += 1

    print(f"OK boundaries checks={checks}")


def main(argv):
    parser = argparse.ArgumentParser(
        description="Black-box contract harness for ddl-query-typecheck."
    )
    parser.add_argument("--bin", dest="bin_path", default=None, help="Path to binary")
    parser.add_argument(
        "--case",
        dest="cases",
        action="append",
        default=[],
        help="Run a specific fixture case ID (repeatable)",
    )
    parser.add_argument("--all", action="store_true", help="Run all 35 frozen cases")
    parser.add_argument(
        "--repeat",
        type=int,
        default=None,
        help="Fresh-process repeat count for selected cases",
    )
    parser.add_argument(
        "--witness",
        action="store_true",
        help="Run independent bag/value oracle, negative controls, and inner-first-key check",
    )
    parser.add_argument(
        "--boundaries",
        action="store_true",
        help="Run deterministic boundaries, error precedence, string/CLI/IO hardening, and inner-first-key check",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Per-process timeout in seconds (default: 5.0)",
    )
    args = parser.parse_args(argv)

    default_full = (
        not args.cases and not args.all and not args.witness and not args.boundaries
    )
    run_all = args.all or default_full
    run_witness = args.witness or default_full
    run_boundaries = args.boundaries or default_full
    repeat = args.repeat if args.repeat is not None else (2 if default_full else 1)
    if repeat < 1:
        raise ContractError("--repeat must be >= 1")
    if args.timeout <= 0:
        raise ContractError("--timeout must be > 0")

    data = load_fixtures()
    print(f"OK fixtures sha256={EXPECTED_FIXTURES_SHA256} cases=35 worlds=4")

    bin_path = resolve_bin_path(args.bin_path)

    if run_all:
        selected = [c["id"] for c in data["cases"]]
        run_frozen_cases(bin_path, data, selected, repeat, args.timeout)
    elif args.cases:
        run_frozen_cases(bin_path, data, args.cases, repeat, args.timeout)

    if run_witness:
        run_witness_checks(bin_path, data, args.timeout)

    if run_boundaries:
        run_boundary_checks(bin_path, data, args.timeout)

    print("PASS ddl-query-typecheck contract")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ContractError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
