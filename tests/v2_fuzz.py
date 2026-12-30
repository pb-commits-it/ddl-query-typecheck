#!/usr/bin/env python3
"""Offline black-box anti-DoS torture and reduced-stack fuzz harness for v0.2."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

try:
    import resource
except ImportError:  # pragma: no cover
    resource = None

MAX_AST_NODES_CHECK = 16384
MAX_MIGRATIONS = 256
MAX_QUERIES = 256
MAX_DIAGNOSTICS = 1024


class FuzzError(RuntimeError):
    """Raised on any anti-DoS or fuzz contract violation."""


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
    raise FuzzError("ddl-query-typecheck binary not found; pass --bin <path>")


def set_1mib_stack():
    if resource is None or not sys.platform.startswith("linux"):
        return
    limit = 1024 * 1024
    _, hard = resource.getrlimit(resource.RLIMIT_STACK)
    if hard != resource.RLIM_INFINITY and hard < limit:
        limit = hard
    resource.setrlimit(resource.RLIMIT_STACK, (limit, hard))


def run_case(label, bin_path, args, stdin_bytes, timeout_s=2.0, limit_stack=False):
    preexec = set_1mib_stack if (limit_stack and resource is not None and sys.platform.startswith("linux")) else None
    try:
        proc = subprocess.run(
            [str(bin_path), *args],
            input=stdin_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_s,
            preexec_fn=preexec,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise FuzzError(f"{label}: timed out after {timeout_s}s") from exc

    if proc.returncode not in (0, 1):
        raise FuzzError(
            f"{label}: unexpected exit code {proc.returncode} stderr={proc.stderr!r}"
        )
    if proc.stderr != b"":
        raise FuzzError(f"{label}: expected empty stderr, got {proc.stderr!r}")
    for idx, b in enumerate(proc.stdout):
        if b != 0x0A and not (0x20 <= b <= 0x7E):
            raise FuzzError(f"{label}: non-ASCII stdout byte 0x{b:02x} at {idx}")
    try:
        payload = json.loads(proc.stdout.decode("ascii"))
    except json.JSONDecodeError as exc:
        raise FuzzError(f"{label}: invalid JSON output: {exc}") from exc
    return proc.returncode, payload


def main(argv):
    parser = argparse.ArgumentParser(
        description="Black-box anti-DoS torture suite for ddl-query-typecheck v0.2."
    )
    parser.add_argument("--bin", dest="bin_path", default=None, help="Path to binary")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parent.parent
    bin_path = Path(args.bin_path).resolve() if args.bin_path else find_default_bin(repo_root)
    if not bin_path.is_file():
        print(f"FAIL binary not found: {bin_path}", file=sys.stderr)
        return 1

    cases = 0
    try:
        # 1. Exact-budget and over-budget binary chains under 1 MiB RLIMIT_STACK!
        max_terms = (MAX_AST_NODES_CHECK - 2) // 2
        for lbl, atom, op in (
            ("chain-add", "1", "+"),
            ("chain-sub", "1", "-"),
            ("chain-concat", "'a'", "||"),
            ("chain-and", "TRUE", "AND"),
            ("chain-or", "FALSE", "OR"),
        ):
            ok_sql = ("SELECT " + f" {op} ".join([atom] * max_terms) + " AS x;").encode("ascii")
            rc, p = run_case(
                f"{lbl}-exact-1mib",
                bin_path,
                ["check", "--max-bytes", "1048576", "--max-depth", "128"],
                ok_sql,
                timeout_s=2.0,
                limit_stack=True,
            )
            if rc != 0 or p.get("ok") is not True:
                raise FuzzError(f"{lbl}-exact-1mib: expected rc=0, got rc={rc} {p!r}")
            cases += 1

            over_sql = ("SELECT " + f" {op} ".join([atom] * (max_terms + 1)) + " AS x;").encode("ascii")
            rc_o, p_o = run_case(
                f"{lbl}-over-1mib",
                bin_path,
                ["check", "--max-bytes", "1048576", "--max-depth", "128"],
                over_sql,
                timeout_s=2.0,
                limit_stack=True,
            )
            if rc_o != 1 or p_o["diagnostics"][0]["rule_id"] != "DQT005":
                raise FuzzError(f"{lbl}-over-1mib: expected DQT005, got rc={rc_o} {p_o!r}")
            cases += 1

        # 2. Deep nesting storms under 1 MiB RLIMIT_STACK -> DQT004
        for lbl, payload in (
            ("parens-10k", ("SELECT " + "(" * 10000 + "1" + ")" * 10000 + " AS x;").encode("ascii")),
            ("unary-10k", ("SELECT " + "- " * 10000 + "1 AS x;").encode("ascii")),
            ("case-2k", ("SELECT " + "CASE WHEN TRUE THEN " * 2000 + "1" + " ELSE 0 END" * 2000 + " AS x;").encode("ascii")),
            ("coalesce-2k", ("SELECT " + "COALESCE(" * 2000 + "1" + ",0)" * 2000 + " AS x;").encode("ascii")),
            ("cast-2k", ("SELECT " + "CAST(" * 2000 + "1" + " AS INT)" * 2000 + " AS x;").encode("ascii")),
        ):
            rc, p = run_case(lbl, bin_path, ["check"], payload, timeout_s=2.0, limit_stack=True)
            if rc != 1 or p["diagnostics"][0]["rule_id"] != "DQT004":
                raise FuzzError(f"{lbl}: expected DQT004, got rc={rc} {p!r}")
            cases += 1

        # 3. Star expansion bomb -> DQT005
        star_parts = []
        for t in range(3):
            cols = ", ".join(f"t{t}_c{c} INT NOT NULL" for c in range(100))
            star_parts.append(f"CREATE TABLE t{t} ({cols});")
        star_parts.append("SELECT * FROM t0 CROSS JOIN t1 CROSS JOIN t2;")
        rc_sb, p_sb = run_case(
            "star-bomb", bin_path, ["check"], " ".join(star_parts).encode("ascii"), timeout_s=2.0
        )
        if rc_sb != 1 or p_sb["diagnostics"][0]["rule_id"] != "DQT005":
            raise FuzzError(f"star-bomb: expected DQT005, got rc={rc_sb} {p_sb!r}")
        cases += 1

        # 4. 32-CTE doubling chain -> exit 0
        cte_parts = ["c0 AS (SELECT id FROM base)"]
        for idx in range(1, 32):
            prev = idx - 1
            cte_parts.append(
                f"c{idx} AS (SELECT a.id FROM c{prev} AS a JOIN c{prev} AS b ON a.id = b.id)"
            )
        cte_sql = (
            "CREATE TABLE base (id INT NOT NULL); WITH "
            + ", ".join(cte_parts)
            + " SELECT id FROM c31;"
        ).encode("ascii")
        rc_cte, p_cte = run_case("cte-doubling-32", bin_path, ["check"], cte_sql, timeout_s=2.0)
        if rc_cte != 0 or p_cte.get("ok") is not True:
            raise FuzzError(f"cte-doubling-32: expected rc=0, got rc={rc_cte} {p_cte!r}")
        cases += 1

        # 5. --file /dev/zero -> immediate DQT001
        if Path("/dev/zero").exists():
            rc_z, p_z = run_case(
                "file-dev-zero",
                bin_path,
                ["check", "--max-bytes", "256", "--file", "/dev/zero"],
                b"",
                timeout_s=2.0,
            )
            if rc_z != 1 or p_z["diagnostics"][0]["rule_id"] != "DQT001":
                raise FuzzError(f"file-dev-zero: expected DQT001, got rc={rc_z} {p_z!r}")
            cases += 1

        # 6. Maximum legal migrate product: 256 steps x 256 queries -> exit 0 within 5.0s!
        mig_lines = [
            "-- @schema big",
            "CREATE TABLE t0 (id INT NOT NULL);",
            "CREATE TABLE t1 (id INT NOT NULL);",
            "CREATE TABLE t2 (id INT NOT NULL);",
            "CREATE TABLE t3 (id INT NOT NULL);",
        ]
        for s in range(MAX_MIGRATIONS):
            mig_lines.append(f"-- @migration s{s:03d}")
            mig_lines.append(f"ALTER TABLE t{s % 4} ADD COLUMN c{s:03d} INT;")
        for q in range(MAX_QUERIES):
            mig_lines.append(f"-- @query q{q:03d}")
            mig_lines.append("SELECT id FROM t0;")
        big_bundle = ("\n".join(mig_lines) + "\n").encode("ascii")
        rc_big, p_big = run_case(
            "migrate-256x256-max-legal",
            bin_path,
            ["migrate"],
            big_bundle,
            timeout_s=5.0,
        )
        if rc_big != 0 or p_big.get("ok") is not True:
            raise FuzzError(f"migrate-256x256: expected rc=0, got rc={rc_big} {p_big!r}")
        if len(p_big["steps"]) != MAX_MIGRATIONS or len(p_big["queries"]) != MAX_QUERIES:
            raise FuzzError(
                f"migrate-256x256: expected 256x256, got {len(p_big['steps'])}x{len(p_big['queries'])}"
            )
        cases += 1

        # 7. Over-1024 diagnostics with blocking error at end in SARIF mode
        trunc_lines = ["-- @schema s", "CREATE TABLE t (id INT NOT NULL);"]
        for s in range(20):
            trunc_lines.append(f"-- @migration m{s:03d}")
            trunc_lines.append(f"ALTER TABLE t ADD COLUMN col_{s} INT;")
        trunc_lines.append("-- @migration m_drop")
        trunc_lines.append("ALTER TABLE t DROP COLUMN id;")
        for q in range(80):
            trunc_lines.append(f"-- @query q{q:03d}")
            trunc_lines.append("SELECT * FROM t;")
        trunc_bytes = ("\n".join(trunc_lines) + "\n").encode("ascii")
        rc_tr, p_tr = run_case(
            "migrate-truncation-sarif",
            bin_path,
            ["migrate", "--format", "sarif"],
            trunc_bytes,
            timeout_s=3.0,
        )
        run0 = p_tr["runs"][0]
        if rc_tr != 1 or len(run0["results"]) != MAX_DIAGNOSTICS:
            raise FuzzError(
                f"migrate-truncation-sarif: rc={rc_tr} results={len(run0['results'])}"
            )
        if run0["results"][-1]["ruleId"] != "DQT007":
            raise FuzzError("migrate-truncation-sarif: expected DQT007 note at tail")
        if run0["results"][0]["ruleId"] not in ("DQT203", "DQT211"):
            raise FuzzError(
                f"migrate-truncation-sarif: expected blocking error first, got {run0['results'][0]['ruleId']}"
            )
        cases += 1

        # 8. Temp-dir multi-file aggregate byte budget overflow -> DQT001
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            sp = root / "schema.sql"
            mp = root / "mig.sql"
            sp.write_bytes(b"CREATE TABLE t (id INT NOT NULL);" + b" " * 120)
            mp.write_bytes(b"ALTER TABLE t ADD COLUMN a INT;" + b" " * 120)
            rc_ag, p_ag = run_case(
                "migrate-multifile-agg-bytes",
                bin_path,
                ["migrate", "--max-bytes", "200", "--schema", str(sp), "--migrations", str(mp)],
                b"",
                timeout_s=2.0,
            )
            if rc_ag != 1 or p_ag["diagnostics"][0]["rule_id"] != "DQT001":
                raise FuzzError(f"migrate-multifile-agg-bytes: expected DQT001, got {p_ag!r}")
            cases += 1

    except FuzzError as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1

    print(f"PASS ddl-query-typecheck v2 fuzz torture_cases={cases}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
