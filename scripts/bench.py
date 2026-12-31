#!/usr/bin/env python3
"""Deterministic offline CPU benchmarks and scaling checks for ddl-query-typecheck v0.2."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time


class BenchError(RuntimeError):
    """Raised on any benchmark determinism or performance gate failure."""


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
    raise BenchError("ddl-query-typecheck binary not found; pass --bin <path>")


def build_large_schema_check_sql(table_count, cols_per_table):
    parts = []
    for t_idx in range(table_count):
        col_defs = [
            "id BIGINT NOT NULL",
            "tenant_id INT NOT NULL",
            "amount NUMERIC(12, 2) NOT NULL DEFAULT 0.00",
            "created_at TIMESTAMPTZ NOT NULL DEFAULT TIMESTAMPTZ '2026-01-01 00:00:00Z'",
            "label VARCHAR(64)",
        ]
        for c_idx in range(5, cols_per_table):
            col_defs.append(f"attr_{c_idx} INT")
        parts.append(f"CREATE TABLE tbl_{t_idx:03d} ({', '.join(col_defs)});")

    parts.append(
        "WITH scoped AS ("
        "  SELECT a.id, a.tenant_id, a.amount, a.created_at, b.label "
        "  FROM tbl_000 AS a "
        "  LEFT JOIN tbl_001 AS b ON a.id = b.id "
        "  WHERE a.created_at >= TIMESTAMPTZ '2026-01-01 00:00:00Z'"
        "), ranked AS ("
        "  SELECT id, tenant_id, amount, label, "
        "    ROW_NUMBER() OVER (PARTITION BY tenant_id ORDER BY id) AS row_ord, "
        "    LAG(amount, 1, 0.00) OVER (PARTITION BY tenant_id ORDER BY id) AS prev_amt "
        "  FROM scoped"
        ") "
        "SELECT id, tenant_id, amount, row_ord, prev_amt, COALESCE(label, 'none') AS shown "
        "FROM ranked ORDER BY id LIMIT 100;"
    )
    return ("\n".join(parts) + "\n").encode("ascii")


def build_migration_replay_bundle(table_count, step_count, query_count):
    lines = ["-- @schema enterprise_app"]
    for t_idx in range(table_count):
        lines.append(
            f"CREATE TABLE t_{t_idx:03d} ("
            "id BIGINT NOT NULL, "
            "grp INT NOT NULL, "
            "amount NUMERIC(10, 2) NOT NULL DEFAULT 0.00, "
            "tag VARCHAR(32) NOT NULL DEFAULT 'init'"
            ");"
        )
    for s_idx in range(step_count):
        target = s_idx % table_count
        lines.append(f"-- @migration step_{s_idx:03d}")
        lines.append(f"ALTER TABLE t_{target:03d} ADD COLUMN ext_{s_idx:03d} TEXT;")
        lines.append(
            f"ALTER TABLE t_{target:03d} ADD COLUMN flag_{s_idx:03d} BOOL NOT NULL DEFAULT FALSE;"
        )
    for q_idx in range(query_count):
        target = q_idx % table_count
        lines.append(f"-- @query q_{q_idx:03d}")
        lines.append(
            f"SELECT id, grp, amount, tag, "
            f"SUM(amount) OVER (PARTITION BY grp) AS grp_total "
            f"FROM t_{target:03d} WHERE id >= 1;"
        )
    return ("\n".join(lines) + "\n").encode("ascii")


def build_max_legal_where4_bundle(step_count, query_count):
    """Build a 256x256 realistic 4-predicate WHERE bundle (19 AST nodes/query = 1,245,184 units)."""
    lines = [
        "-- @schema max_legal_calibration",
        "CREATE TABLE t0 (id INT NOT NULL, c1 INT NOT NULL, c2 INT NOT NULL, c3 INT NOT NULL, c4 INT NOT NULL);",
        "CREATE TABLE t1 (id INT NOT NULL);",
        "CREATE TABLE t2 (id INT NOT NULL);",
        "CREATE TABLE t3 (id INT NOT NULL);",
    ]
    for s_idx in range(step_count):
        lines.append(f"-- @migration step_{s_idx:03d}")
        lines.append(f"ALTER TABLE t{s_idx % 4} ADD COLUMN ext_{s_idx:03d} INT;")
    for q_idx in range(query_count):
        lines.append(f"-- @query q_{q_idx:03d}")
        lines.append("SELECT id FROM t0 WHERE c1 = 1 AND c2 = 2 AND c3 = 3 AND c4 = 4;")
    return ("\n".join(lines) + "\n").encode("ascii")


def run_timed(label, bin_path, args, payload, repeats):
    samples_ms = []
    first_out = None
    for rep in range(repeats):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(bin_path), *args],
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30.0,
            check=False,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if proc.returncode != 0 or proc.stderr != b"":
            raise BenchError(
                f"{label} rep={rep}: expected rc=0 empty stderr, got rc={proc.returncode} err={proc.stderr!r}"
            )
        if first_out is None:
            first_out = proc.stdout
            try:
                json.loads(first_out.decode("ascii"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise BenchError(f"{label}: invalid pure-ASCII JSON output: {exc}") from exc
        elif proc.stdout != first_out:
            raise BenchError(f"{label}: nondeterministic output on repeat {rep}")
        samples_ms.append(elapsed_ms)

    ordered = sorted(samples_ms)
    p50 = ordered[len(ordered) // 2]
    p95_idx = min(len(ordered) - 1, int((len(ordered) - 1) * 0.95 + 0.9999))
    p95 = ordered[p95_idx]
    return p50, p95, len(payload), len(first_out)


def main(argv):
    parser = argparse.ArgumentParser(
        description="Offline deterministic benchmarks for ddl-query-typecheck v0.2."
    )
    parser.add_argument("--bin", dest="bin_path", default=None, help="Path to binary")
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Run 2-repeat determinism smoke check with zero wall-clock thresholds",
    )
    parser.add_argument(
        "--check-perf",
        action="store_true",
        help="Enforce p95 < 500ms and 2N/N linear scaling < 3.5x",
    )
    parser.add_argument(
        "--repeats",
        type=int,
        default=None,
        help="Number of measured repeats per workload",
    )
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parent.parent
    bin_path = Path(args.bin_path).resolve() if args.bin_path else find_default_bin(repo_root)
    if not bin_path.is_file():
        print(f"FAIL binary not found: {bin_path}", file=sys.stderr)
        return 1

    repeats = args.repeats if args.repeats is not None else (2 if args.smoke else 9)
    if repeats < 2:
        print("FAIL --repeats must be >= 2 for determinism verification", file=sys.stderr)
        return 1

    try:
        sql_200 = build_large_schema_check_sql(200, 10)
        sql_100 = build_large_schema_check_sql(100, 10)
        mig_50 = build_migration_replay_bundle(50, 50, 50)
        mig_256_where4 = build_max_legal_where4_bundle(256, 256)

        workloads = [
            (
                "check_200t_2000c_json",
                ["check", "--max-bytes", "1048576", "--format", "json"],
                sql_200,
            ),
            (
                "check_200t_2000c_sarif",
                ["check", "--max-bytes", "1048576", "--format", "sarif"],
                sql_200,
            ),
            (
                "migrate_50s_50q_json",
                ["migrate", "--max-bytes", "1048576", "--format", "json"],
                mig_50,
            ),
            (
                "migrate_50s_50q_sarif",
                ["migrate", "--max-bytes", "1048576", "--format", "sarif"],
                mig_50,
            ),
            (
                "migrate_256s_256q_where4_json",
                ["migrate", "--max-bytes", "1048576", "--format", "json"],
                mig_256_where4,
            ),
            (
                "scale_100t_json",
                ["check", "--max-bytes", "1048576", "--format", "json"],
                sql_100,
            ),
        ]

        stats = {}
        for label, cli_args, payload in workloads:
            p50, p95, in_len, out_len = run_timed(
                label, bin_path, cli_args, payload, repeats
            )
            stats[label] = (p50, p95)
            print(
                f"OK bench {label} in_bytes={in_len} out_bytes={out_len} "
                f"repeats={repeats} p50_ms={p50:.2f} p95_ms={p95:.2f}"
            )

        ratio = stats["check_200t_2000c_json"][0] / max(stats["scale_100t_json"][0], 0.01)
        print(f"OK scaling check_200t/check_100t p50_ratio={ratio:.2f}x")

        if args.check_perf:
            for label, (_, p95) in stats.items():
                if p95 >= 500.0:
                    raise BenchError(f"{label}: p95={p95:.2f}ms exceeded 500.0ms ceiling")
            if ratio >= 3.5:
                raise BenchError(f"scaling ratio {ratio:.2f}x exceeded 3.5x linear bound")

    except BenchError as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1

    print(f"PASS ddl-query-typecheck bench repeats={repeats} check_perf={args.check_perf}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
