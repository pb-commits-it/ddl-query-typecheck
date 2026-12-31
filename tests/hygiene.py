#!/usr/bin/env python3
"""Offline repository hygiene checks for ddl-query-typecheck."""

import argparse
import ast
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None

PINNED_FIXTURES_SHA256 = (
    "3cadfdd10008f8d45723beb33709800a2dcc179a065653500497f37142156a3b"
)
SHORT_CODE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:R[0-9]+|F[0-9]+|N[0-9]+|f[1-9][0-9]*|n[1-9][0-9]*)(?![A-Za-z0-9])"
)
ALLOWED_PUBLIC_TOP_LEVEL = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "LICENSE",
        "README.md",
        ".gitignore",
        "src",
        "tests",
        "scripts",
        "docs",
    }
)
ALLOWED_DOCS_CHILDREN = frozenset({"assets"})
SKIP_WALK_DIRS = frozenset({".git", "target", "__pycache__"})
MIT_PHRASE = "Permission is hereby granted, free of charge"


def require(cond, msg):
    """Explicit runtime guard unaffected by Python -O optimization."""
    if not cond:
        raise RuntimeError(msg)


def check_ascii_bytes(data):
    """Return None if data has only tab, LF, and printable ASCII; else (offset, byte)."""
    for idx, b in enumerate(data):
        if b not in (0x09, 0x0A) and not (0x20 <= b <= 0x7E):
            return idx, b
    return None


def check_forbidden_paths(paths, strict_public):
    """Return list of disallowed relative POSIX paths."""
    bad = []
    for rel in paths:
        if rel == ".github" or rel.startswith(".github/"):
            bad.append(rel)
            continue
        if strict_public:
            parts = rel.split("/")
            top = parts[0]
            if top not in ALLOWED_PUBLIC_TOP_LEVEL:
                bad.append(rel)
                continue
            if top == "docs":
                if len(parts) < 2 or parts[1] not in ALLOWED_DOCS_CHILDREN:
                    bad.append(rel)
                    continue
    return bad


def find_short_code_lines(text):
    """Return list of 1-based line numbers matching SHORT_CODE_RE."""
    return [
        lineno
        for lineno, line in enumerate(text.splitlines(), 1)
        if SHORT_CODE_RE.search(line)
    ]


def find_ast_assert_lines(py_source, filename="<memory>"):
    """Parse Python source via AST and return sorted line numbers of any ast.Assert nodes."""
    tree = ast.parse(py_source, filename=filename)
    return sorted(
        node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)
    )


def extract_rust_string_literals(rust_source):
    """Extract double-quoted string literal contents from Rust source for text hygiene checks."""
    out = []
    idx = 0
    length = len(rust_source)
    while idx < length:
        if rust_source[idx] == '"':
            idx += 1
            buf = []
            while idx < length and rust_source[idx] != '"':
                if rust_source[idx] == "\\" and idx + 1 < length:
                    buf.append(rust_source[idx + 1])
                    idx += 2
                else:
                    buf.append(rust_source[idx])
                    idx += 1
            if idx < length:
                idx += 1
            out.append("".join(buf))
        else:
            idx += 1
    return out


def extract_expected_fixtures_sha256(contract_text):
    """Parse EXPECTED_FIXTURES_SHA256 string constant from tests/contract.py via AST."""
    tree = ast.parse(contract_text)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "EXPECTED_FIXTURES_SHA256":
                    if isinstance(node.value, ast.Constant) and isinstance(
                        node.value.value, str
                    ):
                        return node.value.value
    return None


def validate_cargo_license(toml_text):
    """Return True iff Cargo.toml declares MIT license under [package]."""
    has_line = any(line.strip() == 'license = "MIT"' for line in toml_text.splitlines())
    if not has_line:
        return False
    if tomllib is not None:
        try:
            parsed = tomllib.loads(toml_text)
        except tomllib.TOMLDecodeError:
            return False
        pkg = parsed.get("package")
        if not isinstance(pkg, dict) or pkg.get("license") != "MIT":
            return False
    return True


def validate_cargo_lock_zero_external(lock_text):
    """Return None when Cargo.lock contains only the single root package and 0 external deps."""
    if tomllib is None:
        return "tomllib unavailable in Python runtime"
    try:
        parsed = tomllib.loads(lock_text)
    except tomllib.TOMLDecodeError as exc:
        return f"invalid Cargo.lock TOML: {exc}"
    pkgs = parsed.get("package", [])
    if not isinstance(pkgs, list) or len(pkgs) != 1:
        return f"expected 1 root package in Cargo.lock, got {len(pkgs) if isinstance(pkgs, list) else pkgs!r}"
    root = pkgs[0]
    if root.get("name") != "ddl-query-typecheck":
        return f"unexpected root package in Cargo.lock: {root.get('name')!r}"
    for forbidden in ("source", "checksum", "dependencies"):
        if forbidden in root:
            return f"forbidden key {forbidden!r} in Cargo.lock root package"
    return None


def is_git_repo(repo):
    """Return True when repo root directly contains .git and resolves to itself."""
    if not (repo / ".git").exists():
        return False
    proc = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        return False
    return Path(proc.stdout.strip()).resolve() == repo.resolve()


def list_repo_files(repo, git_mode):
    """Return sorted relative POSIX file paths in repo."""
    if git_mode:
        proc = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "-z"],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"git ls-files failed (rc={proc.returncode}): {proc.stderr!r}"
            )
        entries = [
            raw.decode("utf-8", errors="surrogateescape")
            for raw in proc.stdout.split(b"\x00")
            if raw
        ]
        return sorted(entries)

    found = []
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_WALK_DIRS)
        root_path = Path(root)
        for name in sorted(files):
            if name == ".git":
                continue
            rel = (root_path / name).relative_to(repo).as_posix()
            found.append(rel)
    return sorted(found)


def run_self_tests():
    """Verify internal helpers on synthetic positive and negative cases (zero assert)."""
    require(
        SHORT_CODE_RE.search(SHORT_CODE_RE.pattern) is None,
        "SHORT_CODE_RE pattern matched itself",
    )

    pos_samples = [
        chr(82) + "1",
        chr(82) + "2",
        chr(70) + "1",
        chr(78) + "1",
        chr(78) + "2",
        chr(102) + "1",
        chr(110) + "1",
        f"={chr(102)}1-case",
        f"{chr(110)}1_raw",
        f"({chr(82)}2)",
    ]
    for sample in pos_samples:
        require(SHORT_CODE_RE.search(sample) is not None, f"missed sample: {sample!r}")

    neg_samples = [
        "r2",
        "f0",
        "n0",
        "utf8",
        "sha256",
        "inner_first_key",
        "precedence",
        "a1",
        "c33",
        "DQT001",
        "h1234567890abcdef",
    ]
    for sample in neg_samples:
        require(SHORT_CODE_RE.search(sample) is None, f"false positive: {sample!r}")

    require(check_ascii_bytes(b"hello\tworld\n~ !@#\n") is None, "rejected valid ASCII")
    for bad in (
        b"crlf\r\n",
        b"nul\x00byte",
        b"esc\x1bseq",
        b"del\x7fbyte",
        "caf\u00e9".encode("utf-8"),
        "\u202e".encode("utf-8"),
    ):
        require(check_ascii_bytes(bad) is not None, f"missed non-ASCII: {bad!r}")

    wf_path = ".github/workflows/ci.yml"
    extra_docs = "docs/notes/draft.md"
    extra_top = "scratch.tmp"
    require(check_forbidden_paths([wf_path], False) == [wf_path], "missed .github")
    require(check_forbidden_paths([extra_docs], False) == [], "non-strict flagged docs")
    require(
        check_forbidden_paths([extra_docs], True) == [extra_docs],
        "strict missed non-asset docs path",
    )
    require(
        check_forbidden_paths([extra_top], True) == [extra_top],
        "strict missed disallowed top-level path",
    )
    require(
        check_forbidden_paths(
            ["README.md", "src/main.rs", "docs/assets/architecture.svg", "scripts/verify.sh"],
            True,
        )
        == [],
        "strict rejected valid public paths",
    )

    # AST zero-assert self-tests (positive and negative)
    require(find_ast_assert_lines("x = 1\nif x != 1:\n    raise RuntimeError('x')\n") == [], "false positive AST assert")
    require(find_ast_assert_lines("x = 1\nassert x == 1\n") == [2], "missed AST assert")

    sample_contract = 'EXPECTED_FIXTURES_SHA256 = (\n    "abcd"\n)\n'
    require(extract_expected_fixtures_sha256(sample_contract) == "abcd", "failed SHA parse")
    require(extract_expected_fixtures_sha256("OTHER = 1\n") is None, "unexpected SHA parse")

    require(
        validate_cargo_license('[package]\nname = "x"\nlicense = "MIT"\n'),
        "rejected valid MIT Cargo.toml",
    )
    require(
        not validate_cargo_license('[package]\nname = "x"\n'),
        "accepted missing license",
    )
    require(
        not validate_cargo_license('[package]\nname = "x"\nlicense = "ISC"\n'),
        "accepted non-MIT license",
    )

    require(
        validate_cargo_lock_zero_external(
            'version = 4\n\n[[package]]\nname = "ddl-query-typecheck"\nversion = "0.2.0"\n'
        )
        is None,
        "rejected clean Cargo.lock",
    )
    require(
        validate_cargo_lock_zero_external(
            'version = 4\n\n[[package]]\nname = "ddl-query-typecheck"\nversion = "0.2.0"\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\n'
        )
        is not None,
        "accepted external Cargo.lock dependency",
    )


def check_repo(repo, bin_path, strict_public):
    """Run all 8 repository hygiene checks; return list of failure messages."""
    failures = []
    git_mode = is_git_repo(repo)

    try:
        rel_paths = list_repo_files(repo, git_mode)
    except RuntimeError as exc:
        return [f"[1] file discovery failed: {exc}"]

    if not rel_paths:
        return ["[1] no files discovered in repository"]

    # 1. ASCII-only tracked files (tab, LF, printable ASCII 0x20..=0x7E).
    for rel in rel_paths:
        full = repo / rel
        if full.is_symlink() or not full.is_file():
            failures.append(f"[1] non-regular tracked entry: {rel}")
            continue
        bad = check_ascii_bytes(full.read_bytes())
        if bad is not None:
            offset, byte_val = bad
            failures.append(
                f"[1] non-ASCII or disallowed byte 0x{byte_val:02x} in {rel} at offset {offset}"
            )

    # 2. Zero .github/ workflows (and positive public tree allowlist under --strict-public).
    for bad_path in check_forbidden_paths(rel_paths, strict_public):
        failures.append(f"[2] disallowed repository path: {bad_path}")

    # 3. Zero opaque short code IDs in docs, tests, scripts, SVGs, and rule catalog text.
    scan_targets = []
    for rel in rel_paths:
        if (
            rel == "README.md"
            or (rel.startswith("tests/") and rel.endswith(".py"))
            or rel.startswith("scripts/")
            or (rel.startswith("docs/assets/") and rel.endswith(".svg"))
        ):
            scan_targets.append(rel)
    if "tests/contract.py" not in scan_targets:
        failures.append("[3] missing required scan target: tests/contract.py")
    for rel in scan_targets:
        target = repo / rel
        text = target.read_bytes().decode("ascii", errors="replace")
        hit_lines = find_short_code_lines(text)
        if hit_lines:
            failures.append(f"[3] {rel}: {len(hit_lines)} matching lines {hit_lines}")

    rules_rs = repo / "src" / "v2" / "rules.rs"
    if not rules_rs.is_file():
        failures.append("[3] missing required rule catalog: src/v2/rules.rs")
    else:
        rules_text = rules_rs.read_bytes().decode("ascii", errors="replace")
        for lit in extract_rust_string_literals(rules_text):
            hits = SHORT_CODE_RE.findall(lit)
            if hits:
                failures.append(
                    f"[3] src/v2/rules.rs string literal matched short codes: {hits}"
                )

    for required_svg in ("docs/assets/architecture.svg", "docs/assets/migration-impact.svg"):
        if required_svg not in rel_paths:
            failures.append(f"[3] missing required SVG plate: {required_svg}")

    # Validate SVG XML well-formedness for docs/assets/*.svg
    for rel in rel_paths:
        if rel.startswith("docs/assets/") and rel.endswith(".svg"):
            svg_path = repo / rel
            try:
                root = ET.fromstring(svg_path.read_bytes().decode("ascii"))
            except (UnicodeDecodeError, ET.ParseError) as exc:
                failures.append(f"[3] malformed SVG XML in {rel}: {exc}")
                continue
            if not root.tag.endswith("svg"):
                failures.append(f"[3] unexpected root element {root.tag!r} in {rel}")

    # 4. Contract CLI --help and (when --bin is given) full stdout + v2 JSON/SARIF cleanliness.
    contract_py = repo / "tests" / "contract.py"
    if not contract_py.is_file():
        failures.append("[4] missing tests/contract.py")
    else:
        help_proc = subprocess.run(
            [sys.executable, "-I", "-B", str(contract_py), "--help"],
            capture_output=True,
            timeout=60,
            check=False,
        )
        help_out = help_proc.stdout.decode("ascii", errors="replace")
        help_err = help_proc.stderr.decode("ascii", errors="replace")
        if help_proc.returncode != 0:
            failures.append(f"[4] contract.py --help exited {help_proc.returncode}")
        if help_err != "":
            failures.append(f"[4] contract.py --help wrote to stderr: {help_err!r}")
        help_hits = SHORT_CODE_RE.findall(help_out + help_err)
        if help_hits:
            failures.append(f"[4] contract.py --help matched short codes: {help_hits}")

        if bin_path is not None:
            if not bin_path.is_file():
                failures.append(f"[4] binary not found: {bin_path}")
            else:
                run_proc = subprocess.run(
                    [sys.executable, "-I", "-B", str(contract_py), "--bin", str(bin_path)],
                    capture_output=True,
                    timeout=60,
                    check=False,
                )
                run_out = run_proc.stdout.decode("ascii", errors="replace")
                run_err = run_proc.stderr.decode("ascii", errors="replace")
                if run_proc.returncode != 0:
                    failures.append(
                        f"[4] contract.py --bin exited {run_proc.returncode}: {run_err!r}"
                    )
                if run_err != "":
                    failures.append(
                        f"[4] contract.py --bin non-empty stderr: {run_err!r}"
                    )
                out_hits = SHORT_CODE_RE.findall(run_out)
                if out_hits:
                    failures.append(
                        f"[4] contract.py --bin stdout matched short codes: {out_hits}"
                    )
                if "inner_first_key=1" not in run_out:
                    failures.append(
                        "[4] contract.py --bin stdout missing 'inner_first_key=1'"
                    )
                if "PASS ddl-query-typecheck contract" not in run_out:
                    failures.append(
                        "[4] contract.py --bin stdout missing 'PASS ddl-query-typecheck contract'"
                    )

                v2_contract_py = repo / "tests" / "v2_contract.py"
                if not v2_contract_py.is_file():
                    failures.append("[4] missing tests/v2_contract.py")
                else:
                    v2_proc = subprocess.run(
                        [sys.executable, "-I", "-B", str(v2_contract_py), "--bin", str(bin_path)],
                        capture_output=True,
                        timeout=60,
                        check=False,
                    )
                    v2_out = v2_proc.stdout.decode("ascii", errors="replace")
                    v2_err = v2_proc.stderr.decode("ascii", errors="replace")
                    if v2_proc.returncode != 0 or v2_err != "":
                        failures.append(
                            f"[4] v2_contract.py failed rc={v2_proc.returncode} err={v2_err!r}"
                        )
                    v2_hits = SHORT_CODE_RE.findall(v2_out)
                    if v2_hits:
                        failures.append(
                            f"[4] v2_contract.py stdout matched short codes: {v2_hits}"
                        )

                # Direct runtime JSON & SARIF output short-code check
                sample_mig = (
                    b"-- @schema app\n"
                    b"CREATE TABLE t (id INT NOT NULL, amt NUMERIC(8,2) NOT NULL);\n"
                    b"-- @migration step_a\n"
                    b"ALTER TABLE t ALTER COLUMN amt TYPE DOUBLE PRECISION;\n"
                    b"-- @query q_read\n"
                    b"SELECT id, amt FROM t;\n"
                )
                for lbl, cli_args in (
                    ("check-json", ["check", "--strict-coercion"]),
                    ("check-sarif", ["check", "--strict-coercion", "--format", "sarif"]),
                    ("migrate-json", ["migrate"]),
                    ("migrate-sarif", ["migrate", "--format", "sarif"]),
                ):
                    payload = (
                        sample_mig
                        if lbl.startswith("migrate")
                        else b"CREATE TABLE t (a INT NOT NULL, b DOUBLE PRECISION NOT NULL); SELECT a + b AS s FROM t;"
                    )
                    p = subprocess.run(
                        [str(bin_path), *cli_args],
                        input=payload,
                        capture_output=True,
                        timeout=30,
                        check=False,
                    )
                    p_out = p.stdout.decode("ascii", errors="replace")
                    if p.returncode not in (0, 1) or p.stderr != b"":
                        failures.append(
                            f"[4] runtime {lbl} failed rc={p.returncode} err={p.stderr!r}"
                        )
                    p_hits = SHORT_CODE_RE.findall(p_out)
                    if p_hits:
                        failures.append(
                            f"[4] runtime {lbl} output matched short codes: {p_hits}"
                        )

    # 5. Pinned fixture SHA-256 invariance & Cargo.lock zero external crates.
    fixtures_path = repo / "tests" / "fixtures.json"
    if not fixtures_path.is_file():
        failures.append("[5] missing tests/fixtures.json")
    else:
        actual_sha = hashlib.sha256(fixtures_path.read_bytes()).hexdigest()
        if actual_sha != PINNED_FIXTURES_SHA256:
            failures.append(
                f"[5] tests/fixtures.json SHA-256 mismatch: expected {PINNED_FIXTURES_SHA256}, got {actual_sha}"
            )
        if contract_py.is_file():
            contract_text = contract_py.read_bytes().decode("ascii", errors="replace")
            parsed_sha = extract_expected_fixtures_sha256(contract_text)
            if parsed_sha != PINNED_FIXTURES_SHA256 or parsed_sha != actual_sha:
                failures.append(
                    f"[5] EXPECTED_FIXTURES_SHA256 mismatch in tests/contract.py: got {parsed_sha!r}"
                )

    cargo_lock = repo / "Cargo.lock"
    if not cargo_lock.is_file():
        failures.append("[5] missing Cargo.lock")
    else:
        lock_err = validate_cargo_lock_zero_external(
            cargo_lock.read_bytes().decode("ascii", errors="replace")
        )
        if lock_err is not None:
            failures.append(f"[5] {lock_err}")

    # 6. LICENSE, Cargo.toml license metadata, and README.md presence.
    license_path = repo / "LICENSE"
    if not license_path.is_file():
        failures.append("[6] missing LICENSE")
    else:
        lic_text = license_path.read_bytes().decode("ascii", errors="replace")
        if MIT_PHRASE not in lic_text:
            failures.append("[6] LICENSE missing MIT permission clause")

    cargo_toml = repo / "Cargo.toml"
    if not cargo_toml.is_file():
        failures.append("[6] missing Cargo.toml")
    else:
        toml_text = cargo_toml.read_bytes().decode("ascii", errors="replace")
        if not validate_cargo_license(toml_text):
            failures.append('[6] Cargo.toml missing license = "MIT" under [package]')

    readme_path = repo / "README.md"
    if not readme_path.is_file():
        failures.append("[6] missing README.md")
    else:
        readme_text = readme_path.read_bytes().decode("ascii", errors="replace")
        if not readme_text.strip():
            failures.append("[6] README.md is empty")

    # 7. .gitignore /target/ guard.
    gitignore_path = repo / ".gitignore"
    if not gitignore_path.is_file():
        failures.append("[7] missing .gitignore")
    else:
        gi_lines = (
            gitignore_path.read_bytes().decode("ascii", errors="replace").splitlines()
        )
        if "/target/" not in gi_lines:
            failures.append("[7] .gitignore missing '/target/' entry")
    if git_mode:
        ign_proc = subprocess.run(
            ["git", "-C", str(repo), "check-ignore", "-q", "target/"],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if ign_proc.returncode != 0:
            failures.append(
                f"[7] git check-ignore -q target/ exited {ign_proc.returncode}"
            )

    # 8. AST zero-assert check over every discovered *.py file (works in both git & archive modes).
    py_paths = [p for p in rel_paths if p.endswith(".py")]
    if not py_paths:
        failures.append("[8] no Python files discovered for AST assert scan")
    for rel in py_paths:
        full = repo / rel
        py_text = full.read_bytes().decode("ascii", errors="replace")
        try:
            assert_lines = find_ast_assert_lines(py_text, filename=rel)
        except SyntaxError as exc:
            failures.append(f"[8] Python syntax error in {rel}: {exc}")
            continue
        if assert_lines:
            failures.append(
                f"[8] ast.Assert found in {rel} at lines {assert_lines} (forbidden: stripped under -O)"
            )

    return failures


def main(argv):
    parser = argparse.ArgumentParser(
        description="Repository release-hygiene checks for ddl-query-typecheck."
    )
    parser.add_argument(
        "--repo",
        default=str(Path(__file__).resolve().parent.parent),
        help="Path to repository root (default: parent of tests/)",
    )
    parser.add_argument(
        "--bin",
        dest="bin_path",
        default=None,
        help="Optional path to ddl-query-typecheck binary for contract stdout verification",
    )
    parser.add_argument(
        "--strict-public",
        action="store_true",
        help="Enforce strict public tree path allowlist checks",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in validator self-tests only",
    )
    args = parser.parse_args(argv)

    run_self_tests()
    print("OK self-tests")
    if args.self_test:
        return 0

    repo = Path(args.repo).resolve()
    bin_path = Path(args.bin_path).resolve() if args.bin_path is not None else None
    failures = check_repo(repo, bin_path, args.strict_public)
    if failures:
        for msg in failures:
            print(f"FAIL {msg}", file=sys.stderr)
        print(f"FAIL hygiene checks ({len(failures)} failures)", file=sys.stderr)
        return 1

    mode = "git" if is_git_repo(repo) else "archive"
    print(
        f"PASS ddl-query-typecheck hygiene mode={mode} "
        f"strict_public={args.strict_public} bin_checked={bin_path is not None}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
