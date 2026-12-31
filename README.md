# ddl-query-typecheck

A zero-dependency Rust CLI and library (`ddl-query-typecheck` `v0.2.0`, Rust edition `2021`, MSRV `1.85`, `#![forbid(unsafe_code)]`, zero external crates in `Cargo.lock`) for deterministic SQL DDL schema folding, PostgreSQL 14+ query type and nullability checking, implicit-coercion risk analysis, multi-step schema-migration breaking-change detection, and pure-ASCII JSON / OASIS SARIF 2.1.0 CI gating.

![Dual-mode architecture](docs/assets/architecture.svg)

## Dual-Mode CLI & Backward Compatibility

| Invocation | Mode | Exit `0` | Exit `1` | Exit `2` |
|---|---|---|---|---|
| `ddl-query-typecheck` (0 args, `stdin`) | Frozen v0.1 | `{"columns":[...]}` | `{"error":"...","at":N}` | I/O failure (empty `stderr`) |
| `ddl-query-typecheck <unknown>` or non-UTF-8 arg | Frozen v0.1 guard | never | never | Empty `stdout` & `stderr` |
| `ddl-query-typecheck check [opts]` | v0.2 Query Checker | Pure-ASCII JSON or SARIF 2.1.0 (complete, 0 blocking findings) | Incomplete analysis error OR blocking finding | Bad CLI flag/combination, file open/read error, or `stdout` write error |
| `ddl-query-typecheck migrate [opts]` | v0.2 Migration Analyzer | Pure-ASCII JSON or SARIF 2.1.0 (complete, 0 blocking findings) | Incomplete analysis error OR blocking hazard/impact | Bad CLI flag/combination, symlink in input path, file I/O error, or `stdout` write error |

The zero-argument `stdin` path runs the untouched v0.1 engine (`src/{parse,check,render}.rs`) against the frozen 35-case contract corpus (`tests/fixtures.json`).

## Reference Dialect: PostgreSQL 14+ (Bounded Subset)

All v0.2 type inference, aggregate return types, window nullability, coercion rules, and migration classifications follow **PostgreSQL 14+ semantics** with explicit fail-closed boundaries:

- **Modeled scalar types (`ScalarType`):**
  - `INT` / `INTEGER` / `INT4` (signed 32-bit)
  - `BIGINT` / `INT8` (signed 64-bit)
  - `REAL` / `FLOAT4` (IEEE-754 binary32, distinct from `DOUBLE PRECISION`)
  - `DOUBLE PRECISION` / `FLOAT` / `FLOAT8` (IEEE-754 binary64; bare `DOUBLE` is also accepted as an alias for `DOUBLE PRECISION`)
  - `NUMERIC` / `DECIMAL`, `NUMERIC(p)` (`1 <= p <= 1000`), `NUMERIC(p, s)` (`0 <= s <= p`)
  - `BOOL` / `BOOLEAN`
  - `TEXT`, unconstrained `VARCHAR` / `CHARACTER VARYING`, and bounded `VARCHAR(n)` (`1 <= n <= 10485760`)
  - `TIMESTAMP` / `TIMESTAMP WITHOUT TIME ZONE`
  - `TIMESTAMPTZ` / `TIMESTAMP WITH TIME ZONE`
- **Fail-closed unmodeled types (`DQT119`, always blocking):** Unmodeled types (`UUID`, `JSON`, `JSONB`, `DATE`, `TIME`, `INTERVAL`, `SMALLINT`, `CHAR(n)`, `SERIAL`, arrays `T[]`) and unsupported modifiers (`INT(11)`, `TEXT(50)`, `TIMESTAMP(6)`) fail closed with `DQT119` (`unsupported_type`); modifiers are never silently discarded.
- **Literals & context adaptation:**
  - Integer literals default to `int` (`i32`), `bigint` (`i64`), or unconstrained `numeric` (`> i64`); fixed-point decimals (`12.34`) and scientific literals (`1e3`) report PostgreSQL output type `numeric`; string literals (`'abc'`) report output type `text`.
  - Literal-derived precision/length metadata drives lossless context adaptation (so `bigint_col = 1` and `num_col = 10` pass `--strict-coercion` with zero warnings) without leaking synthetic modifiers into projected output types (`SELECT 12.34 AS x` -> `numeric`, `SELECT 'abc' AS y` -> `text`).
  - **Typed timestamp literals:**
    - `TIMESTAMP 'YYYY-MM-DD[ HH:MM:SS[.ffffff]]'` (space separator only, valid calendar date/time, no timezone offset).
    - `TIMESTAMPTZ 'YYYY-MM-DD[ HH:MM:SS[.ffffff]](Z|z|+HH:MM|-HH:MM)'` (and `TIMESTAMP WITH TIME ZONE '...'`, mandatory timezone suffix).
    - ISO `T` separators, `infinity`, short `+HH` offsets, invalid calendar dates, and mismatched timezone presence are rejected with incomplete-tier `DQT003`.
- **Supported DDL grammar (9 forms; all other statements fail closed with always-blocking `DQT008`):**
  1. `CREATE TABLE <name> (<col> <type> [NOT NULL | NULL] [DEFAULT <lit | NULL>], ...);`
  2. `ALTER TABLE <name> ADD COLUMN <col_def>;`
  3. `ALTER TABLE <name> DROP COLUMN <col>;`
  4. `ALTER TABLE <name> RENAME COLUMN <old> TO <new>;`
  5. `ALTER TABLE <name> RENAME TO <new>;`
  6. `ALTER TABLE <name> ALTER COLUMN <col> TYPE <type>;`
  7. `ALTER TABLE <name> ALTER COLUMN <col> SET NOT NULL;`
  8. `ALTER TABLE <name> ALTER COLUMN <col> DROP NOT NULL;`
  9. `DROP TABLE <name>;`
  - Transaction wrappers (`BEGIN`/`COMMIT`/`ROLLBACK`), `CREATE VIEW` (use `-- @query` sections in `migrate` to model views), indexes, constraints, `SET/DROP DEFAULT`, `TYPE ... USING`, multi-action comma-separated `ALTER TABLE`, `IF [NOT] EXISTS`, explicit window frame clauses (`ROWS`/`RANGE`/`GROUPS`), and DML fail closed with `DQT008`.
- **Queries, CTEs, joins, `WHERE` narrowing, aggregates, and windows:**
  - Non-recursive `WITH` CTEs (`WITH RECURSIVE` -> `DQT115`) bound once as virtual tables with PostgreSQL shadowing (`WITH t AS (SELECT ... FROM t)` resolves the inner `t` to base table `t`).
  - `INNER`, `LEFT [OUTER]`, `RIGHT [OUTER]`, `FULL [OUTER]`, and `CROSS` joins.
  - `WHERE` conjunctive null-narrowing keyed strictly by `(binding, column)` for direct column operands (`IS NOT NULL`, `NOT (col IS NULL)`, strict comparisons); `OR` narrows only the branch intersection.
  - PostgreSQL 14+ aggregates: `COUNT` -> `bigint/never`; `SUM(int) -> bigint`, `SUM(bigint|numeric) -> numeric`, `SUM(real) -> real`, `SUM(double precision) -> double precision`; `AVG(int|bigint|numeric) -> numeric`, `AVG(real|double precision) -> double precision`; `MIN`/`MAX` preserve type; all non-`COUNT` aggregates are `maybe`.
  - Window functions over default partition/range frame: `ROW_NUMBER`/`RANK`/`DENSE_RANK`/`COUNT` (`bigint/never`), `FIRST_VALUE`/`LAST_VALUE`/window aggregates (preserve argument non-nullability; `OVER (...)` calls never trigger `DQT112` grouping errors), and `LAG`/`LEAD(e [, off [, def]])` where `off` must be `int` or `NULL` (no implicit `bigint -> int` cast), 3-arg result type is the PostgreSQL `anycompatible` common type of `(e, def)`, and 3-arg result is `never` iff all three of `(e, off, def)` are `never`.
  - Valid UTF-8 is accepted inside `--` line comments, `/* ... */` nested block comments, and `'...'` string literals; keywords and identifiers are ASCII; invalid UTF-8 or stray non-ASCII bytes fail with `DQT003`.

## v0.2 `check` Subcommand & Coercion Diagnostics (`DQT301..DQT311`)

```sh
printf '%s\n' \
  "CREATE TABLE orders (id BIGINT NOT NULL, amt NUMERIC(10, 2) NOT NULL, ts TIMESTAMPTZ NOT NULL);" \
  "SELECT id, amt, LAG(amt, 1, 0.00) OVER (ORDER BY id) AS prev_amt FROM orders WHERE id = 1 AND ts >= TIMESTAMPTZ '2026-01-01 00:00:00Z';" \
  | target/release/ddl-query-typecheck check --strict-coercion
```

Options:
- `--file <path>`: read SQL from file using bounded `take(max_bytes + 1)` I/O (defaults to `stdin`).
- `--artifact <uri>`: caller-supplied RFC 3986 URI validated without re-encoding `%` (defaults to RFC 3986 percent-encoded `--file` path with `./` prefix if a relative first segment contains `:`, or `"stdin.sql"`).
- `--format json|sarif`: compact pure-ASCII JSON (default) or OASIS SARIF 2.1.0.
- `--strict-coercion`: escalates `DQT301..DQT311` warnings to blocking errors (`"escalated": true`, SARIF `level: "error"`). Rejected with exit `2` if combined with `--fail-on none`.
- `--fail-on error|breaking|warning|none`: applies to analysis findings only; analysis-incomplete errors (`DQT001..DQT006`, `DQT008`, `DQT009`, `DQT119`, `DQT200`) always exit `1`.
- `--max-depth <1..=128>` (default `64`), `--max-bytes <1..=1048576>` (default `262144`).

Coercion rules cover all 8 SQL coercion sites (comparisons/join `ON`, arithmetic/`||`, `COALESCE`, `NULLIF`, `CASE` branches, `LAG`/`LEAD` default, `CAST`, and DDL `DEFAULT`):

| Rule | Code | Summary |
|---|---|---|
| `DQT301` | `implicit_numeric_widening` | Lossless non-adaptive cross-type promotion (flags column-promoted index defeat) |
| `DQT302` | `lossy_string_cast` | `CAST` from `text`/`varchar` to numeric, bool, or temporal type |
| `DQT303` | `narrowing_explicit_cast` | Narrowing or precision-losing `CAST` (including `BIGINT -> DOUBLE/REAL`, `INT -> REAL`, `DOUBLE -> REAL`, modifier narrowing) |
| `DQT304` | `nullable_join_key` | `JOIN ON` equality referencing a nullable column |
| `DQT305` | `nullable_predicate_trap` | Nullable `<>`, `NOT (col = ...)`, or direct `= NULL` / `<> NULL` three-valued logic trap |
| `DQT306` | `nullable_arithmetic_propagation` | Arithmetic or `||` with a nullable operand |
| `DQT307` | `mixed_case_branch_promotion` | `CASE` branches relying on lossless implicit widening |
| `DQT308` | `redundant_coalesce_nonnull` | Non-final `COALESCE` argument already guaranteed non-null |
| `DQT309` | `implicit_precision_loss` | Lossy implicit numeric promotion (`BIGINT`/`NUMERIC` with `REAL`/`DOUBLE`, `INT` with `REAL`) or lossy `DEFAULT` literal |
| `DQT310` | `timestamp_timezone_coercion` | Mixing or casting `TIMESTAMP` and `TIMESTAMPTZ` (session `TimeZone`-dependent) |
| `DQT311` | `integer_division_truncation` | `INT / INT` or `BIGINT / BIGINT` truncation toward zero |

## v0.2 `migrate` Subcommand

![Multi-step migration impact replay](docs/assets/migration-impact.svg)

`migrate` replays ordered schema transitions `S0 -> S1 -> ... -> Sk`, classifies DDL hazards (`DQT201..DQT208`), and diffs query contracts step-by-step (`DQT211..DQT215`) with first-appearance attribution.

### Single-Stream Bundle Mode (`stdin` or `--file <path>`)

Sections are recognized by the lexer from line-start `-- @<kind> <id>` comments outside strings and block comments in strict order `@schema -> @migration* -> @query*` (`<id>` matching `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`; malformed layouts fail closed with `DQT009`):

```sh
cat <<'SQL' | target/release/ddl-query-typecheck migrate --format sarif
-- @schema app
CREATE TABLE users (id INT NOT NULL, email TEXT NOT NULL);
-- @migration 001_expand
ALTER TABLE users ADD COLUMN bio TEXT;
-- @query list_users
SELECT id, email FROM users;
SQL
```

### Multi-File Mode (`--schema <file> --migrations <file-or-dir> [--queries <file>]`)

- Enforces an aggregate `--max-bytes` ceiling across all files (`DQT001` on overflow) and rejects symlinks or `--artifact`/`--file` conflicts with exit `2`.
- When `--migrations` is a **directory**: collects regular lowercase `*.sql` files non-recursively, sorts in deterministic version-aware natural order (`2_add.sql` before `10_drop.sql`), maps each filename stem to `<step_id>`, and reports any non-`*.sql` entry (e.g. `0003_x.SQL`) as blocking `DQT009` instead of silently skipping it.
- When `--migrations` is a **single file**: sections may be delimited by `-- @migration <step_id>` directives, or a directive-free file forms one migration step named by its filename stem.
- When `--queries` is given: queries may be delimited by `-- @query <query_id>` directives, or semicolon-terminated `SELECT`/`WITH` statements receive deterministic IDs `q001`, `q002`, ...

### Migration Policy Highlights

- `ADD COLUMN ... NOT NULL` with no `DEFAULT` or `DEFAULT NULL` on an existing table -> blocking `DQT201` (including after a table rename in the same step).
- Lossy, narrowing, modifier-shrinking, or timezone-shifting `ALTER COLUMN ... TYPE` (`NUMERIC -> DOUBLE/REAL`, `BIGINT -> DOUBLE/REAL`, `INT -> REAL`, `DOUBLE -> REAL`, `VARCHAR(64) -> VARCHAR(32)`, `TIMESTAMP <-> TIMESTAMPTZ`) -> blocking `DQT205`.
- Pure trailing column append through `SELECT *` / `alias.*` with an identical prefix contract -> warning `DQT215` (non-blocking under default `--fail-on breaking`; escalated to blocking under `--dual-read` or `--fail-on warning`). Removal, rename, reorder, or type/modifier change -> blocking `DQT213`. Combining `--dual-read` or `--strict-coercion` with `--fail-on none` is rejected with exit `2`.
- Baseline query parse or typecheck failures (including `WITH RECURSIVE`, `NULLIF` arity errors, and invalid window placements) emit always-blocking incomplete-tier `DQT200` (`origin: "baseline"`, SARIF `executionSuccessful: false`) while still replaying and reporting migration DDL hazards (`DQT201..DQT208`) and valid queries.
- Pre-existing baseline coercion warnings at `S0` are tagged `origin: "baseline"` and do not fail `migrate --strict-coercion`; only new per-step regressions (`DQT214`) escalate under `--strict-coercion`.

## SARIF 2.1.0, UTF-8 Spans & Anti-DoS Limits

- **UTF-8 / UTF-16 Spans:** Every diagnostic emits `byteOffset`/`byteLength` (UTF-8 bytes) alongside 1-based `startLine`/`startColumn`/`endLine`/`endColumn` measured in UTF-16 code units (`column_kind` / `run.columnKind = "utf16CodeUnits"`).
- **Zero-Length Regions & EOF Clamping:** Insertion-point regions (`byteLength == 0`) always emit `endLine == startLine` and `endColumn == startColumn` per OASIS SARIF 2.1.0 Sec. 3.30.8. EOF past a trailing newline clamps `(startLine, startColumn)` and `byteOffset` together to the end of the last physical line.
- **Deterministic Fingerprints & Honest Invocations:** Each SARIF result includes a deterministic `h`-prefixed 16-hex FNV-1a-64 `partialFingerprints["ddlQueryTypecheck/v1"]`. Analysis-incomplete errors set `executionSuccessful: false` and emit `toolExecutionNotifications`.
- **Hard Anti-DoS Ceilings (`src/v2/limits.rs`):**
  - Input bytes: default `262,144`, hard cap `1,048,576` (`DQT001`)
  - Tokens: `32,768`; word length: `64` bytes (`DQT002`)
  - Nesting & AST height: default `64`, hard cap `128` (`DQT004`) with flat n-ary left-to-right chains (`+`/`-`, `*`/`/`, `||`, `AND`, `OR`), depth-guarded precedence climbing, iterative explicit-stack CTE parsing/checking, and iterative `Expr::Drop` / `SelectQuery::Drop` (verified on 1 MiB stacks in both debug and release builds)
  - AST nodes: `16,384` (`check`), `65,536` (`migrate`) (`DQT005`)
  - Catalog & query bounds: `256` tables, `128` columns/table, `32` CTEs per `WITH` clause (bound once; nested `WITH` depth bounded by `--max-depth <= 128`), `16` joins, `256` expanded select items (enforced post-star-expansion), `256` migration steps, `256` queries, `4,194,304` migration work units (`256 x 256 x 64`, calibrated empirically so a 256-step x 256-query 4-predicate `WHERE` bundle uses 1,245,184 units / 29.7% of budget in ~68 ms; `DQT005` on breach)
  - Diagnostics: `1,024` blocking-first truncation preserving untruncated `blocking_count` + `DQT007` note.

## Measured Offline Benchmarks (`scripts/bench.py --check-perf`)

Measured offline on Linux x86_64 (`cargo build --release --locked --offline`, 9 repeats per workload, byte-identical repeat outputs):

| Workload | Input Bytes | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|
| `check_200t_2000c_json` (200 tables, 2,000 cols, CTEs + windows) | 53,929 | 1.70 | 1.97 |
| `check_200t_2000c_sarif` (200 tables, 2,000 cols, SARIF 2.1.0) | 53,929 | 1.38 | 2.43 |
| `migrate_50s_50q_json` (50 tables, 50 steps, 50 window queries) | 19,926 | 2.55 | 2.66 |
| `migrate_50s_50q_sarif` (50 tables, 50 steps, 50 window queries) | 19,926 | 2.45 | 3.00 |
| `migrate_256s_256q_where4_json` (256 steps, 256 4-pred `WHERE` queries, 1,245,184 work units) | 36,849 | 68.47 | 69.78 |
| `scale_100t_json` (100 tables, 1,000 cols) | 27,229 | 0.91 | 2.05 |

Linear scaling (`check_200t / check_100t` p50 ratio): `1.87x`.

## Offline Build & Verification

Run the complete fail-closed offline verification suite (fmt, clippy `-D warnings`, Rust tests, MSRV `1.85.0` tests/build, v0.1 contract suite, v0.2 contract & PostgreSQL 14+ witness oracle, adversarial anti-DoS fuzz suite, AST zero-`assert` hygiene guard, and deterministic benchmark smoke test):

```sh
./scripts/verify.sh
```

Require MSRV `1.85.0` and strict public-tree allowlist enforcement:

```sh
REQUIRE_MSRV=1 STRICT_PUBLIC=1 ./scripts/verify.sh
```

Opt-in performance threshold check:

```sh
python3 -I -B scripts/bench.py --check-perf
```

## License

MIT (see `LICENSE`).
