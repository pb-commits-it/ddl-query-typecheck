# ddl-query-typecheck

A zero-dependency Rust CLI (`ddl-query-typecheck`, Rust edition 2021, `#![forbid(unsafe_code)]`, zero external crates in `Cargo.lock`) that folds bounded SQL DDL statements and typechecks a single `SELECT` query read from `stdin`, emitting compact ASCII JSON to `stdout`.

## Supported SQL Subset

Input consists of one or more DDL statements followed by one `SELECT` query, each terminated by `;`:

- **Lexical rules:** Case-insensitive ASCII keywords and unquoted identifiers (`[A-Za-z_][A-Za-z0-9_]*`, folded to lowercase); whitespace characters space, tab, CR, and LF; non-negative `i32` integer literals (`0..=2147483647`); single-quoted string literals containing only ASCII alphanumerics, space (`0x20`), and underscore (`_`).
- **DDL statements:**
  - `CREATE TABLE <name> (<col> <type> [NOT NULL], ...);`
  - `ALTER TABLE <name> ADD COLUMN <col> <type> [NOT NULL];`
  - Scalar column types: `INT` and `TEXT`. Columns are nullable (`optional`) unless declared `NOT NULL` (`required`).
- **Query (`SELECT`):**
  - Select items: `[<qualifier>.]<col> [AS <alias>]` or `COALESCE(<col_ref>, <col_ref> | <int_lit> | <str_lit>) AS <alias>` (`AS <alias>` is required on `COALESCE`).
  - `FROM <table> [AS <alias>]`
  - Optional single `INNER JOIN` or `LEFT JOIN` `<table> [AS <alias>] ON <lhs_ref> = <rhs_ref>`.
  - Join `ON` references must come from opposite sides of the join and share the same scalar type.
- **Nullability semantics:**
  - `INNER JOIN` marks both join-key columns referenced in `ON` as non-null (`"null":"never"`).
  - `LEFT JOIN` marks all columns of the right-hand relation binding as nullable (`"null":"maybe"`).
  - `COALESCE(first, second)` requires matching types for `first` and `second` and produces `"null":"never"` if either argument is non-null (literals are non-null).

## Deterministic Limits

- `stdin` size cap: `16,384` bytes (`input_limit` at byte offset `16384`).
- Word length cap (keywords and identifiers): `31` bytes (`word_limit`).
- Integer literals: non-negative `i32` (`0..=2147483647`, `integer_range`).
- DDL statements per input: `32` (`ddl_limit`).
- Columns per table: `32` (`column_limit`).
- Select items per query: `32` (`item_limit`).

## CLI and Exit Codes

`ddl-query-typecheck` accepts no CLI arguments, reads SQL from `stdin`, and writes one line of compact ASCII JSON to `stdout` (leaving `stderr` empty):

- **Exit `0`:** `{"columns":[...]}` on `stdout`, where each entry contains `"name"`, `"type"` (`"int"` or `"text"`), `"null"` (`"never"` or `"maybe"`), and `"source"` (`["ref", visible, base_table, base_col, "required"|"optional"]` or `["coalesce", <ref>, <ref> | ["lit", "int"|"text"]]`).
- **Exit `1`:** `{"error":"<code>","at":<byte_offset>}` on `stdout` for input-limit, lexical, syntax, schema-fold, binding, or typecheck diagnostics.
- **Exit `2`:** Unexpected CLI argument or `stdin`/`stdout` I/O failure.

Example:

```sh
printf '%s\n' \
  "CREATE TABLE parent (id INT NOT NULL, nick TEXT);" \
  "CREATE TABLE child (id INT NOT NULL, pid INT, tag TEXT NOT NULL);" \
  "SELECT p.id AS who, c.tag AS raw, COALESCE(c.tag, 'none') AS shown FROM parent AS p LEFT JOIN child AS c ON p.id = c.pid;" \
  | target/release/ddl-query-typecheck
```

Output:

```json
{"columns":[{"name":"who","type":"int","null":"never","source":["ref","p","parent","id","required"]},{"name":"raw","type":"text","null":"maybe","source":["ref","c","child","tag","required"]},{"name":"shown","type":"text","null":"never","source":["coalesce",["ref","c","child","tag","required"],["lit","text"]]}]}
```

## Build and Verification

Build the release binary offline using the locked manifest:

```sh
cargo build --release --locked --offline
```

Primary verification entry point is the offline Python 3 (standard library only) black-box contract suite:

```sh
python3 tests/contract.py
```

`tests/contract.py` checks 35 frozen contract cases in `tests/fixtures.json` (7 success cases and 28 diagnostic cases, repeated twice by default), a 4-world bag/value witness oracle (9 frozen bags across 6 join queries, 2 negative controls, and an inner-join first-key check), and deterministic boundary, error-precedence, string, CLI, and I/O checks (30 checks on Linux; 28 on hosts without `/dev/full`). It honors `--bin <path>` and `CARGO_TARGET_DIR` before falling back to `target/release/ddl-query-typecheck` and `target/debug/ddl-query-typecheck`.

Run the offline repository hygiene guard (Python 3 standard library only):

```sh
python3 tests/hygiene.py --bin target/release/ddl-query-typecheck
```

Note: `cargo test --locked --offline` compiles the crate and runs 0 Rust unit tests; functional verification lives in `tests/contract.py`.

## License

MIT (see `LICENSE`).
