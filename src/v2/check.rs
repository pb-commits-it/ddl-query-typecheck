use std::collections::{BTreeMap, BTreeSet};

use crate::v2::ast::{
    CheckDocument, CmpOp, ColDef, DdlStmt, DefaultExpr, Expr, Ident, JoinKind, Literal, MulOp,
    ScalarType, SelectItem, SelectQuery, UnaryOp,
};
use crate::v2::coercion::{CoercionSink, CompareSite};
use crate::v2::limits::{
    with_depth as guard_depth, MAX_COLS_PER_TABLE, MAX_SELECT_ITEMS, MAX_TABLES,
};
use crate::v2::span::{Diagnostic, LineIndex, RawSpan, RuleTier, Severity};

pub type DiagResult<T> = Result<T, Box<Diagnostic>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnSchema {
    pub name: String,
    pub ty: ScalarType,
    pub required: bool,
    pub has_default: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSchema {
    pub name: String,
    pub cols: Vec<ColumnSchema>,
    pub is_cte: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemaCatalog {
    pub tables: BTreeMap<String, TableSchema>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputCol {
    pub name: String,
    pub ty: ScalarType,
    pub fact_never: bool,
    pub from_star: bool,
}

#[derive(Debug, Clone)]
pub struct BoundCol {
    pub name: String,
    pub ty: ScalarType,
    pub declared_required: bool,
    pub fact_never: bool,
}

#[derive(Debug, Clone)]
pub struct Binding {
    pub visible: String,
    pub base_table: String,
    pub cols: Vec<BoundCol>,
}

#[derive(Debug, Clone)]
pub struct ExprType {
    pub ty: ScalarType,
    pub never: bool,
    pub lit_meta: Option<LitMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LitMeta {
    Int {
        val_i128: Option<i128>,
        int_digits: u16,
    },
    Decimal {
        int_digits: u16,
        scale: u16,
    },
    Scientific,
    Text {
        char_len: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConversionKind {
    Identity,
    LosslessWidening,
    LossyNumericOrNarrowing,
    TimezoneShift,
    Incompatible,
}

/// Classify a conversion `from -> to` per PostgreSQL 14+ lossless vs lossy matrix.
pub fn classify_conversion(from: ScalarType, to: ScalarType) -> ConversionKind {
    if from == to {
        return ConversionKind::Identity;
    }
    match (from, to) {
        // Strictly lossless numeric widening
        (ScalarType::Int, ScalarType::BigInt | ScalarType::Double) => {
            ConversionKind::LosslessWidening
        }
        (ScalarType::Int, ScalarType::Numeric { spec: None }) => ConversionKind::LosslessWidening,
        (ScalarType::Int, ScalarType::Numeric { spec: Some((p, s)) }) => {
            if p.saturating_sub(s) >= 10 {
                ConversionKind::LosslessWidening
            } else {
                ConversionKind::LossyNumericOrNarrowing
            }
        }
        (ScalarType::BigInt, ScalarType::Numeric { spec: None }) => {
            ConversionKind::LosslessWidening
        }
        (ScalarType::BigInt, ScalarType::Numeric { spec: Some((p, s)) }) => {
            if p.saturating_sub(s) >= 19 {
                ConversionKind::LosslessWidening
            } else {
                ConversionKind::LossyNumericOrNarrowing
            }
        }
        (ScalarType::Real, ScalarType::Double) => ConversionKind::LosslessWidening,
        (ScalarType::Numeric { spec: Some(_) }, ScalarType::Numeric { spec: None }) => {
            ConversionKind::LosslessWidening
        }
        (
            ScalarType::Numeric {
                spec: Some((p1, s1)),
            },
            ScalarType::Numeric {
                spec: Some((p2, s2)),
            },
        ) => {
            let int1 = p1.saturating_sub(s1);
            let int2 = p2.saturating_sub(s2);
            if s2 >= s1 && int2 >= int1 {
                ConversionKind::LosslessWidening
            } else {
                ConversionKind::LossyNumericOrNarrowing
            }
        }
        // Strictly lossless text widening
        (ScalarType::Text { max_len: Some(_) }, ScalarType::Text { max_len: None }) => {
            ConversionKind::LosslessWidening
        }
        (
            ScalarType::Text {
                max_len: Some(len_a),
            },
            ScalarType::Text {
                max_len: Some(len_b),
            },
        ) => {
            if len_b >= len_a {
                ConversionKind::LosslessWidening
            } else {
                ConversionKind::LossyNumericOrNarrowing
            }
        }
        // Narrowing text
        (ScalarType::Text { max_len: None }, ScalarType::Text { max_len: Some(_) }) => {
            ConversionKind::LossyNumericOrNarrowing
        }
        // Lossy / narrowing numeric conversions
        (ScalarType::BigInt, ScalarType::Int | ScalarType::Real | ScalarType::Double)
        | (ScalarType::Int, ScalarType::Real)
        | (
            ScalarType::Double,
            ScalarType::Real | ScalarType::Int | ScalarType::BigInt | ScalarType::Numeric { .. },
        )
        | (ScalarType::Real, ScalarType::Int | ScalarType::BigInt | ScalarType::Numeric { .. })
        | (
            ScalarType::Numeric { .. },
            ScalarType::Int | ScalarType::BigInt | ScalarType::Real | ScalarType::Double,
        )
        | (ScalarType::Numeric { spec: None }, ScalarType::Numeric { spec: Some(_) }) => {
            ConversionKind::LossyNumericOrNarrowing
        }
        // Timezone shift
        (ScalarType::Timestamp, ScalarType::Timestamptz)
        | (ScalarType::Timestamptz, ScalarType::Timestamp) => ConversionKind::TimezoneShift,
        _ => ConversionKind::Incompatible,
    }
}

/// Binary expression common-type resolution under PostgreSQL 14+ semantics.
/// Returns `Some(common_type)` or `None` for incompatible families.
pub fn common_type(a: ScalarType, b: ScalarType) -> Option<ScalarType> {
    if a == ScalarType::Null {
        return Some(b);
    }
    if b == ScalarType::Null {
        return Some(a);
    }
    if a == b {
        return Some(a);
    }
    match (a, b) {
        (ScalarType::Numeric { .. }, ScalarType::Numeric { .. }) => {
            Some(ScalarType::Numeric { spec: None })
        }
        (ScalarType::Text { .. }, ScalarType::Text { .. }) => {
            Some(ScalarType::Text { max_len: None })
        }
        (ScalarType::Int, ScalarType::BigInt) | (ScalarType::BigInt, ScalarType::Int) => {
            Some(ScalarType::BigInt)
        }
        (ScalarType::Int | ScalarType::BigInt, ScalarType::Numeric { .. })
        | (ScalarType::Numeric { .. }, ScalarType::Int | ScalarType::BigInt) => {
            Some(ScalarType::Numeric { spec: None })
        }
        (ScalarType::Real, ScalarType::Double)
        | (ScalarType::Double, ScalarType::Real)
        | (ScalarType::Int, ScalarType::Double)
        | (ScalarType::Double, ScalarType::Int)
        | (ScalarType::Int, ScalarType::Real)
        | (ScalarType::Real, ScalarType::Int)
        | (
            ScalarType::BigInt | ScalarType::Numeric { .. },
            ScalarType::Real | ScalarType::Double,
        )
        | (
            ScalarType::Real | ScalarType::Double,
            ScalarType::BigInt | ScalarType::Numeric { .. },
        ) => Some(ScalarType::Double),
        (ScalarType::Timestamp, ScalarType::Timestamptz)
        | (ScalarType::Timestamptz, ScalarType::Timestamp) => Some(ScalarType::Timestamptz),
        _ => None,
    }
}

/// Check whether a literal can adapt to a target type without type error (used by both
/// typechecker and coercion analyzer). Returns `Some(lossless)` or `None` if incompatible.
pub fn literal_fits_type(
    meta: &LitMeta,
    default_ty: ScalarType,
    target: ScalarType,
) -> Option<bool> {
    match (meta, target) {
        (
            LitMeta::Int {
                val_i128,
                int_digits,
            },
            ScalarType::Int,
        ) => match val_i128 {
            Some(v) if *v >= i128::from(i32::MIN) && *v <= i128::from(i32::MAX) => Some(true),
            _ => {
                let _ = int_digits;
                Some(false)
            }
        },
        (LitMeta::Int { val_i128, .. }, ScalarType::BigInt) => match val_i128 {
            Some(v) if *v >= i128::from(i64::MIN) && *v <= i128::from(i64::MAX) => Some(true),
            _ => Some(false),
        },
        (LitMeta::Int { int_digits, .. }, ScalarType::Numeric { spec }) => match spec {
            None => Some(true),
            Some((p, s)) => Some(*int_digits <= p.saturating_sub(s)),
        },
        (LitMeta::Int { val_i128, .. }, ScalarType::Double) => match val_i128 {
            Some(v) if v.unsigned_abs() <= (1u128 << 53) => Some(true),
            _ => Some(false),
        },
        (LitMeta::Int { val_i128, .. }, ScalarType::Real) => match val_i128 {
            Some(v) if v.unsigned_abs() <= (1u128 << 24) => Some(true),
            _ => Some(false),
        },
        (LitMeta::Decimal { int_digits, scale }, ScalarType::Numeric { spec }) => match spec {
            None => Some(true),
            Some((p, s)) => Some(*scale <= s && *int_digits <= p.saturating_sub(s)),
        },
        (
            LitMeta::Decimal { .. },
            ScalarType::Int | ScalarType::BigInt | ScalarType::Real | ScalarType::Double,
        ) => Some(false),
        (LitMeta::Scientific, ScalarType::Numeric { spec: None }) => Some(true),
        (
            LitMeta::Scientific,
            ScalarType::Int
            | ScalarType::BigInt
            | ScalarType::Real
            | ScalarType::Double
            | ScalarType::Numeric { spec: Some(_) },
        ) => Some(false),
        (LitMeta::Text { char_len }, ScalarType::Text { max_len }) => match max_len {
            None => Some(true),
            Some(limit) => Some(*char_len <= limit),
        },
        _ => {
            if default_ty == target {
                Some(true)
            } else {
                None
            }
        }
    }
}

pub fn check_default_type(
    col_ty: ScalarType,
    required: bool,
    def: &DefaultExpr,
    allow_null_on_not_null: bool,
) -> Result<(), (&'static str, &'static str, String)> {
    if matches!(def.lit, Literal::Null) {
        if required && !allow_null_on_not_null {
            return Err((
                "DQT109",
                "type_mismatch",
                "NOT NULL column cannot have DEFAULT NULL".to_string(),
            ));
        }
        return Ok(());
    }
    let def_ty = def.lit.default_output_type(def.negated);
    if def_ty == col_ty {
        return Ok(());
    }
    // Check compatibility
    match (def_ty, col_ty) {
        (a, b) if a.is_numeric() && b.is_numeric() => Ok(()),
        (ScalarType::Text { .. }, ScalarType::Text { .. }) => Ok(()),
        (ScalarType::Timestamp, ScalarType::Timestamptz)
        | (ScalarType::Timestamptz, ScalarType::Timestamp) => Ok(()),
        _ => Err((
            "DQT109",
            "type_mismatch",
            format!(
                "DEFAULT literal of type '{}' is incompatible with column type '{}'",
                def_ty.display_name(),
                col_ty.display_name()
            ),
        )),
    }
}

pub fn apply_ddl(
    catalog: &mut SchemaCatalog,
    ddl: &DdlStmt,
    line_index: &LineIndex,
    input: &[u8],
    artifact: &str,
    allow_add_not_null_default_null: bool,
) -> DiagResult<()> {
    let make_err = |rule_id: &'static str, code: &'static str, msg: String, raw: RawSpan| {
        Box::new(Diagnostic::new(
            rule_id,
            code,
            Severity::Error,
            if rule_id == "DQT005" {
                RuleTier::Incomplete
            } else {
                RuleTier::Finding
            },
            msg,
            artifact,
            line_index.resolve(input, raw),
        ))
    };

    match ddl {
        DdlStmt::CreateTable { table, cols, .. } => {
            if catalog.tables.len() >= MAX_TABLES {
                return Err(make_err(
                    "DQT005",
                    "budget_limit",
                    format!("table count exceeded maximum of {MAX_TABLES}"),
                    table.span,
                ));
            }
            if catalog.tables.contains_key(&table.name) {
                return Err(make_err(
                    "DQT101",
                    "duplicate_table",
                    format!("table '{}' already exists", table.name),
                    table.span,
                ));
            }
            let mut schema_cols: Vec<ColumnSchema> = Vec::with_capacity(cols.len());
            let mut seen = BTreeSet::new();
            for col in cols {
                if schema_cols.len() >= MAX_COLS_PER_TABLE {
                    return Err(make_err(
                        "DQT005",
                        "budget_limit",
                        format!(
                            "column count in table '{}' exceeded maximum of {MAX_COLS_PER_TABLE}",
                            table.name
                        ),
                        col.name.span,
                    ));
                }
                if !seen.insert(col.name.name.clone()) {
                    return Err(make_err(
                        "DQT103",
                        "duplicate_column",
                        format!(
                            "duplicate column '{}' in table '{}'",
                            col.name.name, table.name
                        ),
                        col.name.span,
                    ));
                }
                if let Some(def) = &col.default {
                    if let Err((rid, code, msg)) =
                        check_default_type(col.ty, col.required(), def, false)
                    {
                        return Err(make_err(rid, code, msg, def.span));
                    }
                }
                schema_cols.push(col_def_to_schema(col));
            }
            catalog.tables.insert(
                table.name.clone(),
                TableSchema {
                    name: table.name.clone(),
                    cols: schema_cols,
                    is_cte: false,
                },
            );
            Ok(())
        }
        DdlStmt::AlterAddColumn { table, col, .. } => {
            let Some(existing) = catalog.tables.get_mut(&table.name) else {
                return Err(make_err(
                    "DQT102",
                    "unknown_table",
                    format!("unknown table '{}'", table.name),
                    table.span,
                ));
            };
            if existing.cols.len() >= MAX_COLS_PER_TABLE {
                return Err(make_err(
                    "DQT005",
                    "budget_limit",
                    format!(
                        "column count in table '{}' exceeded maximum of {MAX_COLS_PER_TABLE}",
                        table.name
                    ),
                    col.name.span,
                ));
            }
            if existing.cols.iter().any(|c| c.name == col.name.name) {
                return Err(make_err(
                    "DQT103",
                    "duplicate_column",
                    format!(
                        "duplicate column '{}' in table '{}'",
                        col.name.name, table.name
                    ),
                    col.name.span,
                ));
            }
            if let Some(def) = &col.default {
                if let Err((rid, code, msg)) =
                    check_default_type(col.ty, col.required(), def, allow_add_not_null_default_null)
                {
                    return Err(make_err(rid, code, msg, def.span));
                }
            }
            existing.cols.push(col_def_to_schema(col));
            Ok(())
        }
        DdlStmt::AlterDropColumn { table, col, .. } => {
            let Some(existing) = catalog.tables.get_mut(&table.name) else {
                return Err(make_err(
                    "DQT102",
                    "unknown_table",
                    format!("unknown table '{}'", table.name),
                    table.span,
                ));
            };
            let Some(pos) = existing.cols.iter().position(|c| c.name == col.name) else {
                return Err(make_err(
                    "DQT104",
                    "unknown_column",
                    format!("unknown column '{}' in table '{}'", col.name, table.name),
                    col.span,
                ));
            };
            existing.cols.remove(pos);
            Ok(())
        }
        DdlStmt::AlterRenameColumn {
            table, from, to, ..
        } => {
            let Some(existing) = catalog.tables.get_mut(&table.name) else {
                return Err(make_err(
                    "DQT102",
                    "unknown_table",
                    format!("unknown table '{}'", table.name),
                    table.span,
                ));
            };
            let Some(pos) = existing.cols.iter().position(|c| c.name == from.name) else {
                return Err(make_err(
                    "DQT104",
                    "unknown_column",
                    format!("unknown column '{}' in table '{}'", from.name, table.name),
                    from.span,
                ));
            };
            if from.name != to.name && existing.cols.iter().any(|c| c.name == to.name) {
                return Err(make_err(
                    "DQT103",
                    "duplicate_column",
                    format!(
                        "column '{}' already exists in table '{}'",
                        to.name, table.name
                    ),
                    to.span,
                ));
            }
            existing.cols[pos].name = to.name.clone();
            Ok(())
        }
        DdlStmt::AlterRenameTable { table, to, .. } => {
            if !catalog.tables.contains_key(&table.name) {
                return Err(make_err(
                    "DQT102",
                    "unknown_table",
                    format!("unknown table '{}'", table.name),
                    table.span,
                ));
            }
            if table.name != to.name && catalog.tables.contains_key(&to.name) {
                return Err(make_err(
                    "DQT101",
                    "duplicate_table",
                    format!("table '{}' already exists", to.name),
                    to.span,
                ));
            }
            if let Some(mut tbl) = catalog.tables.remove(&table.name) {
                tbl.name = to.name.clone();
                catalog.tables.insert(to.name.clone(), tbl);
            }
            Ok(())
        }
        DdlStmt::AlterColumnType {
            table,
            col,
            new_type,
            ..
        } => {
            let Some(existing) = catalog.tables.get_mut(&table.name) else {
                return Err(make_err(
                    "DQT102",
                    "unknown_table",
                    format!("unknown table '{}'", table.name),
                    table.span,
                ));
            };
            let Some(c) = existing.cols.iter_mut().find(|c| c.name == col.name) else {
                return Err(make_err(
                    "DQT104",
                    "unknown_column",
                    format!("unknown column '{}' in table '{}'", col.name, table.name),
                    col.span,
                ));
            };
            c.ty = *new_type;
            Ok(())
        }
        DdlStmt::AlterColumnSetNotNull { table, col, .. } => {
            let Some(existing) = catalog.tables.get_mut(&table.name) else {
                return Err(make_err(
                    "DQT102",
                    "unknown_table",
                    format!("unknown table '{}'", table.name),
                    table.span,
                ));
            };
            let Some(c) = existing.cols.iter_mut().find(|c| c.name == col.name) else {
                return Err(make_err(
                    "DQT104",
                    "unknown_column",
                    format!("unknown column '{}' in table '{}'", col.name, table.name),
                    col.span,
                ));
            };
            c.required = true;
            Ok(())
        }
        DdlStmt::AlterColumnDropNotNull { table, col, .. } => {
            let Some(existing) = catalog.tables.get_mut(&table.name) else {
                return Err(make_err(
                    "DQT102",
                    "unknown_table",
                    format!("unknown table '{}'", table.name),
                    table.span,
                ));
            };
            let Some(c) = existing.cols.iter_mut().find(|c| c.name == col.name) else {
                return Err(make_err(
                    "DQT104",
                    "unknown_column",
                    format!("unknown column '{}' in table '{}'", col.name, table.name),
                    col.span,
                ));
            };
            c.required = false;
            Ok(())
        }
        DdlStmt::DropTable { table, .. } => {
            if catalog.tables.remove(&table.name).is_none() {
                return Err(make_err(
                    "DQT102",
                    "unknown_table",
                    format!("unknown table '{}'", table.name),
                    table.span,
                ));
            }
            Ok(())
        }
    }
}

fn col_def_to_schema(col: &ColDef) -> ColumnSchema {
    let has_non_null_default = matches!(
        &col.default,
        Some(d) if !matches!(d.lit, Literal::Null)
    );
    ColumnSchema {
        name: col.name.name.clone(),
        ty: col.ty,
        required: col.required(),
        has_default: has_non_null_default,
    }
}

pub fn check_document(
    doc: &CheckDocument,
    line_index: &LineIndex,
    input: &[u8],
    artifact: &str,
    max_depth: usize,
) -> DiagResult<(Vec<OutputCol>, Vec<Diagnostic>)> {
    let mut catalog = SchemaCatalog::default();
    for ddl in &doc.ddls {
        apply_ddl(&mut catalog, ddl, line_index, input, artifact, false)?;
    }
    let mut sink = CoercionSink::new(line_index, input, artifact);
    sink.check_ddl_defaults(&doc.ddls);
    let cols = check_query_with_sink(
        &catalog, &doc.query, line_index, input, artifact, max_depth, &mut sink,
    )?;
    Ok((cols, sink.into_diagnostics()))
}

pub fn check_query_against_catalog(
    catalog: &SchemaCatalog,
    query: &SelectQuery,
    line_index: &LineIndex,
    input: &[u8],
    artifact: &str,
    max_depth: usize,
) -> DiagResult<(Vec<OutputCol>, Vec<Diagnostic>)> {
    let mut sink = CoercionSink::new(line_index, input, artifact);
    let cols = check_query_with_sink(
        catalog, query, line_index, input, artifact, max_depth, &mut sink,
    )?;
    Ok((cols, sink.into_diagnostics()))
}

fn check_query_with_sink<'a>(
    catalog: &'a SchemaCatalog,
    query: &SelectQuery,
    line_index: &'a LineIndex,
    input: &'a [u8],
    artifact: &'a str,
    max_depth: usize,
    coercion: &mut CoercionSink<'a>,
) -> DiagResult<Vec<OutputCol>> {
    let mut checker = QueryChecker {
        base_catalog: catalog,
        line_index,
        input,
        artifact,
        depth: 0,
        max_depth,
        coercion,
    };
    checker.check_query(query, &BTreeMap::new(), false)
}

struct QueryChecker<'a, 'b> {
    base_catalog: &'a SchemaCatalog,
    line_index: &'a LineIndex,
    input: &'a [u8],
    artifact: &'a str,
    depth: usize,
    max_depth: usize,
    coercion: &'b mut CoercionSink<'a>,
}

#[derive(Clone, Copy)]
struct ExprCtx<'a> {
    bindings: &'a [Binding],
    allow_agg: bool,
    allow_win: bool,
    in_agg: bool,
    in_win: bool,
    in_join_on: bool,
    is_grouped: bool,
    grouped_cols: &'a BTreeSet<(usize, usize)>,
    output_aliases: Option<&'a BTreeMap<String, (ScalarType, bool)>>,
}

impl<'a> QueryChecker<'a, '_> {
    fn err(
        &self,
        rule_id: &'static str,
        code: &'static str,
        msg: String,
        raw: RawSpan,
    ) -> Box<Diagnostic> {
        let tier = if matches!(rule_id, "DQT004" | "DQT005" | "DQT006") {
            RuleTier::Incomplete
        } else {
            RuleTier::Finding
        };
        Box::new(Diagnostic::new(
            rule_id,
            code,
            Severity::Error,
            tier,
            msg,
            self.artifact,
            self.line_index.resolve(self.input, raw),
        ))
    }

    fn with_depth<T, F>(&mut self, span: RawSpan, f: F) -> DiagResult<T>
    where
        F: FnOnce(&mut Self) -> DiagResult<T>,
    {
        let max_depth = self.max_depth;
        let line_index = self.line_index;
        let input = self.input;
        let artifact = self.artifact;
        let mut depth = self.depth;
        let res = guard_depth(
            &mut depth,
            max_depth,
            || {
                Box::new(Diagnostic::new(
                    "DQT004",
                    "depth_limit",
                    Severity::Error,
                    RuleTier::Incomplete,
                    format!("typecheck nesting exceeded maximum depth {max_depth}"),
                    artifact,
                    line_index.resolve(input, span),
                ))
            },
            |d| {
                self.depth = *d;
                let inner = f(self);
                *d = self.depth;
                inner
            },
        );
        self.depth = depth;
        res
    }

    fn lookup_table<'b>(
        &'b self,
        ctes: &'b BTreeMap<String, TableSchema>,
        name: &str,
    ) -> Option<&'b TableSchema> {
        ctes.get(name)
            .or_else(|| self.base_catalog.tables.get(name))
    }

    fn check_query(
        &mut self,
        query: &SelectQuery,
        outer_ctes: &BTreeMap<String, TableSchema>,
        allow_positional_unnamed: bool,
    ) -> DiagResult<Vec<OutputCol>> {
        let saved_depth = self.depth;
        let res = self.check_query_iter(query, outer_ctes, allow_positional_unnamed);
        self.depth = saved_depth;
        res
    }

    fn check_query_iter(
        &mut self,
        root_query: &SelectQuery,
        outer_ctes: &BTreeMap<String, TableSchema>,
        allow_positional_unnamed: bool,
    ) -> DiagResult<Vec<OutputCol>> {
        struct CteCheckFrame<'q> {
            query: &'q SelectQuery,
            allow_positional_unnamed: bool,
            ctes: BTreeMap<String, TableSchema>,
            local_cte_names: BTreeSet<String>,
            next_cte_idx: usize,
        }

        let mut frames = vec![CteCheckFrame {
            query: root_query,
            allow_positional_unnamed,
            ctes: outer_ctes.clone(),
            local_cte_names: BTreeSet::new(),
            next_cte_idx: 0,
        }];

        loop {
            let need_child = {
                let Some(top) = frames.last_mut() else {
                    return Ok(Vec::new());
                };
                if top.next_cte_idx < top.query.ctes.len() {
                    let cte = &top.query.ctes[top.next_cte_idx];
                    if !top.local_cte_names.insert(cte.name.name.clone()) {
                        return Err(self.err(
                            "DQT113",
                            "duplicate_cte",
                            format!("duplicate CTE name '{}'", cte.name.name),
                            cte.name.span,
                        ));
                    }
                    if self.depth >= self.max_depth {
                        return Err(self.err(
                            "DQT004",
                            "depth_limit",
                            format!(
                                "typecheck nesting exceeded maximum depth {}",
                                self.max_depth
                            ),
                            cte.span,
                        ));
                    }
                    self.depth += 1;
                    let has_explicit_aliases = !cte.col_aliases.is_empty();
                    let child_ctes = top.ctes.clone();
                    Some(CteCheckFrame {
                        query: &cte.query,
                        allow_positional_unnamed: has_explicit_aliases,
                        ctes: child_ctes,
                        local_cte_names: BTreeSet::new(),
                        next_cte_idx: 0,
                    })
                } else {
                    None
                }
            };

            if let Some(child) = need_child {
                frames.push(child);
                continue;
            }

            let Some(frame) = frames.pop() else {
                return Ok(Vec::new());
            };
            let mut cols =
                self.check_query_body(frame.query, &frame.ctes, frame.allow_positional_unnamed)?;

            let Some(parent) = frames.last_mut() else {
                return Ok(cols);
            };
            self.depth -= 1;
            let cte = &parent.query.ctes[parent.next_cte_idx];
            if !cte.col_aliases.is_empty() {
                if cte.col_aliases.len() != cols.len() {
                    return Err(self.err(
                        "DQT114",
                        "cte_column_arity",
                        format!(
                            "CTE '{}' specifies {} column aliases but query returns {} columns",
                            cte.name.name,
                            cte.col_aliases.len(),
                            cols.len()
                        ),
                        cte.name.span,
                    ));
                }
                let mut seen_alias = BTreeSet::new();
                for (alias, col) in cte.col_aliases.iter().zip(cols.iter_mut()) {
                    if !seen_alias.insert(alias.name.clone()) {
                        return Err(self.err(
                            "DQT108",
                            "duplicate_output",
                            format!("duplicate CTE column alias '{}'", alias.name),
                            alias.span,
                        ));
                    }
                    col.name = alias.name.clone();
                }
            }

            let virtual_cols = cols
                .into_iter()
                .map(|c| ColumnSchema {
                    name: c.name,
                    ty: c.ty,
                    required: c.fact_never,
                    has_default: false,
                })
                .collect();

            parent.ctes.insert(
                cte.name.name.clone(),
                TableSchema {
                    name: cte.name.name.clone(),
                    cols: virtual_cols,
                    is_cte: true,
                },
            );
            parent.next_cte_idx += 1;
        }
    }

    #[inline(never)]
    fn check_query_body(
        &mut self,
        query: &SelectQuery,
        ctes: &BTreeMap<String, TableSchema>,
        allow_positional_unnamed: bool,
    ) -> DiagResult<Vec<OutputCol>> {
        // Bind FROM + JOINs
        let mut bindings: Vec<Binding> = Vec::new();
        if let Some(from) = &query.from {
            bindings.push(self.bind_table_ref(ctes, from)?);
            for join in &query.joins {
                let right = self.bind_table_ref(ctes, &join.rel)?;
                let vis_span = join
                    .rel
                    .alias
                    .as_ref()
                    .map_or(join.rel.table.span, |a| a.span);
                if bindings.iter().any(|b| b.visible == right.visible) {
                    return Err(self.err(
                        "DQT106",
                        "duplicate_binding",
                        format!("duplicate relation binding '{}'", right.visible),
                        vis_span,
                    ));
                }
                let right_idx = bindings.len();
                bindings.push(right);

                if let Some(on_expr) = &join.on {
                    let empty_group = BTreeSet::new();
                    let ctx = ExprCtx {
                        bindings: &bindings,
                        allow_agg: false,
                        allow_win: false,
                        in_agg: false,
                        in_win: false,
                        in_join_on: true,
                        is_grouped: false,
                        grouped_cols: &empty_group,
                        output_aliases: None,
                    };
                    let on_ty = self.check_expr(on_expr, &ctx)?;
                    if on_ty.ty != ScalarType::Bool && on_ty.ty != ScalarType::Null {
                        return Err(self.err(
                            "DQT109",
                            "type_mismatch",
                            format!(
                                "JOIN ON predicate must evaluate to bool, got '{}'",
                                on_ty.ty.display_name()
                            ),
                            on_expr.span(),
                        ));
                    }
                    match join.kind {
                        JoinKind::Inner => {
                            let mut narrowed = BTreeSet::new();
                            self.collect_inner_join_eq_narrowing(
                                on_expr,
                                &bindings,
                                &mut narrowed,
                            )?;
                            for (b_idx, c_idx) in narrowed {
                                bindings[b_idx].cols[c_idx].fact_never = true;
                            }
                        }
                        JoinKind::Left => {
                            for col in &mut bindings[right_idx].cols {
                                col.fact_never = false;
                            }
                        }
                        JoinKind::Right => {
                            for left_b in &mut bindings[..right_idx] {
                                for col in &mut left_b.cols {
                                    col.fact_never = false;
                                }
                            }
                        }
                        JoinKind::Full => {
                            for b in &mut bindings {
                                for col in &mut b.cols {
                                    col.fact_never = false;
                                }
                            }
                        }
                        JoinKind::Cross => {}
                    }
                }
            }
        }

        // WHERE clause + (binding_idx, col_idx) conjunctive null-narrowing
        if let Some(wh) = &query.where_clause {
            let empty_group = BTreeSet::new();
            let ctx = ExprCtx {
                bindings: &bindings,
                allow_agg: false,
                allow_win: false,
                in_agg: false,
                in_win: false,
                in_join_on: false,
                is_grouped: false,
                grouped_cols: &empty_group,
                output_aliases: None,
            };
            let wh_ty = self.check_expr(wh, &ctx)?;
            if wh_ty.ty != ScalarType::Bool && wh_ty.ty != ScalarType::Null {
                return Err(self.err(
                    "DQT109",
                    "type_mismatch",
                    format!(
                        "WHERE predicate must evaluate to bool, got '{}'",
                        wh_ty.ty.display_name()
                    ),
                    wh.span(),
                ));
            }
            let narrowed = self.collect_where_narrowing(wh, &bindings)?;
            for (b_idx, c_idx) in narrowed {
                bindings[b_idx].cols[c_idx].fact_never = true;
            }
        }

        // Determine grouping state: ONLY non-window aggregates trigger grouping (window calls with
        // OVER (...) do NOT trigger DQT112).
        let mut has_non_window_agg = false;
        for item in &query.items {
            if let SelectItem::Expr { expr, .. } = item {
                if self.expr_contains_non_window_agg(expr)? {
                    has_non_window_agg = true;
                    break;
                }
            }
        }
        if !has_non_window_agg {
            if let Some(hav) = &query.having {
                if self.expr_contains_non_window_agg(hav)? {
                    has_non_window_agg = true;
                }
            }
        }
        if !has_non_window_agg {
            for oi in &query.order_by {
                if self.expr_contains_non_window_agg(&oi.expr)? {
                    has_non_window_agg = true;
                    break;
                }
            }
        }
        let is_grouped = !query.group_by.is_empty() || query.having.is_some() || has_non_window_agg;

        // Validate GROUP BY and collect grouped (binding_idx, col_idx) pairs
        let mut grouped_cols = BTreeSet::new();
        {
            let empty_group = BTreeSet::new();
            let g_ctx = ExprCtx {
                bindings: &bindings,
                allow_agg: false,
                allow_win: false,
                in_agg: false,
                in_win: false,
                in_join_on: false,
                is_grouped: false,
                grouped_cols: &empty_group,
                output_aliases: None,
            };
            for ge in &query.group_by {
                let _ = self.check_expr(ge, &g_ctx)?;
                if let Some((b_idx, c_idx)) = self.try_direct_col_ref(ge, &bindings)? {
                    grouped_cols.insert((b_idx, c_idx));
                }
            }
        }

        // HAVING clause
        if let Some(hav) = &query.having {
            let h_ctx = ExprCtx {
                bindings: &bindings,
                allow_agg: true,
                allow_win: false,
                in_agg: false,
                in_win: false,
                in_join_on: false,
                is_grouped,
                grouped_cols: &grouped_cols,
                output_aliases: None,
            };
            let hav_ty = self.check_expr(hav, &h_ctx)?;
            if hav_ty.ty != ScalarType::Bool && hav_ty.ty != ScalarType::Null {
                return Err(self.err(
                    "DQT109",
                    "type_mismatch",
                    format!(
                        "HAVING predicate must evaluate to bool, got '{}'",
                        hav_ty.ty.display_name()
                    ),
                    hav.span(),
                ));
            }
        }

        // Project SELECT items
        let sel_ctx = ExprCtx {
            bindings: &bindings,
            allow_agg: true,
            allow_win: true,
            in_agg: false,
            in_win: false,
            in_join_on: false,
            is_grouped,
            grouped_cols: &grouped_cols,
            output_aliases: None,
        };

        let mut outputs: Vec<OutputCol> = Vec::new();
        let mut seen_names = BTreeSet::new();
        let mut positional_idx = 0usize;

        for item in &query.items {
            match item {
                SelectItem::Star { qualifier, span } => {
                    if bindings.is_empty() {
                        return Err(self.err(
                            "DQT105",
                            "unknown_binding",
                            "SELECT * requires a FROM clause".to_string(),
                            *span,
                        ));
                    }
                    let target_indices: Vec<usize> = if let Some(qual) = qualifier {
                        let Some(b_idx) = bindings.iter().position(|b| b.visible == qual.name)
                        else {
                            return Err(self.err(
                                "DQT105",
                                "unknown_binding",
                                format!("unknown relation qualifier '{}'", qual.name),
                                qual.span,
                            ));
                        };
                        vec![b_idx]
                    } else {
                        (0..bindings.len()).collect()
                    };

                    for b_idx in target_indices {
                        for (c_idx, col) in bindings[b_idx].cols.iter().enumerate() {
                            if is_grouped && !grouped_cols.contains(&(b_idx, c_idx)) {
                                return Err(self.err(
                                    "DQT112",
                                    "invalid_aggregate",
                                    format!(
                                        "column '{}.{}' must appear in GROUP BY clause or be used in an aggregate function",
                                        bindings[b_idx].visible, col.name
                                    ),
                                    *span,
                                ));
                            }
                            if outputs.len() >= MAX_SELECT_ITEMS {
                                return Err(self.err(
                                    "DQT005",
                                    "budget_limit",
                                    format!(
                                        "expanded SELECT item count exceeded maximum of {MAX_SELECT_ITEMS}"
                                    ),
                                    *span,
                                ));
                            }
                            if !allow_positional_unnamed && !seen_names.insert(col.name.clone()) {
                                return Err(self.err(
                                    "DQT108",
                                    "duplicate_output",
                                    format!("duplicate output column name '{}'", col.name),
                                    *span,
                                ));
                            }
                            outputs.push(OutputCol {
                                name: col.name.clone(),
                                ty: col.ty,
                                fact_never: col.fact_never,
                                from_star: true,
                            });
                        }
                    }
                }
                SelectItem::Expr { expr, alias, span } => {
                    if outputs.len() >= MAX_SELECT_ITEMS {
                        return Err(self.err(
                            "DQT005",
                            "budget_limit",
                            format!("SELECT item count exceeded maximum of {MAX_SELECT_ITEMS}"),
                            *span,
                        ));
                    }
                    let info = self.check_expr(expr, &sel_ctx)?;
                    if info.ty == ScalarType::Null {
                        return Err(self.err(
                            "DQT118",
                            "untyped_null",
                            "untyped NULL literal in SELECT projection; add an explicit CAST"
                                .to_string(),
                            expr.span(),
                        ));
                    }
                    let (out_name, name_span) = if let Some(al) = alias {
                        (al.name.clone(), al.span)
                    } else if let Expr::ColRef { col, .. } = unwrap_parens(expr) {
                        (col.name.clone(), col.span)
                    } else if allow_positional_unnamed {
                        positional_idx += 1;
                        (format!("_col_{positional_idx}"), *span)
                    } else {
                        return Err(self.err(
                            "DQT006",
                            "syntax",
                            "non-column SELECT expression requires explicit AS <alias>".to_string(),
                            *span,
                        ));
                    };

                    if !allow_positional_unnamed && !seen_names.insert(out_name.clone()) {
                        return Err(self.err(
                            "DQT108",
                            "duplicate_output",
                            format!("duplicate output column name '{out_name}'"),
                            name_span,
                        ));
                    }
                    outputs.push(OutputCol {
                        name: out_name,
                        ty: info.ty,
                        fact_never: info.never,
                        from_star: false,
                    });
                }
            }
        }

        // ORDER BY clause (may reference output aliases or bound columns)
        if !query.order_by.is_empty() {
            let mut alias_map = BTreeMap::new();
            for o in &outputs {
                alias_map.insert(o.name.clone(), (o.ty, o.fact_never));
            }
            let ob_ctx = ExprCtx {
                bindings: &bindings,
                allow_agg: true,
                allow_win: true,
                in_agg: false,
                in_win: false,
                in_join_on: false,
                is_grouped,
                grouped_cols: &grouped_cols,
                output_aliases: Some(&alias_map),
            };
            for oi in &query.order_by {
                let _ = self.check_expr(&oi.expr, &ob_ctx)?;
            }
        }

        Ok(outputs)
    }

    fn bind_table_ref(
        &self,
        ctes: &BTreeMap<String, TableSchema>,
        rel: &crate::v2::ast::TableRef,
    ) -> DiagResult<Binding> {
        let Some(schema) = self.lookup_table(ctes, &rel.table.name) else {
            return Err(self.err(
                "DQT102",
                "unknown_table",
                format!("unknown table or CTE '{}'", rel.table.name),
                rel.table.span,
            ));
        };
        let visible = match &rel.alias {
            Some(a) => a.name.clone(),
            None => rel.table.name.clone(),
        };
        let cols = schema
            .cols
            .iter()
            .map(|c| BoundCol {
                name: c.name.clone(),
                ty: c.ty,
                declared_required: c.required,
                fact_never: c.required,
            })
            .collect();
        Ok(Binding {
            visible,
            base_table: schema.name.clone(),
            cols,
        })
    }

    fn resolve_col(
        &self,
        bindings: &[Binding],
        qualifier: Option<&Ident>,
        col: &Ident,
    ) -> DiagResult<(usize, usize)> {
        if let Some(qual) = qualifier {
            let Some(b_idx) = bindings.iter().position(|b| b.visible == qual.name) else {
                return Err(self.err(
                    "DQT105",
                    "unknown_binding",
                    format!("unknown relation binding '{}'", qual.name),
                    qual.span,
                ));
            };
            let Some(c_idx) = bindings[b_idx].cols.iter().position(|c| c.name == col.name) else {
                return Err(self.err(
                    "DQT104",
                    "unknown_column",
                    format!("unknown column '{}' on binding '{}'", col.name, qual.name),
                    col.span,
                ));
            };
            Ok((b_idx, c_idx))
        } else {
            let mut found = None;
            for (b_idx, b) in bindings.iter().enumerate() {
                if let Some(c_idx) = b.cols.iter().position(|c| c.name == col.name) {
                    if found.is_some() {
                        return Err(self.err(
                            "DQT107",
                            "ambiguous_column",
                            format!("ambiguous column reference '{}'", col.name),
                            col.span,
                        ));
                    }
                    found = Some((b_idx, c_idx));
                }
            }
            found.ok_or_else(|| {
                self.err(
                    "DQT104",
                    "unknown_column",
                    format!("unknown column '{}'", col.name),
                    col.span,
                )
            })
        }
    }

    fn try_direct_col_ref(
        &self,
        expr: &Expr,
        bindings: &[Binding],
    ) -> DiagResult<Option<(usize, usize)>> {
        match unwrap_parens(expr) {
            Expr::ColRef { qualifier, col, .. } => {
                Ok(Some(self.resolve_col(bindings, qualifier.as_ref(), col)?))
            }
            _ => Ok(None),
        }
    }

    fn collect_inner_join_eq_narrowing(
        &mut self,
        expr: &Expr,
        bindings: &[Binding],
        out: &mut BTreeSet<(usize, usize)>,
    ) -> DiagResult<()> {
        self.with_depth(expr.span(), |this| {
            match expr {
                Expr::Paren { expr: inner, .. } => {
                    this.collect_inner_join_eq_narrowing(inner, bindings, out)?;
                }
                Expr::AndChain { items, .. } => {
                    for item in items {
                        this.collect_inner_join_eq_narrowing(item, bindings, out)?;
                    }
                }
                Expr::Compare {
                    op: CmpOp::Eq,
                    lhs,
                    rhs,
                    ..
                } => {
                    if let (Some(l), Some(r)) = (
                        this.try_direct_col_ref(lhs, bindings)?,
                        this.try_direct_col_ref(rhs, bindings)?,
                    ) {
                        out.insert(l);
                        out.insert(r);
                    }
                }
                _ => {}
            }
            Ok(())
        })
    }

    fn collect_where_narrowing(
        &mut self,
        expr: &Expr,
        bindings: &[Binding],
    ) -> DiagResult<BTreeSet<(usize, usize)>> {
        self.with_depth(expr.span(), |this| match expr {
            Expr::Paren { expr: inner, .. } => this.collect_where_narrowing(inner, bindings),
            Expr::AndChain { items, .. } => {
                let mut acc = BTreeSet::new();
                for item in items {
                    let sub = this.collect_where_narrowing(item, bindings)?;
                    acc.extend(sub);
                }
                Ok(acc)
            }
            Expr::OrChain { items, .. } => {
                let mut iter = items.iter();
                let Some(first) = iter.next() else {
                    return Ok(BTreeSet::new());
                };
                let mut acc = this.collect_where_narrowing(first, bindings)?;
                for item in iter {
                    if acc.is_empty() {
                        break;
                    }
                    let sub = this.collect_where_narrowing(item, bindings)?;
                    acc.retain(|k| sub.contains(k));
                }
                Ok(acc)
            }
            Expr::IsNull {
                expr: inner,
                negated: true,
                ..
            } => {
                let mut s = BTreeSet::new();
                if let Some(pair) = this.try_direct_col_ref(inner, bindings)? {
                    s.insert(pair);
                }
                Ok(s)
            }
            Expr::Unary {
                op: UnaryOp::Not,
                expr: inner,
                ..
            } => {
                let mut s = BTreeSet::new();
                if let Expr::IsNull {
                    expr: target,
                    negated: false,
                    ..
                } = unwrap_parens(inner)
                {
                    if let Some(pair) = this.try_direct_col_ref(target, bindings)? {
                        s.insert(pair);
                    }
                }
                Ok(s)
            }
            Expr::Compare { lhs, rhs, .. } => {
                let mut s = BTreeSet::new();
                if let Some(pair) = this.try_direct_col_ref(lhs, bindings)? {
                    s.insert(pair);
                }
                if let Some(pair) = this.try_direct_col_ref(rhs, bindings)? {
                    s.insert(pair);
                }
                Ok(s)
            }
            _ => Ok(BTreeSet::new()),
        })
    }

    fn expr_contains_non_window_agg(&mut self, expr: &Expr) -> DiagResult<bool> {
        self.with_depth(expr.span(), |this| match expr {
            Expr::Literal { .. } | Expr::ColRef { .. } => Ok(false),
            Expr::Paren { expr: e, .. }
            | Expr::Unary { expr: e, .. }
            | Expr::IsNull { expr: e, .. }
            | Expr::Cast { expr: e, .. } => this.expr_contains_non_window_agg(e),
            Expr::AddChain { first, rest, .. } => {
                if this.expr_contains_non_window_agg(first)? {
                    return Ok(true);
                }
                for (_, item) in rest {
                    if this.expr_contains_non_window_agg(item)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Expr::MulChain { first, rest, .. } => {
                if this.expr_contains_non_window_agg(first)? {
                    return Ok(true);
                }
                for (_, item) in rest {
                    if this.expr_contains_non_window_agg(item)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Expr::ConcatChain { items, .. }
            | Expr::AndChain { items, .. }
            | Expr::OrChain { items, .. } => {
                for item in items {
                    if this.expr_contains_non_window_agg(item)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Expr::Compare { lhs, rhs, .. } => Ok(this.expr_contains_non_window_agg(lhs)?
                || this.expr_contains_non_window_agg(rhs)?),
            Expr::Coalesce { args, .. } => {
                for a in args {
                    if this.expr_contains_non_window_agg(a)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Expr::NullIf { first, second, .. } => Ok(this.expr_contains_non_window_agg(first)?
                || this.expr_contains_non_window_agg(second)?),
            Expr::Case {
                whens, else_branch, ..
            } => {
                for (c, t) in whens {
                    if this.expr_contains_non_window_agg(c)?
                        || this.expr_contains_non_window_agg(t)?
                    {
                        return Ok(true);
                    }
                }
                if let Some(eb) = else_branch {
                    return this.expr_contains_non_window_agg(eb);
                }
                Ok(false)
            }
            Expr::FuncCall {
                name, args, over, ..
            } => {
                if over.is_none() && is_aggregate_name(&name.name) {
                    return Ok(true);
                }
                // Check arguments and OVER clauses for nested non-window aggregates
                // (e.g., RANK() OVER (ORDER BY SUM(v)))
                for a in args {
                    if this.expr_contains_non_window_agg(a)? {
                        return Ok(true);
                    }
                }
                if let Some(win) = over {
                    for pe in &win.partition_by {
                        if this.expr_contains_non_window_agg(pe)? {
                            return Ok(true);
                        }
                    }
                    for oi in &win.order_by {
                        if this.expr_contains_non_window_agg(&oi.expr)? {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
        })
    }

    #[inline(never)]
    fn check_expr(&mut self, expr: &Expr, ctx: &ExprCtx<'_>) -> DiagResult<ExprType> {
        if self.depth >= self.max_depth {
            return Err(self.err(
                "DQT004",
                "depth_limit",
                format!(
                    "typecheck nesting exceeded maximum depth {}",
                    self.max_depth
                ),
                expr.span(),
            ));
        }
        self.depth += 1;
        let res = match expr {
            Expr::Literal { lit, .. } => Ok(literal_expr_type(lit, false)),
            Expr::ColRef {
                qualifier,
                col,
                span,
            } => self.check_col_ref(qualifier.as_ref(), col, *span, ctx),
            Expr::Paren { expr: inner, .. } => self.check_expr(inner, ctx),
            Expr::Unary {
                op: UnaryOp::Neg,
                expr: inner,
                span,
            } => self.check_unary_neg(inner, *span, ctx),
            Expr::Unary {
                op: UnaryOp::Not,
                expr: inner,
                span,
            } => self.check_unary_not(inner, *span, ctx),
            Expr::AddChain { first, rest, span } => self.check_add_chain(first, rest, *span, ctx),
            Expr::MulChain { first, rest, span } => self.check_mul_chain(first, rest, *span, ctx),
            Expr::ConcatChain { items, span } => self.check_concat_chain(items, *span, ctx),
            Expr::Compare { op, lhs, rhs, span } => {
                self.check_compare_expr(*op, lhs, rhs, *span, ctx)
            }
            Expr::IsNull { expr: inner, .. } => {
                let _ = self.check_expr(inner, ctx)?;
                Ok(ExprType {
                    ty: ScalarType::Bool,
                    never: true,
                    lit_meta: None,
                })
            }
            Expr::AndChain { items, .. } | Expr::OrChain { items, .. } => {
                self.check_logic_chain(items, ctx)
            }
            Expr::Cast {
                expr: inner,
                target,
                span,
                ..
            } => self.check_cast_expr(inner, *target, *span, ctx),
            Expr::Coalesce { args, span } => self.check_coalesce_expr(args, *span, ctx),
            Expr::NullIf {
                first,
                second,
                span,
            } => self.check_nullif_expr(first, second, *span, ctx),
            Expr::Case {
                whens,
                else_branch,
                span,
            } => self.check_case_expr(whens, else_branch.as_deref(), *span, ctx),
            Expr::FuncCall {
                name,
                star,
                args,
                over,
                span,
            } => self.check_func_call(name, *star, args, over.as_deref(), *span, ctx),
        };
        self.depth -= 1;
        res
    }

    #[inline(never)]
    fn check_col_ref(
        &self,
        qualifier: Option<&Ident>,
        col: &Ident,
        span: RawSpan,
        ctx: &ExprCtx<'_>,
    ) -> DiagResult<ExprType> {
        if qualifier.is_none() {
            if let Some(aliases) = ctx.output_aliases {
                if let Some(&(ty, never)) = aliases.get(&col.name) {
                    if self.resolve_col(ctx.bindings, None, col).is_err() {
                        return Ok(ExprType {
                            ty,
                            never,
                            lit_meta: None,
                        });
                    }
                }
            }
        }
        let (b_idx, c_idx) = self.resolve_col(ctx.bindings, qualifier, col)?;
        if ctx.is_grouped && !ctx.in_agg && !ctx.grouped_cols.contains(&(b_idx, c_idx)) {
            return Err(self.err(
                "DQT112",
                "invalid_aggregate",
                format!(
                    "column '{}.{}' must appear in GROUP BY clause or be used in an aggregate function",
                    ctx.bindings[b_idx].visible, ctx.bindings[b_idx].cols[c_idx].name
                ),
                span,
            ));
        }
        let c = &ctx.bindings[b_idx].cols[c_idx];
        Ok(ExprType {
            ty: c.ty,
            never: c.fact_never,
            lit_meta: None,
        })
    }

    #[inline(never)]
    fn check_unary_neg(
        &mut self,
        inner: &Expr,
        span: RawSpan,
        ctx: &ExprCtx<'_>,
    ) -> DiagResult<ExprType> {
        if let Expr::Literal { lit, .. } = inner {
            match lit {
                Literal::Int { .. } | Literal::Decimal { .. } | Literal::Scientific => {
                    return Ok(literal_expr_type(lit, true));
                }
                _ => {}
            }
        }
        let t = self.check_expr(inner, ctx)?;
        if t.ty == ScalarType::Null {
            return Ok(ExprType {
                ty: ScalarType::Null,
                never: false,
                lit_meta: None,
            });
        }
        if !t.ty.is_numeric() {
            return Err(self.err(
                "DQT110",
                "invalid_operator",
                format!(
                    "unary '-' requires numeric operand, got '{}'",
                    t.ty.display_name()
                ),
                span,
            ));
        }
        Ok(ExprType {
            ty: t.ty,
            never: t.never,
            lit_meta: None,
        })
    }

    #[inline(never)]
    fn check_unary_not(
        &mut self,
        inner: &Expr,
        span: RawSpan,
        ctx: &ExprCtx<'_>,
    ) -> DiagResult<ExprType> {
        let t = self.check_expr(inner, ctx)?;
        if t.ty != ScalarType::Bool && t.ty != ScalarType::Null {
            return Err(self.err(
                "DQT110",
                "invalid_operator",
                format!(
                    "unary NOT requires bool operand, got '{}'",
                    t.ty.display_name()
                ),
                span,
            ));
        }
        self.coercion.check_unary_not(inner, &t, span);
        Ok(ExprType {
            ty: ScalarType::Bool,
            never: t.never,
            lit_meta: None,
        })
    }

    #[inline(never)]
    fn check_add_chain(
        &mut self,
        first: &Expr,
        rest: &[(crate::v2::ast::AddOp, Expr)],
        span: RawSpan,
        ctx: &ExprCtx<'_>,
    ) -> DiagResult<ExprType> {
        let mut acc = self.check_expr(first, ctx)?;
        if acc.ty != ScalarType::Null && !acc.ty.is_numeric() {
            return Err(self.err(
                "DQT110",
                "invalid_operator",
                format!(
                    "arithmetic operator requires numeric operands, got '{}'",
                    acc.ty.display_name()
                ),
                first.span(),
            ));
        }
        let mut any_nullable = !acc.never;
        for (_, rhs_expr) in rest {
            let rhs = self.check_expr(rhs_expr, ctx)?;
            if rhs.ty != ScalarType::Null && !rhs.ty.is_numeric() {
                return Err(self.err(
                    "DQT110",
                    "invalid_operator",
                    format!(
                        "arithmetic operator requires numeric operands, got '{}'",
                        rhs.ty.display_name()
                    ),
                    rhs_expr.span(),
                ));
            }
            any_nullable = any_nullable || !rhs.never;
            self.coercion.check_arithmetic_step(false, &acc, &rhs, span);
            let merged = resolve_numeric_pair(&acc, &rhs, span, self)?;
            acc = ExprType {
                ty: merged,
                never: acc.never && rhs.never,
                lit_meta: None,
            };
        }
        self.coercion.check_nullable_arithmetic(any_nullable, span);
        Ok(acc)
    }

    #[inline(never)]
    fn check_mul_chain(
        &mut self,
        first: &Expr,
        rest: &[(MulOp, Expr)],
        span: RawSpan,
        ctx: &ExprCtx<'_>,
    ) -> DiagResult<ExprType> {
        let mut acc = self.check_expr(first, ctx)?;
        if acc.ty != ScalarType::Null && !acc.ty.is_numeric() {
            return Err(self.err(
                "DQT110",
                "invalid_operator",
                format!(
                    "arithmetic operator requires numeric operands, got '{}'",
                    acc.ty.display_name()
                ),
                first.span(),
            ));
        }
        let mut any_nullable = !acc.never;
        for (op, rhs_expr) in rest {
            let rhs = self.check_expr(rhs_expr, ctx)?;
            if rhs.ty != ScalarType::Null && !rhs.ty.is_numeric() {
                return Err(self.err(
                    "DQT110",
                    "invalid_operator",
                    format!(
                        "arithmetic operator requires numeric operands, got '{}'",
                        rhs.ty.display_name()
                    ),
                    rhs_expr.span(),
                ));
            }
            any_nullable = any_nullable || !rhs.never;
            let is_div = *op == MulOp::Div;
            self.coercion
                .check_arithmetic_step(is_div, &acc, &rhs, span);
            let merged = resolve_numeric_pair(&acc, &rhs, span, self)?;
            acc = ExprType {
                ty: merged,
                never: acc.never && rhs.never,
                lit_meta: None,
            };
        }
        self.coercion.check_nullable_arithmetic(any_nullable, span);
        Ok(acc)
    }

    #[inline(never)]
    fn check_concat_chain(
        &mut self,
        items: &[Expr],
        span: RawSpan,
        ctx: &ExprCtx<'_>,
    ) -> DiagResult<ExprType> {
        let mut all_never = true;
        for item in items {
            let t = self.check_expr(item, ctx)?;
            if t.ty != ScalarType::Null && !t.ty.is_text() {
                return Err(self.err(
                    "DQT110",
                    "invalid_operator",
                    format!(
                        "string concatenation '||' requires text operands, got '{}'",
                        t.ty.display_name()
                    ),
                    item.span(),
                ));
            }
            all_never = all_never && t.never;
        }
        self.coercion.check_concat(!all_never, span);
        Ok(ExprType {
            ty: ScalarType::Text { max_len: None },
            never: all_never,
            lit_meta: None,
        })
    }

    #[inline(never)]
    fn check_compare_expr(
        &mut self,
        op: CmpOp,
        lhs: &Expr,
        rhs: &Expr,
        span: RawSpan,
        ctx: &ExprCtx<'_>,
    ) -> DiagResult<ExprType> {
        let lt = self.check_expr(lhs, ctx)?;
        let rt = self.check_expr(rhs, ctx)?;
        if lt.ty != ScalarType::Null
            && rt.ty != ScalarType::Null
            && common_type(lt.ty, rt.ty).is_none()
        {
            return Err(self.err(
                "DQT109",
                "type_mismatch",
                format!(
                    "cannot compare '{}' and '{}'",
                    lt.ty.display_name(),
                    rt.ty.display_name()
                ),
                span,
            ));
        }
        let lhs_is_col = matches!(unwrap_parens(lhs), Expr::ColRef { .. });
        let rhs_is_col = matches!(unwrap_parens(rhs), Expr::ColRef { .. });
        self.coercion.check_compare(&CompareSite {
            op,
            lhs: &lt,
            rhs: &rt,
            lhs_is_col,
            rhs_is_col,
            in_join_on: ctx.in_join_on,
            span,
        });
        Ok(ExprType {
            ty: ScalarType::Bool,
            never: lt.never && rt.never,
            lit_meta: None,
        })
    }

    #[inline(never)]
    fn check_logic_chain(&mut self, items: &[Expr], ctx: &ExprCtx<'_>) -> DiagResult<ExprType> {
        let mut all_never = true;
        for item in items {
            let t = self.check_expr(item, ctx)?;
            if t.ty != ScalarType::Bool && t.ty != ScalarType::Null {
                return Err(self.err(
                    "DQT109",
                    "type_mismatch",
                    format!(
                        "boolean logical operator requires bool operand, got '{}'",
                        t.ty.display_name()
                    ),
                    item.span(),
                ));
            }
            all_never = all_never && t.never;
        }
        Ok(ExprType {
            ty: ScalarType::Bool,
            never: all_never,
            lit_meta: None,
        })
    }

    #[inline(never)]
    fn check_cast_expr(
        &mut self,
        inner: &Expr,
        target: ScalarType,
        span: RawSpan,
        ctx: &ExprCtx<'_>,
    ) -> DiagResult<ExprType> {
        let src = self.check_expr(inner, ctx)?;
        if !is_valid_cast(src.ty, target) {
            return Err(self.err(
                "DQT116",
                "invalid_cast",
                format!(
                    "invalid CAST from '{}' to '{}'",
                    src.ty.display_name(),
                    target.display_name()
                ),
                span,
            ));
        }
        self.coercion.check_cast(&src, target, span);
        Ok(ExprType {
            ty: target,
            never: src.never,
            lit_meta: None,
        })
    }

    #[inline(never)]
    fn check_coalesce_expr(
        &mut self,
        args: &[Expr],
        span: RawSpan,
        ctx: &ExprCtx<'_>,
    ) -> DiagResult<ExprType> {
        if args.is_empty() {
            return Err(self.err(
                "DQT117",
                "invalid_arity",
                "COALESCE requires at least 1 argument".to_string(),
                span,
            ));
        }
        let mut acc_ty = ScalarType::Null;
        let mut acc_lit: Option<LitMeta> = None;
        let mut any_never = false;
        let mut arg_types = Vec::with_capacity(args.len());
        for arg in args {
            let at = self.check_expr(arg, ctx)?;
            any_never = any_never || at.never;
            let merged = merge_compatible_types(acc_ty, acc_lit.as_ref(), &at, arg.span(), self)?;
            acc_ty = merged;
            acc_lit = if acc_ty == at.ty {
                at.lit_meta.clone()
            } else {
                None
            };
            arg_types.push((at, arg.span()));
        }
        self.coercion.check_coalesce(&arg_types, span);
        Ok(ExprType {
            ty: acc_ty,
            never: any_never,
            lit_meta: None,
        })
    }

    #[inline(never)]
    fn check_nullif_expr(
        &mut self,
        first: &Expr,
        second: &Expr,
        span: RawSpan,
        ctx: &ExprCtx<'_>,
    ) -> DiagResult<ExprType> {
        let t1 = self.check_expr(first, ctx)?;
        let t2 = self.check_expr(second, ctx)?;
        if t1.ty != ScalarType::Null
            && t2.ty != ScalarType::Null
            && common_type(t1.ty, t2.ty).is_none()
        {
            return Err(self.err(
                "DQT109",
                "type_mismatch",
                format!(
                    "NULLIF arguments '{}' and '{}' are incompatible",
                    t1.ty.display_name(),
                    t2.ty.display_name()
                ),
                span,
            ));
        }
        self.coercion.check_nullif(&t1, &t2, span);
        let res_ty = if t1.ty != ScalarType::Null {
            t1.ty
        } else {
            t2.ty
        };
        Ok(ExprType {
            ty: res_ty,
            never: false,
            lit_meta: None,
        })
    }

    #[inline(never)]
    fn check_case_expr(
        &mut self,
        whens: &[(Expr, Expr)],
        else_branch: Option<&Expr>,
        span: RawSpan,
        ctx: &ExprCtx<'_>,
    ) -> DiagResult<ExprType> {
        let mut acc_ty = ScalarType::Null;
        let mut acc_lit: Option<LitMeta> = None;
        let mut all_never = else_branch.is_some();
        let mut branch_types = Vec::with_capacity(whens.len() + 1);

        for (cond, then_e) in whens {
            let ct = self.check_expr(cond, ctx)?;
            if ct.ty != ScalarType::Bool && ct.ty != ScalarType::Null {
                return Err(self.err(
                    "DQT109",
                    "type_mismatch",
                    format!(
                        "CASE WHEN condition must be bool, got '{}'",
                        ct.ty.display_name()
                    ),
                    cond.span(),
                ));
            }
            let tt = self.check_expr(then_e, ctx)?;
            all_never = all_never && tt.never;
            acc_ty = merge_compatible_types(acc_ty, acc_lit.as_ref(), &tt, then_e.span(), self)?;
            acc_lit = if acc_ty == tt.ty {
                tt.lit_meta.clone()
            } else {
                None
            };
            branch_types.push(tt);
        }

        if let Some(el) = else_branch {
            let et = self.check_expr(el, ctx)?;
            all_never = all_never && et.never;
            acc_ty = merge_compatible_types(acc_ty, acc_lit.as_ref(), &et, el.span(), self)?;
            branch_types.push(et);
        }

        self.coercion.check_case_branches(&branch_types, span);

        Ok(ExprType {
            ty: acc_ty,
            never: all_never,
            lit_meta: None,
        })
    }

    #[inline(never)]
    fn check_func_call(
        &mut self,
        name: &Ident,
        star: bool,
        args: &[Expr],
        over: Option<&crate::v2::ast::WindowSpec>,
        span: RawSpan,
        ctx: &ExprCtx<'_>,
    ) -> DiagResult<ExprType> {
        let fname = name.name.as_str();
        let is_agg = is_aggregate_name(fname);
        let is_win_only = is_window_only_name(fname);

        if !is_agg && !is_win_only {
            return Err(self.err(
                if over.is_some() { "DQT111" } else { "DQT006" },
                if over.is_some() {
                    "invalid_window_fn"
                } else {
                    "syntax"
                },
                format!("unsupported function '{fname}'"),
                name.span,
            ));
        }

        if let Some(win_spec) = over {
            // Window call
            if !ctx.allow_win || ctx.in_win || ctx.in_agg {
                return Err(self.err(
                    "DQT111",
                    "invalid_window_fn",
                    format!("window function '{fname}' is not allowed in this clause"),
                    span,
                ));
            }
            let win_ctx = ExprCtx {
                bindings: ctx.bindings,
                allow_agg: ctx.allow_agg,
                allow_win: false,
                in_agg: false,
                in_win: true,
                in_join_on: false,
                is_grouped: ctx.is_grouped,
                grouped_cols: ctx.grouped_cols,
                output_aliases: None,
            };
            for pe in &win_spec.partition_by {
                let _ = self.check_expr(pe, &win_ctx)?;
            }
            for oi in &win_spec.order_by {
                let _ = self.check_expr(&oi.expr, &win_ctx)?;
            }
            return self.check_window_fn(fname, star, args, span, &win_ctx);
        }

        // Non-window call
        if is_win_only {
            return Err(self.err(
                "DQT111",
                "invalid_window_fn",
                format!("window function '{fname}' requires an OVER (...) clause"),
                span,
            ));
        }

        // Aggregate call
        if !ctx.allow_agg || ctx.in_agg {
            return Err(self.err(
                "DQT112",
                "invalid_aggregate",
                format!("aggregate function '{fname}' is not allowed in this context"),
                span,
            ));
        }
        let agg_ctx = ExprCtx {
            bindings: ctx.bindings,
            allow_agg: false,
            allow_win: false,
            in_agg: true,
            in_win: ctx.in_win,
            in_join_on: false,
            is_grouped: ctx.is_grouped,
            grouped_cols: ctx.grouped_cols,
            output_aliases: None,
        };
        self.check_aggregate_fn(fname, star, args, span, &agg_ctx, false)
    }

    fn check_aggregate_fn(
        &mut self,
        fname: &str,
        star: bool,
        args: &[Expr],
        span: RawSpan,
        arg_ctx: &ExprCtx<'_>,
        is_window: bool,
    ) -> DiagResult<ExprType> {
        match fname {
            "count" => {
                if star {
                    return Ok(ExprType {
                        ty: ScalarType::BigInt,
                        never: true,
                        lit_meta: None,
                    });
                }
                if args.len() != 1 {
                    return Err(self.err(
                        "DQT117",
                        "invalid_arity",
                        format!("COUNT expects 1 argument or '*', got {}", args.len()),
                        span,
                    ));
                }
                let _ = self.check_expr(&args[0], arg_ctx)?;
                Ok(ExprType {
                    ty: ScalarType::BigInt,
                    never: true,
                    lit_meta: None,
                })
            }
            "sum" => {
                if star || args.len() != 1 {
                    return Err(self.err(
                        "DQT117",
                        "invalid_arity",
                        format!("SUM expects exactly 1 argument, got {}", args.len()),
                        span,
                    ));
                }
                let t = self.check_expr(&args[0], arg_ctx)?;
                let out_ty = match t.ty {
                    ScalarType::Int => ScalarType::BigInt,
                    ScalarType::BigInt | ScalarType::Numeric { .. } => {
                        ScalarType::Numeric { spec: None }
                    }
                    ScalarType::Real => ScalarType::Real,
                    ScalarType::Double => ScalarType::Double,
                    ScalarType::Null => {
                        return Err(self.err(
                            "DQT118",
                            "untyped_null",
                            "SUM(NULL) requires an explicit CAST".to_string(),
                            args[0].span(),
                        ));
                    }
                    other => {
                        return Err(self.err(
                            "DQT109",
                            "type_mismatch",
                            format!(
                                "SUM requires numeric argument, got '{}'",
                                other.display_name()
                            ),
                            args[0].span(),
                        ));
                    }
                };
                Ok(ExprType {
                    ty: out_ty,
                    never: is_window && t.never,
                    lit_meta: None,
                })
            }
            "avg" => {
                if star || args.len() != 1 {
                    return Err(self.err(
                        "DQT117",
                        "invalid_arity",
                        format!("AVG expects exactly 1 argument, got {}", args.len()),
                        span,
                    ));
                }
                let t = self.check_expr(&args[0], arg_ctx)?;
                let out_ty = match t.ty {
                    ScalarType::Int | ScalarType::BigInt | ScalarType::Numeric { .. } => {
                        ScalarType::Numeric { spec: None }
                    }
                    ScalarType::Real | ScalarType::Double => ScalarType::Double,
                    ScalarType::Null => {
                        return Err(self.err(
                            "DQT118",
                            "untyped_null",
                            "AVG(NULL) requires an explicit CAST".to_string(),
                            args[0].span(),
                        ));
                    }
                    other => {
                        return Err(self.err(
                            "DQT109",
                            "type_mismatch",
                            format!(
                                "AVG requires numeric argument, got '{}'",
                                other.display_name()
                            ),
                            args[0].span(),
                        ));
                    }
                };
                Ok(ExprType {
                    ty: out_ty,
                    never: is_window && t.never,
                    lit_meta: None,
                })
            }
            "min" | "max" => {
                if star || args.len() != 1 {
                    return Err(self.err(
                        "DQT117",
                        "invalid_arity",
                        format!(
                            "{} expects exactly 1 argument, got {}",
                            fname.to_ascii_uppercase(),
                            args.len()
                        ),
                        span,
                    ));
                }
                let t = self.check_expr(&args[0], arg_ctx)?;
                if t.ty == ScalarType::Null {
                    return Err(self.err(
                        "DQT118",
                        "untyped_null",
                        format!(
                            "{}(NULL) requires an explicit CAST",
                            fname.to_ascii_uppercase()
                        ),
                        args[0].span(),
                    ));
                }
                if t.ty == ScalarType::Bool {
                    return Err(self.err(
                        "DQT109",
                        "type_mismatch",
                        format!(
                            "{} does not accept bool in PostgreSQL",
                            fname.to_ascii_uppercase()
                        ),
                        args[0].span(),
                    ));
                }
                Ok(ExprType {
                    ty: t.ty,
                    never: is_window && t.never,
                    lit_meta: None,
                })
            }
            _ => unreachable!(),
        }
    }

    fn check_window_fn(
        &mut self,
        fname: &str,
        star: bool,
        args: &[Expr],
        span: RawSpan,
        win_ctx: &ExprCtx<'_>,
    ) -> DiagResult<ExprType> {
        if is_aggregate_name(fname) {
            return self.check_aggregate_fn(fname, star, args, span, win_ctx, true);
        }

        match fname {
            "row_number" | "rank" | "dense_rank" => {
                if star || !args.is_empty() {
                    return Err(self.err(
                        "DQT117",
                        "invalid_arity",
                        format!(
                            "{} takes 0 arguments, got {}",
                            fname.to_ascii_uppercase(),
                            if star { 1 } else { args.len() }
                        ),
                        span,
                    ));
                }
                Ok(ExprType {
                    ty: ScalarType::BigInt,
                    never: true,
                    lit_meta: None,
                })
            }
            "first_value" | "last_value" => {
                if star || args.len() != 1 {
                    return Err(self.err(
                        "DQT117",
                        "invalid_arity",
                        format!(
                            "{} expects exactly 1 argument, got {}",
                            fname.to_ascii_uppercase(),
                            args.len()
                        ),
                        span,
                    ));
                }
                let t = self.check_expr(&args[0], win_ctx)?;
                Ok(ExprType {
                    ty: t.ty,
                    never: t.never,
                    lit_meta: None,
                })
            }
            "lag" | "lead" => {
                if star || !(1..=3).contains(&args.len()) {
                    return Err(self.err(
                        "DQT117",
                        "invalid_arity",
                        format!(
                            "{} expects 1 to 3 arguments, got {}",
                            fname.to_ascii_uppercase(),
                            if star { 1 } else { args.len() }
                        ),
                        span,
                    ));
                }
                let val_t = self.check_expr(&args[0], win_ctx)?;
                if args.len() == 1 {
                    return Ok(ExprType {
                        ty: val_t.ty,
                        never: false,
                        lit_meta: None,
                    });
                }

                // 2nd argument: offset MUST be Int (or NULL); PostgreSQL has no implicit int8 -> int4 cast
                let off_t = self.check_expr(&args[1], win_ctx)?;
                if off_t.ty != ScalarType::Int && off_t.ty != ScalarType::Null {
                    return Err(self.err(
                        "DQT109",
                        "type_mismatch",
                        format!(
                            "{} offset must be int (or NULL), got '{}'",
                            fname.to_ascii_uppercase(),
                            off_t.ty.display_name()
                        ),
                        args[1].span(),
                    ));
                }

                if args.len() == 2 {
                    return Ok(ExprType {
                        ty: val_t.ty,
                        never: false,
                        lit_meta: None,
                    });
                }

                // 3rd argument: default value; PostgreSQL anycompatible common type of (val, def)
                let def_t = self.check_expr(&args[2], win_ctx)?;
                let out_ty = merge_compatible_types(
                    val_t.ty,
                    val_t.lit_meta.as_ref(),
                    &def_t,
                    args[2].span(),
                    self,
                )?;
                self.coercion
                    .check_lag_lead_default(&val_t, &def_t, args[2].span());
                // PostgreSQL leadlag_common returns NULL whenever offset is NULL, so result is
                // non-null iff ALL THREE of (e, off, def) are non-null.
                Ok(ExprType {
                    ty: out_ty,
                    never: val_t.never && off_t.never && def_t.never,
                    lit_meta: None,
                })
            }
            _ => unreachable!(),
        }
    }
}

fn literal_expr_type(lit: &Literal, negated: bool) -> ExprType {
    let ty = lit.default_output_type(negated);
    let never = !matches!(lit, Literal::Null);
    let lit_meta = match lit {
        Literal::Int {
            val_i128,
            int_digits,
            ..
        } => {
            let signed = val_i128.map(|v| if negated { -v } else { v });
            Some(LitMeta::Int {
                val_i128: signed,
                int_digits: *int_digits,
            })
        }
        Literal::Decimal {
            int_digits, scale, ..
        } => Some(LitMeta::Decimal {
            int_digits: *int_digits,
            scale: *scale,
        }),
        Literal::Scientific => Some(LitMeta::Scientific),
        Literal::Text { char_len } => Some(LitMeta::Text {
            char_len: *char_len,
        }),
        _ => None,
    };
    ExprType {
        ty,
        never,
        lit_meta,
    }
}

fn resolve_numeric_pair(
    a: &ExprType,
    b: &ExprType,
    span: RawSpan,
    checker: &QueryChecker<'_, '_>,
) -> DiagResult<ScalarType> {
    if a.ty == ScalarType::Null {
        return Ok(b.ty);
    }
    if b.ty == ScalarType::Null {
        return Ok(a.ty);
    }
    // Preserve exact target type when a literal adapts losslessly to the other operand's type
    if let Some(meta) = &b.lit_meta {
        if let Some(true) = literal_fits_type(meta, b.ty, a.ty) {
            return Ok(a.ty);
        }
    }
    if let Some(meta) = &a.lit_meta {
        if let Some(true) = literal_fits_type(meta, a.ty, b.ty) {
            return Ok(b.ty);
        }
    }
    common_type(a.ty, b.ty).ok_or_else(|| {
        checker.err(
            "DQT109",
            "type_mismatch",
            format!(
                "incompatible numeric types '{}' and '{}'",
                a.ty.display_name(),
                b.ty.display_name()
            ),
            span,
        )
    })
}

fn merge_compatible_types(
    acc_ty: ScalarType,
    acc_lit: Option<&LitMeta>,
    next: &ExprType,
    span: RawSpan,
    checker: &QueryChecker<'_, '_>,
) -> DiagResult<ScalarType> {
    if acc_ty == ScalarType::Null {
        return Ok(next.ty);
    }
    if next.ty == ScalarType::Null {
        return Ok(acc_ty);
    }
    if let Some(meta) = &next.lit_meta {
        if let Some(true) = literal_fits_type(meta, next.ty, acc_ty) {
            return Ok(acc_ty);
        }
    }
    if let Some(meta) = acc_lit {
        if let Some(true) = literal_fits_type(meta, acc_ty, next.ty) {
            return Ok(next.ty);
        }
    }
    common_type(acc_ty, next.ty).ok_or_else(|| {
        checker.err(
            "DQT109",
            "type_mismatch",
            format!(
                "incompatible types '{}' and '{}'",
                acc_ty.display_name(),
                next.ty.display_name()
            ),
            span,
        )
    })
}

pub fn is_valid_cast(src: ScalarType, dst: ScalarType) -> bool {
    if src == ScalarType::Null || src == dst {
        return true;
    }
    if dst.is_text() || src.is_text() {
        return true;
    }
    if src.is_numeric() && dst.is_numeric() {
        return true;
    }
    if src.is_temporal() && dst.is_temporal() {
        return true;
    }
    false
}

pub fn is_aggregate_name(name: &str) -> bool {
    matches!(name, "count" | "sum" | "avg" | "min" | "max")
}

pub fn is_window_only_name(name: &str) -> bool {
    matches!(
        name,
        "row_number" | "rank" | "dense_rank" | "lag" | "lead" | "first_value" | "last_value"
    )
}

pub fn unwrap_parens(mut expr: &Expr) -> &Expr {
    while let Expr::Paren { expr: inner, .. } = expr {
        expr = inner;
    }
    expr
}
