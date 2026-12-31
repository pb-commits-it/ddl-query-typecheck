use crate::v2::ast::{CmpOp, ColDef, DdlStmt, Expr, Literal, ScalarType};
use crate::v2::check::{
    classify_conversion, literal_fits_type, unwrap_parens, ConversionKind, ExprType, LitMeta,
};
use crate::v2::limits::with_depth;
use crate::v2::span::{Diagnostic, LineIndex, RawSpan, RuleTier, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairPromotion {
    Clean,
    LosslessWidening { column_promoted: bool },
    PrecisionLoss,
    TimezoneCoercion,
}

pub struct CoercionSink<'a> {
    line_index: &'a LineIndex,
    input: &'a [u8],
    artifact: &'a str,
    diags: Vec<Diagnostic>,
}

pub struct CompareSite<'a> {
    pub op: CmpOp,
    pub lhs: &'a ExprType,
    pub rhs: &'a ExprType,
    pub lhs_is_col: bool,
    pub rhs_is_col: bool,
    pub in_join_on: bool,
    pub span: RawSpan,
}

impl<'a> CoercionSink<'a> {
    pub fn new(line_index: &'a LineIndex, input: &'a [u8], artifact: &'a str) -> Self {
        Self {
            line_index,
            input,
            artifact,
            diags: Vec::new(),
        }
    }

    pub fn into_diagnostics(self) -> Vec<Diagnostic> {
        self.diags
    }

    fn warn(&mut self, rule_id: &'static str, code: &'static str, msg: String, raw: RawSpan) {
        self.diags.push(Diagnostic::new(
            rule_id,
            code,
            Severity::Warning,
            RuleTier::Finding,
            msg,
            self.artifact,
            self.line_index.resolve(self.input, raw),
        ));
    }

    /// Site 8: DDL `DEFAULT <lit>` assignments across CREATE TABLE and ALTER TABLE ADD COLUMN.
    pub fn check_ddl_defaults(&mut self, ddls: &[DdlStmt]) {
        for ddl in ddls {
            match ddl {
                DdlStmt::CreateTable { cols, .. } => {
                    for col in cols {
                        self.check_col_default(col);
                    }
                }
                DdlStmt::AlterAddColumn { col, .. } => {
                    self.check_col_default(col);
                }
                _ => {}
            }
        }
    }

    pub fn check_col_default(&mut self, col: &ColDef) {
        let Some(def) = &col.default else {
            return;
        };
        if matches!(def.lit, Literal::Null) {
            return;
        }
        let def_ty = def.lit.default_output_type(def.negated);
        if (def_ty == ScalarType::Timestamp && col.ty == ScalarType::Timestamptz)
            || (def_ty == ScalarType::Timestamptz && col.ty == ScalarType::Timestamp)
        {
            self.warn(
                "DQT310",
                "timestamp_timezone_coercion",
                format!(
                    "DEFAULT literal of type '{}' implicitly converts to '{}' depending on session TimeZone",
                    def_ty.display_name(),
                    col.ty.display_name()
                ),
                def.span,
            );
            return;
        }

        let lit_meta = default_lit_meta(&def.lit, def.negated);
        if let Some(meta) = lit_meta {
            if let Some(false) = literal_fits_type(&meta, def_ty, col.ty) {
                self.warn(
                    "DQT309",
                    "implicit_precision_loss",
                    format!(
                        "DEFAULT literal does not fit losslessly into column '{}' of type '{}'",
                        col.name.name,
                        col.ty.display_name()
                    ),
                    def.span,
                );
            }
        }
    }

    /// Site 1: Comparisons (`=`, `<>`, `<`, `<=`, `>`, `>=`) and JOIN `ON` predicates.
    pub fn check_compare(&mut self, site: &CompareSite<'_>) {
        let op = site.op;
        let lhs = site.lhs;
        let rhs = site.rhs;
        let span = site.span;
        // 3VL `= NULL` / `<> NULL` / `!= NULL` trap
        if matches!(op, CmpOp::Eq | CmpOp::Neq)
            && (lhs.ty == ScalarType::Null || rhs.ty == ScalarType::Null)
        {
            self.warn(
                "DQT305",
                "nullable_predicate_trap",
                "comparison with NULL always evaluates to UNKNOWN; use IS NULL or IS NOT NULL"
                    .to_string(),
                span,
            );
            return;
        }

        // Nullable join key in JOIN ON equality
        if site.in_join_on
            && op == CmpOp::Eq
            && ((site.lhs_is_col && !lhs.never) || (site.rhs_is_col && !rhs.never))
        {
            self.warn(
                "DQT304",
                "nullable_join_key",
                "JOIN ON equality references a nullable key column; NULL keys never match"
                    .to_string(),
                span,
            );
        }

        // Nullable `<>` / `!=` predicate trap
        if op == CmpOp::Neq && (!lhs.never || !rhs.never) {
            self.warn(
                "DQT305",
                "nullable_predicate_trap",
                "inequality comparison '<>' on a nullable operand yields UNKNOWN for NULL rows"
                    .to_string(),
                span,
            );
        }

        self.emit_pair_promotion(lhs, rhs, true, span);
    }

    /// Site 1b: `NOT (col = ...)` where comparison involves a nullable operand.
    pub fn check_unary_not(&mut self, inner: &Expr, inner_ty: &ExprType, span: RawSpan) {
        if let Expr::Compare { op, .. } = unwrap_parens(inner) {
            if *op != CmpOp::Neq && !inner_ty.never {
                self.warn(
                    "DQT305",
                    "nullable_predicate_trap",
                    "negated comparison NOT (...) on a nullable operand yields UNKNOWN for NULL rows"
                        .to_string(),
                    span,
                );
            }
        }
    }

    /// Site 2a: Arithmetic nullable propagation (once per chain).
    pub fn check_nullable_arithmetic(&mut self, any_nullable: bool, span: RawSpan) {
        if any_nullable {
            self.warn(
                "DQT306",
                "nullable_arithmetic_propagation",
                "arithmetic operator with a nullable operand propagates NULL".to_string(),
                span,
            );
        }
    }

    /// Site 2b: Arithmetic step (`+`, `-`, `*`, `/`) promotion and integer division truncation.
    pub fn check_arithmetic_step(
        &mut self,
        is_div: bool,
        lhs: &ExprType,
        rhs: &ExprType,
        span: RawSpan,
    ) {
        self.emit_pair_promotion(lhs, rhs, false, span);

        if is_div
            && matches!(lhs.ty, ScalarType::Int | ScalarType::BigInt)
            && matches!(rhs.ty, ScalarType::Int | ScalarType::BigInt)
        {
            self.warn(
                "DQT311",
                "integer_division_truncation",
                format!(
                    "integer division '{} / {}' truncates fractional results toward zero",
                    lhs.ty.display_name(),
                    rhs.ty.display_name()
                ),
                span,
            );
        }
    }

    /// Site 2b: String concatenation `||`.
    pub fn check_concat(&mut self, any_nullable: bool, span: RawSpan) {
        if any_nullable {
            self.warn(
                "DQT306",
                "nullable_arithmetic_propagation",
                "string concatenation '||' with a nullable operand propagates NULL".to_string(),
                span,
            );
        }
    }

    /// Site 3: `COALESCE(e1, ..., en)`.
    pub fn check_coalesce(&mut self, args: &[(ExprType, RawSpan)], span: RawSpan) {
        if args.len() >= 2 {
            for (idx, (at, arg_span)) in args.iter().enumerate() {
                if idx + 1 < args.len() && at.never {
                    self.warn(
                        "DQT308",
                        "redundant_coalesce_nonnull",
                        "COALESCE argument is already non-null; subsequent fallback arguments are unreachable"
                            .to_string(),
                        *arg_span,
                    );
                    break;
                }
            }
        }
        // Check cross-type promotions across non-null arguments
        let mut anchor: Option<&ExprType> = None;
        for (at, _) in args {
            if at.ty == ScalarType::Null {
                continue;
            }
            if let Some(prev) = anchor {
                self.emit_pair_promotion(prev, at, false, span);
            } else {
                anchor = Some(at);
            }
        }
    }

    /// Site 4: `NULLIF(e1, e2)`.
    pub fn check_nullif(&mut self, first: &ExprType, second: &ExprType, span: RawSpan) {
        self.emit_pair_promotion(first, second, false, span);
    }

    /// Site 5: `CASE WHEN ... THEN t_i ... [ELSE e] END`.
    pub fn check_case_branches(&mut self, branches: &[ExprType], span: RawSpan) {
        let mut saw_widening = false;
        let mut saw_lossy = false;
        let mut saw_tz = false;

        // Compare every non-null branch against the first non-literal branch (or first branch)
        let anchor_opt = branches
            .iter()
            .find(|b| b.ty != ScalarType::Null && b.lit_meta.is_none())
            .or_else(|| branches.iter().find(|b| b.ty != ScalarType::Null));

        let Some(anchor) = anchor_opt else {
            return;
        };

        for br in branches {
            if br.ty == ScalarType::Null {
                continue;
            }
            match classify_pair_promotion(anchor, br) {
                PairPromotion::Clean => {}
                PairPromotion::LosslessWidening { .. } => saw_widening = true,
                PairPromotion::PrecisionLoss => saw_lossy = true,
                PairPromotion::TimezoneCoercion => saw_tz = true,
            }
        }

        if saw_tz {
            self.warn(
                "DQT310",
                "timestamp_timezone_coercion",
                "CASE branches mix TIMESTAMP and TIMESTAMPTZ, requiring session TimeZone conversion"
                    .to_string(),
                span,
            );
        } else if saw_lossy {
            self.warn(
                "DQT309",
                "implicit_precision_loss",
                "CASE branches mix numeric types with implicit floating-point precision loss"
                    .to_string(),
                span,
            );
        } else if saw_widening {
            self.warn(
                "DQT307",
                "mixed_case_branch_promotion",
                "CASE branches mix distinct numeric types and rely on implicit widening"
                    .to_string(),
                span,
            );
        }
    }

    /// Site 6: `LAG(e, off, def)` / `LEAD(e, off, def)` default argument.
    pub fn check_lag_lead_default(&mut self, val_t: &ExprType, def_t: &ExprType, span: RawSpan) {
        self.emit_pair_promotion(val_t, def_t, false, span);
    }

    /// Site 7: `CAST(e AS T)`.
    pub fn check_cast(&mut self, src: &ExprType, target: ScalarType, span: RawSpan) {
        if src.ty == ScalarType::Null || src.ty == target {
            return;
        }
        // String -> non-string cast: DQT302
        if src.ty.is_text() && !target.is_text() {
            self.warn(
                "DQT302",
                "lossy_string_cast",
                format!(
                    "CAST from '{}' to '{}' can fail at runtime on malformed strings",
                    src.ty.display_name(),
                    target.display_name()
                ),
                span,
            );
            return;
        }
        // Timestamp <-> Timestamptz cast: DQT310
        if src.ty.is_temporal() && target.is_temporal() {
            self.warn(
                "DQT310",
                "timestamp_timezone_coercion",
                format!(
                    "CAST from '{}' to '{}' depends on session TimeZone",
                    src.ty.display_name(),
                    target.display_name()
                ),
                span,
            );
            return;
        }
        // Literal cast to Text/Varchar(n) or Numeric(p,s) that fits losslessly
        if let Some(meta) = &src.lit_meta {
            if let Some(true) = literal_fits_type(meta, src.ty, target) {
                return;
            }
            if let Some(false) = literal_fits_type(meta, src.ty, target) {
                self.warn(
                    "DQT303",
                    "narrowing_explicit_cast",
                    format!(
                        "explicit CAST to '{}' loses precision or truncates literal",
                        target.display_name()
                    ),
                    span,
                );
                return;
            }
        }
        if classify_conversion(src.ty, target) == ConversionKind::LossyNumericOrNarrowing {
            self.warn(
                "DQT303",
                "narrowing_explicit_cast",
                format!(
                    "explicit CAST from '{}' to '{}' may narrow, round, or truncate values",
                    src.ty.display_name(),
                    target.display_name()
                ),
                span,
            );
        }
    }

    /// Depth-guarded recursive AST verification helper used to audit coercion traversal bounds.
    pub fn audit_expr_depth(expr: &Expr, max_depth: usize) -> Result<usize, RawSpan> {
        fn walk(expr: &Expr, depth: &mut usize, max_depth: usize) -> Result<usize, RawSpan> {
            with_depth(
                depth,
                max_depth,
                || expr.span(),
                |d| {
                    let mut best = *d;
                    match expr {
                        Expr::Literal { .. } | Expr::ColRef { .. } => {}
                        Expr::Paren { expr: e, .. }
                        | Expr::Unary { expr: e, .. }
                        | Expr::IsNull { expr: e, .. }
                        | Expr::Cast { expr: e, .. } => {
                            best = best.max(walk(e, d, max_depth)?);
                        }
                        Expr::AddChain { first, rest, .. } => {
                            best = best.max(walk(first, d, max_depth)?);
                            for (_, r) in rest {
                                best = best.max(walk(r, d, max_depth)?);
                            }
                        }
                        Expr::MulChain { first, rest, .. } => {
                            best = best.max(walk(first, d, max_depth)?);
                            for (_, r) in rest {
                                best = best.max(walk(r, d, max_depth)?);
                            }
                        }
                        Expr::ConcatChain { items, .. }
                        | Expr::AndChain { items, .. }
                        | Expr::OrChain { items, .. } => {
                            for it in items {
                                best = best.max(walk(it, d, max_depth)?);
                            }
                        }
                        Expr::Compare { lhs, rhs, .. } => {
                            best = best.max(walk(lhs, d, max_depth)?);
                            best = best.max(walk(rhs, d, max_depth)?);
                        }
                        Expr::Coalesce { args, .. } => {
                            for a in args {
                                best = best.max(walk(a, d, max_depth)?);
                            }
                        }
                        Expr::NullIf { first, second, .. } => {
                            best = best.max(walk(first, d, max_depth)?);
                            best = best.max(walk(second, d, max_depth)?);
                        }
                        Expr::Case {
                            whens, else_branch, ..
                        } => {
                            for (c, t) in whens {
                                best = best.max(walk(c, d, max_depth)?);
                                best = best.max(walk(t, d, max_depth)?);
                            }
                            if let Some(eb) = else_branch {
                                best = best.max(walk(eb, d, max_depth)?);
                            }
                        }
                        Expr::FuncCall { args, over, .. } => {
                            for a in args {
                                best = best.max(walk(a, d, max_depth)?);
                            }
                            if let Some(win) = over {
                                for p in &win.partition_by {
                                    best = best.max(walk(p, d, max_depth)?);
                                }
                                for oi in &win.order_by {
                                    best = best.max(walk(&oi.expr, d, max_depth)?);
                                }
                            }
                        }
                    }
                    Ok(best)
                },
            )
        }
        let mut depth = 0usize;
        walk(expr, &mut depth, max_depth)
    }

    fn emit_pair_promotion(
        &mut self,
        a: &ExprType,
        b: &ExprType,
        in_predicate: bool,
        span: RawSpan,
    ) {
        match classify_pair_promotion(a, b) {
            PairPromotion::Clean => {}
            PairPromotion::LosslessWidening { column_promoted } => {
                // PostgreSQL provides index-safe cross-type btree operators for int4/int8;
                // promoting an integer column to numeric/double (e.g. int_col = 1.5 or int_col = numeric_col)
                // defeats btree index scans on the integer column.
                let is_int4_int8_pair = matches!(
                    (a.ty, b.ty),
                    (ScalarType::Int, ScalarType::BigInt) | (ScalarType::BigInt, ScalarType::Int)
                );
                let msg = if in_predicate && column_promoted && !is_int4_int8_pair {
                    format!(
                        "implicit widening between '{}' and '{}' promotes column operand and may defeat index usage",
                        a.ty.display_name(),
                        b.ty.display_name()
                    )
                } else {
                    format!(
                        "implicit numeric widening between '{}' and '{}'",
                        a.ty.display_name(),
                        b.ty.display_name()
                    )
                };
                self.warn("DQT301", "implicit_numeric_widening", msg, span);
            }
            PairPromotion::PrecisionLoss => {
                self.warn(
                    "DQT309",
                    "implicit_precision_loss",
                    format!(
                        "implicit lossy numeric conversion between '{}' and '{}'",
                        a.ty.display_name(),
                        b.ty.display_name()
                    ),
                    span,
                );
            }
            PairPromotion::TimezoneCoercion => {
                let msg = if in_predicate {
                    "implicit TIMESTAMP/TIMESTAMPTZ coercion depends on session TimeZone and may defeat index usage"
                        .to_string()
                } else {
                    "implicit TIMESTAMP/TIMESTAMPTZ coercion depends on session TimeZone"
                        .to_string()
                };
                self.warn("DQT310", "timestamp_timezone_coercion", msg, span);
            }
        }
    }
}

pub fn classify_pair_promotion(a: &ExprType, b: &ExprType) -> PairPromotion {
    if a.ty == ScalarType::Null || b.ty == ScalarType::Null || a.ty == b.ty {
        return PairPromotion::Clean;
    }
    if matches!(a.ty, ScalarType::Numeric { .. }) && matches!(b.ty, ScalarType::Numeric { .. }) {
        return PairPromotion::Clean;
    }
    if a.ty.is_text() && b.ty.is_text() {
        return PairPromotion::Clean;
    }
    if a.ty.is_temporal() && b.ty.is_temporal() {
        return PairPromotion::TimezoneCoercion;
    }

    // Adaptive literal checks when exactly one side is a literal
    if let (None, Some(b_meta)) = (&a.lit_meta, &b.lit_meta) {
        return classify_col_with_lit(a.ty, b.ty, b_meta);
    }
    if let (Some(a_meta), None) = (&a.lit_meta, &b.lit_meta) {
        return classify_col_with_lit(b.ty, a.ty, a_meta);
    }

    // Both non-literals or both literals
    let col_promoted = a.lit_meta.is_none() || b.lit_meta.is_none();
    match (a.ty, b.ty) {
        (ScalarType::Int, ScalarType::BigInt)
        | (ScalarType::BigInt, ScalarType::Int)
        | (ScalarType::Int | ScalarType::BigInt, ScalarType::Numeric { .. })
        | (ScalarType::Numeric { .. }, ScalarType::Int | ScalarType::BigInt)
        | (ScalarType::Real, ScalarType::Double)
        | (ScalarType::Double, ScalarType::Real)
        | (ScalarType::Int, ScalarType::Double)
        | (ScalarType::Double, ScalarType::Int) => PairPromotion::LosslessWidening {
            column_promoted: col_promoted,
        },
        (ScalarType::Int, ScalarType::Real)
        | (ScalarType::Real, ScalarType::Int)
        | (
            ScalarType::BigInt | ScalarType::Numeric { .. },
            ScalarType::Real | ScalarType::Double,
        )
        | (
            ScalarType::Real | ScalarType::Double,
            ScalarType::BigInt | ScalarType::Numeric { .. },
        ) => PairPromotion::PrecisionLoss,
        _ => PairPromotion::Clean,
    }
}

fn classify_col_with_lit(
    col_ty: ScalarType,
    lit_ty: ScalarType,
    lit_meta: &LitMeta,
) -> PairPromotion {
    if let Some(true) = literal_fits_type(lit_meta, lit_ty, col_ty) {
        return PairPromotion::Clean;
    }
    match (col_ty, lit_meta) {
        // Column promoted to wider exact type (Int -> BigInt or Int/BigInt -> Numeric): lossless widening, index-defeating
        (ScalarType::Int | ScalarType::BigInt, LitMeta::Decimal { .. } | LitMeta::Scientific) => {
            PairPromotion::LosslessWidening {
                column_promoted: true,
            }
        }
        (ScalarType::Int, LitMeta::Int { .. }) => PairPromotion::LosslessWidening {
            column_promoted: true,
        },
        (ScalarType::BigInt, LitMeta::Int { .. }) => PairPromotion::LosslessWidening {
            column_promoted: true,
        },
        // Float column paired with Decimal/Scientific or out-of-significand Int literal -> lossy precision loss
        (ScalarType::Real | ScalarType::Double, _) => PairPromotion::PrecisionLoss,
        _ => PairPromotion::Clean,
    }
}

fn default_lit_meta(lit: &Literal, negated: bool) -> Option<LitMeta> {
    match lit {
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
    }
}
