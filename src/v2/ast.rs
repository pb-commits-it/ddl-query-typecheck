use std::fmt;

use crate::v2::span::RawSpan;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScalarType {
    Int,
    BigInt,
    Real,
    Double,
    Numeric { spec: Option<(u16, u16)> },
    Bool,
    Text { max_len: Option<u32> },
    Timestamp,
    Timestamptz,
    Null,
}

impl ScalarType {
    pub fn display_name(&self) -> String {
        match *self {
            Self::Int => "int".to_string(),
            Self::BigInt => "bigint".to_string(),
            Self::Real => "real".to_string(),
            Self::Double => "double precision".to_string(),
            Self::Numeric { spec: None } => "numeric".to_string(),
            Self::Numeric { spec: Some((p, s)) } => format!("numeric({p},{s})"),
            Self::Bool => "bool".to_string(),
            Self::Text { max_len: None } => "text".to_string(),
            Self::Text { max_len: Some(n) } => format!("varchar({n})"),
            Self::Timestamp => "timestamp".to_string(),
            Self::Timestamptz => "timestamptz".to_string(),
            Self::Null => "null".to_string(),
        }
    }

    pub const fn is_numeric(self) -> bool {
        matches!(
            self,
            Self::Int | Self::BigInt | Self::Real | Self::Double | Self::Numeric { .. }
        )
    }

    pub const fn is_text(self) -> bool {
        matches!(self, Self::Text { .. })
    }

    pub const fn is_temporal(self) -> bool {
        matches!(self, Self::Timestamp | Self::Timestamptz)
    }
}

impl fmt::Display for ScalarType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_name())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ident {
    pub name: String,
    pub span: RawSpan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Literal {
    Int {
        val_i128: Option<i128>,
        int_digits: u16,
    },
    Decimal {
        int_digits: u16,
        scale: u16,
    },
    Scientific,
    Bool(bool),
    Text {
        char_len: u32,
    },
    Timestamp,
    Timestamptz,
    Null,
}

impl Literal {
    /// Default PostgreSQL 14+ output type for a literal (projected bare literals never leak
    /// derived `(p,s)` or `(n)` modifiers).
    pub fn default_output_type(&self, negated: bool) -> ScalarType {
        match self {
            Self::Int { val_i128, .. } => match val_i128 {
                Some(v) => {
                    let signed = if negated { -*v } else { *v };
                    if signed >= i128::from(i32::MIN) && signed <= i128::from(i32::MAX) {
                        ScalarType::Int
                    } else if signed >= i128::from(i64::MIN) && signed <= i128::from(i64::MAX) {
                        ScalarType::BigInt
                    } else {
                        ScalarType::Numeric { spec: None }
                    }
                }
                None => ScalarType::Numeric { spec: None },
            },
            Self::Decimal { .. } | Self::Scientific => ScalarType::Numeric { spec: None },
            Self::Bool(_) => ScalarType::Bool,
            Self::Text { .. } => ScalarType::Text { max_len: None },
            Self::Timestamp => ScalarType::Timestamp,
            Self::Timestamptz => ScalarType::Timestamptz,
            Self::Null => ScalarType::Null,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultExpr {
    pub lit: Literal,
    pub negated: bool,
    pub span: RawSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColDef {
    pub name: Ident,
    pub ty: ScalarType,
    pub ty_span: RawSpan,
    /// `Some(false)` = explicit `NOT NULL`, `Some(true)` = explicit `NULL`, `None` = omitted (nullable).
    pub nullable: Option<bool>,
    pub default: Option<DefaultExpr>,
    pub span: RawSpan,
}

impl ColDef {
    pub const fn required(&self) -> bool {
        matches!(self.nullable, Some(false))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DdlStmt {
    CreateTable {
        table: Ident,
        cols: Vec<ColDef>,
        span: RawSpan,
    },
    AlterAddColumn {
        table: Ident,
        col: ColDef,
        span: RawSpan,
    },
    AlterDropColumn {
        table: Ident,
        col: Ident,
        span: RawSpan,
    },
    AlterRenameColumn {
        table: Ident,
        from: Ident,
        to: Ident,
        span: RawSpan,
    },
    AlterRenameTable {
        table: Ident,
        to: Ident,
        span: RawSpan,
    },
    AlterColumnType {
        table: Ident,
        col: Ident,
        new_type: ScalarType,
        type_span: RawSpan,
        span: RawSpan,
    },
    AlterColumnSetNotNull {
        table: Ident,
        col: Ident,
        span: RawSpan,
    },
    AlterColumnDropNotNull {
        table: Ident,
        col: Ident,
        span: RawSpan,
    },
    DropTable {
        table: Ident,
        span: RawSpan,
    },
}

impl DdlStmt {
    pub const fn span(&self) -> RawSpan {
        match self {
            Self::CreateTable { span, .. }
            | Self::AlterAddColumn { span, .. }
            | Self::AlterDropColumn { span, .. }
            | Self::AlterRenameColumn { span, .. }
            | Self::AlterRenameTable { span, .. }
            | Self::AlterColumnType { span, .. }
            | Self::AlterColumnSetNotNull { span, .. }
            | Self::AlterColumnDropNotNull { span, .. }
            | Self::DropTable { span, .. } => *span,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddOp {
    Add,
    Sub,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MulOp {
    Mul,
    Div,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderItem {
    pub expr: Expr,
    pub desc: bool,
    pub span: RawSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowSpec {
    pub partition_by: Vec<Expr>,
    pub order_by: Vec<OrderItem>,
    pub span: RawSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Literal {
        lit: Literal,
        span: RawSpan,
    },
    ColRef {
        qualifier: Option<Ident>,
        col: Ident,
        span: RawSpan,
    },
    Paren {
        expr: Box<Expr>,
        span: RawSpan,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
        span: RawSpan,
    },
    AddChain {
        first: Box<Expr>,
        rest: Vec<(AddOp, Expr)>,
        span: RawSpan,
    },
    MulChain {
        first: Box<Expr>,
        rest: Vec<(MulOp, Expr)>,
        span: RawSpan,
    },
    ConcatChain {
        items: Vec<Expr>,
        span: RawSpan,
    },
    Compare {
        op: CmpOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
        span: RawSpan,
    },
    IsNull {
        expr: Box<Expr>,
        negated: bool,
        span: RawSpan,
    },
    AndChain {
        items: Vec<Expr>,
        span: RawSpan,
    },
    OrChain {
        items: Vec<Expr>,
        span: RawSpan,
    },
    Cast {
        expr: Box<Expr>,
        target: ScalarType,
        target_span: RawSpan,
        span: RawSpan,
    },
    Coalesce {
        args: Vec<Expr>,
        span: RawSpan,
    },
    NullIf {
        first: Box<Expr>,
        second: Box<Expr>,
        span: RawSpan,
    },
    Case {
        whens: Vec<(Expr, Expr)>,
        else_branch: Option<Box<Expr>>,
        span: RawSpan,
    },
    FuncCall {
        name: Ident,
        star: bool,
        args: Vec<Expr>,
        over: Option<Box<WindowSpec>>,
        span: RawSpan,
    },
}

impl Expr {
    pub const fn span(&self) -> RawSpan {
        match self {
            Self::Literal { span, .. }
            | Self::ColRef { span, .. }
            | Self::Paren { span, .. }
            | Self::Unary { span, .. }
            | Self::AddChain { span, .. }
            | Self::MulChain { span, .. }
            | Self::ConcatChain { span, .. }
            | Self::Compare { span, .. }
            | Self::IsNull { span, .. }
            | Self::AndChain { span, .. }
            | Self::OrChain { span, .. }
            | Self::Cast { span, .. }
            | Self::Coalesce { span, .. }
            | Self::NullIf { span, .. }
            | Self::Case { span, .. }
            | Self::FuncCall { span, .. } => *span,
        }
    }

    const fn dummy() -> Self {
        Self::Literal {
            lit: Literal::Null,
            span: RawSpan::point(0),
        }
    }

    fn drain_children(&mut self, stack: &mut Vec<Expr>) {
        match self {
            Self::Literal { .. } | Self::ColRef { .. } => {}
            Self::Paren { expr, .. }
            | Self::Unary { expr, .. }
            | Self::IsNull { expr, .. }
            | Self::Cast { expr, .. } => {
                stack.push(std::mem::replace(expr.as_mut(), Self::dummy()));
            }
            Self::AddChain { first, rest, .. } => {
                stack.push(std::mem::replace(first.as_mut(), Self::dummy()));
                for (_, item) in rest.drain(..) {
                    stack.push(item);
                }
            }
            Self::MulChain { first, rest, .. } => {
                stack.push(std::mem::replace(first.as_mut(), Self::dummy()));
                for (_, item) in rest.drain(..) {
                    stack.push(item);
                }
            }
            Self::ConcatChain { items, .. }
            | Self::AndChain { items, .. }
            | Self::OrChain { items, .. } => {
                stack.append(items);
            }
            Self::Compare { lhs, rhs, .. } => {
                stack.push(std::mem::replace(lhs.as_mut(), Self::dummy()));
                stack.push(std::mem::replace(rhs.as_mut(), Self::dummy()));
            }
            Self::Coalesce { args, .. } => {
                stack.append(args);
            }
            Self::NullIf { first, second, .. } => {
                stack.push(std::mem::replace(first.as_mut(), Self::dummy()));
                stack.push(std::mem::replace(second.as_mut(), Self::dummy()));
            }
            Self::Case {
                whens, else_branch, ..
            } => {
                for (c, t) in whens.drain(..) {
                    stack.push(c);
                    stack.push(t);
                }
                if let Some(eb) = else_branch.take() {
                    let mut boxed = eb;
                    stack.push(std::mem::replace(boxed.as_mut(), Self::dummy()));
                }
            }
            Self::FuncCall { args, over, .. } => {
                stack.append(args);
                if let Some(mut win) = over.take() {
                    stack.append(&mut win.partition_by);
                    for oi in win.order_by {
                        stack.push(oi.expr);
                    }
                }
            }
        }
    }
}

/// Compute expression AST height iteratively using an explicit heap stack.
pub fn expr_height(root: &Expr) -> usize {
    let mut stack: Vec<(&Expr, usize)> = vec![(root, 1)];
    let mut max_h = 1usize;
    while let Some((node, h)) = stack.pop() {
        if h > max_h {
            max_h = h;
        }
        let next = h + 1;
        match node {
            Expr::Literal { .. } | Expr::ColRef { .. } => {}
            Expr::Paren { expr, .. }
            | Expr::Unary { expr, .. }
            | Expr::IsNull { expr, .. }
            | Expr::Cast { expr, .. } => stack.push((expr, next)),
            Expr::AddChain { first, rest, .. } => {
                stack.push((first, next));
                for (_, item) in rest {
                    stack.push((item, next));
                }
            }
            Expr::MulChain { first, rest, .. } => {
                stack.push((first, next));
                for (_, item) in rest {
                    stack.push((item, next));
                }
            }
            Expr::ConcatChain { items, .. }
            | Expr::AndChain { items, .. }
            | Expr::OrChain { items, .. } => {
                for item in items {
                    stack.push((item, next));
                }
            }
            Expr::Compare { lhs, rhs, .. } => {
                stack.push((lhs, next));
                stack.push((rhs, next));
            }
            Expr::Coalesce { args, .. } => {
                for a in args {
                    stack.push((a, next));
                }
            }
            Expr::NullIf { first, second, .. } => {
                stack.push((first, next));
                stack.push((second, next));
            }
            Expr::Case {
                whens, else_branch, ..
            } => {
                for (c, t) in whens {
                    stack.push((c, next));
                    stack.push((t, next));
                }
                if let Some(eb) = else_branch {
                    stack.push((eb, next));
                }
            }
            Expr::FuncCall { args, over, .. } => {
                for a in args {
                    stack.push((a, next));
                }
                if let Some(win) = over {
                    for pe in &win.partition_by {
                        stack.push((pe, next));
                    }
                    for oi in &win.order_by {
                        stack.push((&oi.expr, next));
                    }
                }
            }
        }
    }
    max_h
}

/// Iterative explicit-stack Drop so deep expression trees never overflow the call stack.
impl Drop for Expr {
    fn drop(&mut self) {
        let mut stack = Vec::new();
        self.drain_children(&mut stack);
        while let Some(mut node) = stack.pop() {
            node.drain_children(&mut stack);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinKind {
    Inner,
    Left,
    Right,
    Full,
    Cross,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableRef {
    pub table: Ident,
    pub alias: Option<Ident>,
    pub span: RawSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinClause {
    pub kind: JoinKind,
    pub rel: TableRef,
    pub on: Option<Expr>,
    pub span: RawSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectItem {
    Star {
        qualifier: Option<Ident>,
        span: RawSpan,
    },
    Expr {
        expr: Expr,
        alias: Option<Ident>,
        span: RawSpan,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CteDef {
    pub name: Ident,
    pub col_aliases: Vec<Ident>,
    pub query: Box<SelectQuery>,
    pub span: RawSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectQuery {
    pub ctes: Vec<CteDef>,
    pub distinct: bool,
    pub items: Vec<SelectItem>,
    pub from: Option<TableRef>,
    pub joins: Vec<JoinClause>,
    pub where_clause: Option<Box<Expr>>,
    pub group_by: Vec<Expr>,
    pub having: Option<Box<Expr>>,
    pub order_by: Vec<OrderItem>,
    pub limit: Option<u64>,
    pub span: RawSpan,
}

/// Iterative explicit-stack Drop so deeply nested WITH CTE chains never overflow the call stack.
impl Drop for SelectQuery {
    fn drop(&mut self) {
        if self.ctes.is_empty() {
            return;
        }
        let mut stack: Vec<CteDef> = Vec::new();
        stack.append(&mut self.ctes);
        while let Some(mut cte) = stack.pop() {
            stack.append(&mut cte.query.ctes);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckDocument {
    pub ddls: Vec<DdlStmt>,
    pub query: SelectQuery,
    pub ast_nodes: usize,
    pub token_count: usize,
}
