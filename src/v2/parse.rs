use crate::v2::ast::{
    AddOp, CheckDocument, CmpOp, ColDef, CteDef, DdlStmt, DefaultExpr, Expr, Ident, JoinClause,
    JoinKind, Literal, MulOp, OrderItem, ScalarType, SelectItem, SelectQuery, TableRef, UnaryOp,
    WindowSpec,
};
use crate::v2::lex::{validate_timestamp_literal, Token, TokenKind};
use crate::v2::limits::{with_depth as guard_depth, AstBudget, MAX_CTES, MAX_JOINS};
use crate::v2::span::RawSpan;

pub use crate::v2::limits::{DEFAULT_MAX_DEPTH, HARD_MAX_DEPTH, MAX_AST_NODES_CHECK};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub rule_id: &'static str,
    pub code: &'static str,
    pub message: String,
    pub span: RawSpan,
}

impl ParseError {
    fn syntax(message: impl Into<String>, span: RawSpan) -> Self {
        Self {
            rule_id: "DQT006",
            code: "syntax",
            message: message.into(),
            span,
        }
    }

    fn unsupported_stmt(message: impl Into<String>, span: RawSpan) -> Self {
        Self {
            rule_id: "DQT008",
            code: "unsupported_statement",
            message: message.into(),
            span,
        }
    }

    fn unsupported_type(message: impl Into<String>, span: RawSpan) -> Self {
        Self {
            rule_id: "DQT119",
            code: "unsupported_type",
            message: message.into(),
            span,
        }
    }

    fn depth(max_depth: usize, span: RawSpan) -> Self {
        Self {
            rule_id: "DQT004",
            code: "depth_limit",
            message: format!("nesting depth exceeded maximum of {max_depth}"),
            span,
        }
    }

    fn budget(message: impl Into<String>, span: RawSpan) -> Self {
        Self {
            rule_id: "DQT005",
            code: "budget_limit",
            message: message.into(),
            span,
        }
    }
}

pub fn parse_check_document(
    tokens: &[Token],
    max_depth: usize,
    max_ast_nodes: usize,
) -> Result<CheckDocument, ParseError> {
    let mut parser = Parser::new(tokens, max_depth, max_ast_nodes);
    let mut ddls = Vec::new();
    while !parser.at_eof() {
        if parser.is_query_start() {
            let query = parser.parse_select_query()?;
            parser.expect_semi()?;
            if !parser.at_eof() {
                if parser.is_unsupported_stmt_start() {
                    let sp = parser.peek().span;
                    return Err(ParseError::unsupported_stmt(
                        "unsupported statement after SELECT query",
                        sp,
                    ));
                }
                return Err(ParseError::syntax(
                    "unexpected tokens after SELECT query; check mode accepts a single query",
                    parser.peek().span,
                ));
            }
            return Ok(CheckDocument {
                ddls,
                query,
                ast_nodes: parser.budget.used(),
                token_count: tokens.len().saturating_sub(1),
            });
        }
        let ddl = parser.parse_ddl_stmt()?;
        parser.expect_semi()?;
        ddls.push(ddl);
    }

    Err(ParseError::syntax(
        "expected SELECT query",
        parser.peek().span,
    ))
}

pub fn parse_ddl_statements(
    tokens: &[Token],
    max_depth: usize,
    max_ast_nodes: usize,
) -> Result<(Vec<DdlStmt>, usize), ParseError> {
    let mut parser = Parser::new(tokens, max_depth, max_ast_nodes);
    let mut ddls = Vec::new();
    while !parser.at_eof() {
        if parser.is_query_start() {
            return Err(ParseError::unsupported_stmt(
                "SELECT/WITH query is not allowed in a DDL section",
                parser.peek().span,
            ));
        }
        let ddl = parser.parse_ddl_stmt()?;
        parser.expect_semi()?;
        ddls.push(ddl);
    }
    Ok((ddls, parser.budget.used()))
}

pub fn parse_single_query(
    tokens: &[Token],
    max_depth: usize,
    max_ast_nodes: usize,
) -> Result<(SelectQuery, usize), ParseError> {
    let mut parser = Parser::new(tokens, max_depth, max_ast_nodes);
    if parser.at_eof() {
        return Err(ParseError::syntax(
            "expected SELECT query",
            parser.peek().span,
        ));
    }
    if !parser.is_query_start() {
        if parser.is_unsupported_stmt_start() || parser.is_ddl_start() {
            return Err(ParseError::unsupported_stmt(
                "expected SELECT/WITH query, found non-query statement",
                parser.peek().span,
            ));
        }
        return Err(ParseError::syntax(
            "expected SELECT or WITH",
            parser.peek().span,
        ));
    }
    let query = parser.parse_select_query()?;
    parser.expect_semi()?;
    if !parser.at_eof() {
        return Err(ParseError::syntax(
            "expected single SELECT query terminated by ';'",
            parser.peek().span,
        ));
    }
    Ok((query, parser.budget.used()))
}

pub fn parse_query_list(
    tokens: &[Token],
    max_depth: usize,
    max_ast_nodes: usize,
) -> Result<Vec<(SelectQuery, usize)>, ParseError> {
    let mut parser = Parser::new(tokens, max_depth, max_ast_nodes);
    let mut queries = Vec::new();
    while !parser.at_eof() {
        if !parser.is_query_start() {
            if parser.is_unsupported_stmt_start() || parser.is_ddl_start() {
                return Err(ParseError::unsupported_stmt(
                    "expected SELECT/WITH query, found non-query statement",
                    parser.peek().span,
                ));
            }
            return Err(ParseError::syntax(
                "expected SELECT or WITH",
                parser.peek().span,
            ));
        }
        let before = parser.budget.used();
        let query = parser.parse_select_query()?;
        parser.expect_semi()?;
        let used = parser.budget.used().saturating_sub(before).max(1);
        queries.push((query, used));
    }
    Ok(queries)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    depth: usize,
    max_depth: usize,
    budget: AstBudget,
}

type NumericSpecParse = (Option<(u16, u16)>, Option<RawSpan>);
type ExprRes = Result<(Box<Expr>, usize), Box<ParseError>>;

struct CteParseFrame {
    query_start: RawSpan,
    ctes: Vec<CteDef>,
    cte_name: Ident,
    cte_col_aliases: Vec<Ident>,
    cte_start: RawSpan,
}

enum InfixStep {
    More(Box<Expr>, usize),
    Done(Box<Expr>, usize),
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [Token], max_depth: usize, max_ast_nodes: usize) -> Self {
        Self {
            tokens,
            pos: 0,
            depth: 0,
            max_depth,
            budget: AstBudget::new(max_ast_nodes),
        }
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_at(&self, delta: usize) -> &Token {
        let idx = (self.pos + delta).min(self.tokens.len() - 1);
        &self.tokens[idx]
    }

    fn at_eof(&self) -> bool {
        matches!(self.peek().kind, TokenKind::Eof)
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn debit_node(&mut self, span: RawSpan) -> Result<(), ParseError> {
        if !self.budget.debit() {
            return Err(ParseError::budget(
                format!(
                    "AST node count exceeded budget of {}",
                    self.budget.used().saturating_sub(1)
                ),
                span,
            ));
        }
        Ok(())
    }

    fn with_depth_expr(&mut self, span: RawSpan, min_bp: u8) -> ExprRes {
        let max_depth = self.max_depth;
        let mut depth = self.depth;
        let res = guard_depth(
            &mut depth,
            max_depth,
            || Box::new(ParseError::depth(max_depth, span)),
            |d| {
                self.depth = *d;
                let inner = self.parse_expr_box(min_bp);
                *d = self.depth;
                inner
            },
        );
        self.depth = depth;
        res
    }

    fn check_height(&self, height: usize, span: RawSpan) -> Result<usize, ParseError> {
        if height > self.max_depth {
            return Err(ParseError::depth(self.max_depth, span));
        }
        Ok(height)
    }

    fn peek_kw(&self, kw: &str) -> bool {
        matches!(&self.peek().kind, TokenKind::Ident(s) if s == kw)
    }

    fn peek_kw_at(&self, delta: usize, kw: &str) -> bool {
        matches!(&self.peek_at(delta).kind, TokenKind::Ident(s) if s == kw)
    }

    fn eat_kw(&mut self, kw: &str) -> Option<RawSpan> {
        if self.peek_kw(kw) {
            Some(self.advance().span)
        } else {
            None
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<RawSpan, ParseError> {
        if self.peek_kw(kw) {
            Ok(self.advance().span)
        } else {
            Err(ParseError::syntax(
                format!("expected keyword '{kw}'"),
                self.peek().span,
            ))
        }
    }

    fn expect_semi(&mut self) -> Result<RawSpan, ParseError> {
        if matches!(self.peek().kind, TokenKind::Semi) {
            Ok(self.advance().span)
        } else {
            Err(ParseError::syntax("expected ';'", self.peek().span))
        }
    }

    fn expect_lparen(&mut self) -> Result<RawSpan, ParseError> {
        if matches!(self.peek().kind, TokenKind::LParen) {
            Ok(self.advance().span)
        } else {
            Err(ParseError::syntax("expected '('", self.peek().span))
        }
    }

    fn expect_rparen(&mut self) -> Result<RawSpan, ParseError> {
        if matches!(self.peek().kind, TokenKind::RParen) {
            Ok(self.advance().span)
        } else {
            Err(ParseError::syntax("expected ')'", self.peek().span))
        }
    }

    fn expect_ident(&mut self) -> Result<Ident, ParseError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(name) => {
                if is_strictly_reserved(&name) {
                    return Err(ParseError::syntax(
                        format!("unexpected reserved keyword '{name}' where identifier expected"),
                        tok.span,
                    ));
                }
                self.advance();
                Ok(Ident {
                    name,
                    span: tok.span,
                })
            }
            _ => Err(ParseError::syntax("expected identifier", tok.span)),
        }
    }

    fn is_query_start(&self) -> bool {
        self.peek_kw("select") || self.peek_kw("with")
    }

    fn is_ddl_start(&self) -> bool {
        self.peek_kw("create") || self.peek_kw("alter") || self.peek_kw("drop")
    }

    fn is_unsupported_stmt_start(&self) -> bool {
        matches!(
            &self.peek().kind,
            TokenKind::Ident(s) if matches!(
                s.as_str(),
                "begin"
                    | "commit"
                    | "rollback"
                    | "start"
                    | "savepoint"
                    | "release"
                    | "insert"
                    | "update"
                    | "delete"
                    | "truncate"
                    | "merge"
                    | "copy"
                    | "set"
                    | "reset"
                    | "show"
                    | "explain"
                    | "analyze"
                    | "vacuum"
                    | "grant"
                    | "revoke"
                    | "comment"
                    | "do"
                    | "values"
            )
        )
    }

    fn parse_ddl_stmt(&mut self) -> Result<DdlStmt, ParseError> {
        let start = self.peek().span;
        if self.is_unsupported_stmt_start() {
            let kw = match &self.peek().kind {
                TokenKind::Ident(s) => s.clone(),
                _ => String::new(),
            };
            return Err(ParseError::unsupported_stmt(
                format!("unsupported statement starting with '{kw}'"),
                start,
            ));
        }

        if self.eat_kw("create").is_some() {
            return self.parse_create(start);
        }
        if self.eat_kw("alter").is_some() {
            return self.parse_alter(start);
        }
        if self.eat_kw("drop").is_some() {
            return self.parse_drop(start);
        }

        Err(ParseError::syntax(
            "expected DDL statement or SELECT query",
            start,
        ))
    }

    fn parse_create(&mut self, start: RawSpan) -> Result<DdlStmt, ParseError> {
        if self.peek_kw("or")
            || self.peek_kw("temp")
            || self.peek_kw("temporary")
            || self.peek_kw("materialized")
            || self.peek_kw("view")
            || self.peek_kw("unique")
            || self.peek_kw("index")
            || self.peek_kw("schema")
            || self.peek_kw("type")
            || self.peek_kw("domain")
            || self.peek_kw("function")
            || self.peek_kw("procedure")
            || self.peek_kw("trigger")
            || self.peek_kw("sequence")
            || self.peek_kw("extension")
            || self.peek_kw("policy")
            || self.peek_kw("rule")
        {
            return Err(ParseError::unsupported_stmt(
                "only CREATE TABLE is supported; use query sections in place of views",
                start,
            ));
        }

        self.expect_kw("table")?;
        if self.peek_kw("if") {
            return Err(ParseError::unsupported_stmt(
                "IF NOT EXISTS is not supported in CREATE TABLE",
                self.peek().span,
            ));
        }

        let table = self.expect_ident()?;
        self.debit_node(table.span)?;
        self.expect_lparen()?;
        let mut cols = Vec::new();
        loop {
            if self.is_table_constraint_start() {
                return Err(ParseError::unsupported_stmt(
                    "table-level constraints are not supported in CREATE TABLE",
                    self.peek().span,
                ));
            }
            let col = self.parse_col_def()?;
            cols.push(col);
            if matches!(self.peek().kind, TokenKind::Comma) {
                self.advance();
                continue;
            }
            break;
        }
        let end = self.expect_rparen()?;
        if !matches!(self.peek().kind, TokenKind::Semi) && self.peek_kw("inherits") {
            return Err(ParseError::unsupported_stmt(
                "table INHERITS clause is not supported",
                self.peek().span,
            ));
        }
        Ok(DdlStmt::CreateTable {
            table,
            cols,
            span: start.join(end),
        })
    }

    fn is_table_constraint_start(&self) -> bool {
        self.peek_kw("constraint")
            || self.peek_kw("primary")
            || self.peek_kw("unique")
            || self.peek_kw("foreign")
            || self.peek_kw("check")
            || self.peek_kw("exclude")
    }

    fn parse_col_def(&mut self) -> Result<ColDef, ParseError> {
        let name = self.expect_ident()?;
        self.debit_node(name.span)?;
        let (ty, ty_span) = self.parse_type()?;
        let mut nullable: Option<bool> = None;
        let mut default: Option<DefaultExpr> = None;
        let mut end = ty_span;

        loop {
            if self.peek_kw("not") {
                let sp = self.advance().span;
                let null_sp = self.expect_kw("null")?;
                if nullable.is_some() {
                    return Err(ParseError::syntax(
                        "duplicate NULL / NOT NULL constraint",
                        sp.join(null_sp),
                    ));
                }
                nullable = Some(false);
                end = null_sp;
            } else if self.peek_kw("null") {
                let sp = self.advance().span;
                if nullable.is_some() {
                    return Err(ParseError::syntax(
                        "duplicate NULL / NOT NULL constraint",
                        sp,
                    ));
                }
                nullable = Some(true);
                end = sp;
            } else if self.peek_kw("default") {
                let def_kw = self.advance().span;
                if default.is_some() {
                    return Err(ParseError::syntax("duplicate DEFAULT clause", def_kw));
                }
                let def_expr = self.parse_default_literal()?;
                end = def_expr.span;
                default = Some(def_expr);
            } else if self.peek_kw("primary")
                || self.peek_kw("unique")
                || self.peek_kw("references")
                || self.peek_kw("check")
                || self.peek_kw("constraint")
                || self.peek_kw("generated")
                || self.peek_kw("collate")
            {
                return Err(ParseError::unsupported_stmt(
                    "column constraints beyond NULL/NOT NULL/DEFAULT are not supported",
                    self.peek().span,
                ));
            } else {
                break;
            }
        }

        Ok(ColDef {
            span: name.span.join(end),
            name,
            ty,
            ty_span,
            nullable,
            default,
        })
    }

    fn parse_default_literal(&mut self) -> Result<DefaultExpr, ParseError> {
        let mut negated = false;
        let start = self.peek().span;
        if matches!(self.peek().kind, TokenKind::Minus) {
            negated = true;
            self.advance();
            match self.peek().kind {
                TokenKind::IntLit(_) | TokenKind::DecLit(_) | TokenKind::SciLit(_) => {}
                _ => {
                    return Err(ParseError::syntax(
                        "unary '-' in DEFAULT requires a numeric literal",
                        self.peek().span,
                    ));
                }
            }
        }
        let (lit, lit_span) = self.parse_literal_token()?;
        Ok(DefaultExpr {
            lit,
            negated,
            span: start.join(lit_span),
        })
    }

    fn parse_alter(&mut self, start: RawSpan) -> Result<DdlStmt, ParseError> {
        if !self.peek_kw("table") {
            return Err(ParseError::unsupported_stmt(
                "only ALTER TABLE is supported",
                start,
            ));
        }
        self.advance();
        if self.peek_kw("if") {
            return Err(ParseError::unsupported_stmt(
                "IF EXISTS is not supported in ALTER TABLE",
                self.peek().span,
            ));
        }
        let table = self.expect_ident()?;
        self.debit_node(table.span)?;

        let stmt = if self.eat_kw("add").is_some() {
            if self.peek_kw("constraint")
                || self.peek_kw("primary")
                || self.peek_kw("unique")
                || self.peek_kw("foreign")
                || self.peek_kw("check")
            {
                return Err(ParseError::unsupported_stmt(
                    "ALTER TABLE ADD CONSTRAINT is not supported",
                    self.peek().span,
                ));
            }
            self.expect_kw("column")?;
            if self.peek_kw("if") {
                return Err(ParseError::unsupported_stmt(
                    "IF NOT EXISTS is not supported in ADD COLUMN",
                    self.peek().span,
                ));
            }
            let col = self.parse_col_def()?;
            let end = col.span;
            DdlStmt::AlterAddColumn {
                table,
                col,
                span: start.join(end),
            }
        } else if self.eat_kw("drop").is_some() {
            if self.peek_kw("constraint") {
                return Err(ParseError::unsupported_stmt(
                    "ALTER TABLE DROP CONSTRAINT is not supported",
                    self.peek().span,
                ));
            }
            self.expect_kw("column")?;
            if self.peek_kw("if") {
                return Err(ParseError::unsupported_stmt(
                    "IF EXISTS is not supported in DROP COLUMN",
                    self.peek().span,
                ));
            }
            let col = self.expect_ident()?;
            if self.peek_kw("cascade") || self.peek_kw("restrict") {
                return Err(ParseError::unsupported_stmt(
                    "CASCADE/RESTRICT is not supported in DROP COLUMN",
                    self.peek().span,
                ));
            }
            let end = col.span;
            DdlStmt::AlterDropColumn {
                table,
                col,
                span: start.join(end),
            }
        } else if self.eat_kw("rename").is_some() {
            if self.eat_kw("column").is_some() {
                let from = self.expect_ident()?;
                self.expect_kw("to")?;
                let to = self.expect_ident()?;
                let end = to.span;
                DdlStmt::AlterRenameColumn {
                    table,
                    from,
                    to,
                    span: start.join(end),
                }
            } else if self.eat_kw("to").is_some() {
                let to = self.expect_ident()?;
                let end = to.span;
                DdlStmt::AlterRenameTable {
                    table,
                    to,
                    span: start.join(end),
                }
            } else {
                return Err(ParseError::syntax(
                    "expected COLUMN or TO after RENAME",
                    self.peek().span,
                ));
            }
        } else if self.eat_kw("alter").is_some() {
            self.expect_kw("column")?;
            let col = self.expect_ident()?;
            if self.eat_kw("type").is_some() {
                let (new_type, type_span) = self.parse_type()?;
                if self.peek_kw("using") {
                    return Err(ParseError::unsupported_stmt(
                        "ALTER COLUMN TYPE ... USING is not supported",
                        self.peek().span,
                    ));
                }
                DdlStmt::AlterColumnType {
                    table,
                    col,
                    new_type,
                    type_span,
                    span: start.join(type_span),
                }
            } else if self.eat_kw("set").is_some() {
                if self.peek_kw("default") {
                    return Err(ParseError::unsupported_stmt(
                        "ALTER COLUMN SET DEFAULT is not supported",
                        self.peek().span,
                    ));
                }
                if self.peek_kw("data") {
                    return Err(ParseError::unsupported_stmt(
                        "use ALTER COLUMN <col> TYPE <type> without SET DATA",
                        self.peek().span,
                    ));
                }
                self.expect_kw("not")?;
                let end = self.expect_kw("null")?;
                DdlStmt::AlterColumnSetNotNull {
                    table,
                    col,
                    span: start.join(end),
                }
            } else if self.eat_kw("drop").is_some() {
                if self.peek_kw("default") {
                    return Err(ParseError::unsupported_stmt(
                        "ALTER COLUMN DROP DEFAULT is not supported",
                        self.peek().span,
                    ));
                }
                self.expect_kw("not")?;
                let end = self.expect_kw("null")?;
                DdlStmt::AlterColumnDropNotNull {
                    table,
                    col,
                    span: start.join(end),
                }
            } else {
                return Err(ParseError::unsupported_stmt(
                    "unsupported ALTER COLUMN action",
                    self.peek().span,
                ));
            }
        } else {
            return Err(ParseError::unsupported_stmt(
                "unsupported ALTER TABLE action",
                self.peek().span,
            ));
        };

        // Multi-action comma-separated ALTER TABLE -> always-blocking DQT008
        if matches!(self.peek().kind, TokenKind::Comma) {
            return Err(ParseError::unsupported_stmt(
                "multi-action comma-separated ALTER TABLE statements are not supported",
                self.peek().span,
            ));
        }

        Ok(stmt)
    }

    fn parse_drop(&mut self, start: RawSpan) -> Result<DdlStmt, ParseError> {
        if !self.peek_kw("table") {
            return Err(ParseError::unsupported_stmt(
                "only DROP TABLE is supported",
                start,
            ));
        }
        self.advance();
        if self.peek_kw("if") {
            return Err(ParseError::unsupported_stmt(
                "IF EXISTS is not supported in DROP TABLE",
                self.peek().span,
            ));
        }
        let table = self.expect_ident()?;
        self.debit_node(table.span)?;
        if self.peek_kw("cascade") || self.peek_kw("restrict") {
            return Err(ParseError::unsupported_stmt(
                "CASCADE/RESTRICT is not supported in DROP TABLE",
                self.peek().span,
            ));
        }
        let end = table.span;
        Ok(DdlStmt::DropTable {
            table,
            span: start.join(end),
        })
    }

    fn parse_type(&mut self) -> Result<(ScalarType, RawSpan), ParseError> {
        let tok = self.peek().clone();
        let TokenKind::Ident(name) = tok.kind else {
            return Err(ParseError::syntax("expected type name", tok.span));
        };
        self.advance();
        let start = tok.span;
        let mut end = start;

        let ty = match name.as_str() {
            "int" | "integer" | "int4" => {
                self.reject_unsupported_type_modifier(&name)?;
                ScalarType::Int
            }
            "bigint" | "int8" => {
                self.reject_unsupported_type_modifier(&name)?;
                ScalarType::BigInt
            }
            "real" | "float4" => {
                self.reject_unsupported_type_modifier(&name)?;
                ScalarType::Real
            }
            "double" => {
                if let Some(sp) = self.eat_kw("precision") {
                    end = sp;
                }
                self.reject_unsupported_type_modifier("double precision")?;
                ScalarType::Double
            }
            "float" | "float8" => {
                self.reject_unsupported_type_modifier(&name)?;
                ScalarType::Double
            }
            "bool" | "boolean" => {
                self.reject_unsupported_type_modifier(&name)?;
                ScalarType::Bool
            }
            "text" => {
                self.reject_unsupported_type_modifier(&name)?;
                ScalarType::Text { max_len: None }
            }
            "varchar" => {
                let (max_len, mod_end) = self.parse_optional_varchar_len()?;
                if let Some(e) = mod_end {
                    end = e;
                }
                ScalarType::Text { max_len }
            }
            "character" => {
                if self.eat_kw("varying").is_some() {
                    let (max_len, mod_end) = self.parse_optional_varchar_len()?;
                    if let Some(e) = mod_end {
                        end = e;
                    }
                    ScalarType::Text { max_len }
                } else {
                    return Err(ParseError::unsupported_type(
                        "type 'character' is not supported; use TEXT or VARCHAR(n)",
                        start,
                    ));
                }
            }
            "numeric" | "decimal" => {
                let (spec, mod_end) = self.parse_optional_numeric_spec()?;
                if let Some(e) = mod_end {
                    end = e;
                }
                ScalarType::Numeric { spec }
            }
            "timestamp" => {
                if matches!(self.peek().kind, TokenKind::LParen) {
                    return Err(ParseError::unsupported_type(
                        "precision modifier on TIMESTAMP is not supported",
                        self.peek().span,
                    ));
                }
                if self.eat_kw("with").is_some() {
                    self.expect_kw("time")?;
                    end = self.expect_kw("zone")?;
                    ScalarType::Timestamptz
                } else if self.eat_kw("without").is_some() {
                    self.expect_kw("time")?;
                    end = self.expect_kw("zone")?;
                    ScalarType::Timestamp
                } else {
                    ScalarType::Timestamp
                }
            }
            "timestamptz" => {
                self.reject_unsupported_type_modifier(&name)?;
                ScalarType::Timestamptz
            }
            _ => {
                return Err(ParseError::unsupported_type(
                    format!("unsupported SQL type '{name}'"),
                    start,
                ));
            }
        };

        if matches!(self.peek().kind, TokenKind::LBracket) {
            return Err(ParseError::unsupported_type(
                "array types are not supported",
                self.peek().span,
            ));
        }

        Ok((ty, start.join(end)))
    }

    fn reject_unsupported_type_modifier(&self, ty_name: &str) -> Result<(), ParseError> {
        if matches!(self.peek().kind, TokenKind::LParen) {
            return Err(ParseError::unsupported_type(
                format!("type modifier on '{ty_name}' is not supported"),
                self.peek().span,
            ));
        }
        Ok(())
    }

    fn parse_optional_varchar_len(&mut self) -> Result<(Option<u32>, Option<RawSpan>), ParseError> {
        if !matches!(self.peek().kind, TokenKind::LParen) {
            return Ok((None, None));
        }
        self.advance();
        let n_tok = self.peek().clone();
        let n_val = match n_tok.kind {
            TokenKind::IntLit(raw) => {
                self.advance();
                raw.parse::<u32>().map_err(|_| {
                    ParseError::syntax("VARCHAR length out of range (1..=10485760)", n_tok.span)
                })?
            }
            _ => {
                return Err(ParseError::syntax(
                    "expected positive integer length in VARCHAR(n)",
                    n_tok.span,
                ));
            }
        };
        if !(1..=10_485_760).contains(&n_val) {
            return Err(ParseError::syntax(
                "VARCHAR length must be between 1 and 10485760",
                n_tok.span,
            ));
        }
        let end = self.expect_rparen()?;
        Ok((Some(n_val), Some(end)))
    }

    fn parse_optional_numeric_spec(&mut self) -> Result<NumericSpecParse, ParseError> {
        if !matches!(self.peek().kind, TokenKind::LParen) {
            return Ok((None, None));
        }
        self.advance();
        let p_tok = self.peek().clone();
        let p_val = match p_tok.kind {
            TokenKind::IntLit(raw) => {
                self.advance();
                raw.parse::<u16>().map_err(|_| {
                    ParseError::syntax("NUMERIC precision out of range (1..=1000)", p_tok.span)
                })?
            }
            _ => {
                return Err(ParseError::syntax(
                    "expected integer precision in NUMERIC(p[,s])",
                    p_tok.span,
                ));
            }
        };
        if !(1..=1000).contains(&p_val) {
            return Err(ParseError::syntax(
                "NUMERIC precision must be between 1 and 1000",
                p_tok.span,
            ));
        }

        let s_val = if matches!(self.peek().kind, TokenKind::Comma) {
            self.advance();
            let s_tok = self.peek().clone();
            let s = match s_tok.kind {
                TokenKind::IntLit(raw) => {
                    self.advance();
                    raw.parse::<u16>()
                        .map_err(|_| ParseError::syntax("NUMERIC scale out of range", s_tok.span))?
                }
                _ => {
                    return Err(ParseError::syntax(
                        "expected non-negative integer scale in NUMERIC(p,s)",
                        s_tok.span,
                    ));
                }
            };
            if s > p_val {
                return Err(ParseError::syntax(
                    format!("NUMERIC scale {s} exceeds precision {p_val}"),
                    s_tok.span,
                ));
            }
            s
        } else {
            0
        };
        let end = self.expect_rparen()?;
        Ok((Some((p_val, s_val)), Some(end)))
    }

    fn parse_select_query(&mut self) -> Result<SelectQuery, ParseError> {
        let saved_depth = self.depth;
        let res = self.parse_select_query_iter();
        self.depth = saved_depth;
        res
    }

    fn parse_select_query_iter(&mut self) -> Result<SelectQuery, ParseError> {
        let mut cte_stack: Vec<CteParseFrame> = Vec::new();

        'outer: loop {
            let start = self.peek().span;
            self.debit_node(start)?;

            if self.eat_kw("with").is_some() {
                if self.peek_kw("recursive") {
                    return Err(ParseError {
                        rule_id: "DQT115",
                        code: "recursive_cte_unsupported",
                        message: "WITH RECURSIVE CTEs are not supported".to_string(),
                        span: self.peek().span,
                    });
                }
                if self.depth >= self.max_depth {
                    return Err(ParseError::depth(self.max_depth, self.peek().span));
                }
                self.depth += 1;
                let (cte_name, cte_col_aliases, cte_start) = self.parse_cte_header()?;
                cte_stack.push(CteParseFrame {
                    query_start: start,
                    ctes: Vec::new(),
                    cte_name,
                    cte_col_aliases,
                    cte_start,
                });
                continue 'outer;
            }

            let mut finished = self.parse_select_body(start, Vec::new())?;

            while let Some(mut frame) = cte_stack.pop() {
                self.depth -= 1;
                let end = self.expect_rparen()?;
                frame.ctes.push(CteDef {
                    name: frame.cte_name,
                    col_aliases: frame.cte_col_aliases,
                    query: Box::new(finished),
                    span: frame.cte_start.join(end),
                });

                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                    if frame.ctes.len() >= MAX_CTES {
                        return Err(ParseError::budget(
                            format!("CTE count exceeded maximum of {MAX_CTES}"),
                            self.peek().span,
                        ));
                    }
                    if self.depth >= self.max_depth {
                        return Err(ParseError::depth(self.max_depth, self.peek().span));
                    }
                    self.depth += 1;
                    let (cte_name, cte_col_aliases, cte_start) = self.parse_cte_header()?;
                    frame.cte_name = cte_name;
                    frame.cte_col_aliases = cte_col_aliases;
                    frame.cte_start = cte_start;
                    cte_stack.push(frame);
                    continue 'outer;
                }

                finished = self.parse_select_body(frame.query_start, frame.ctes)?;
            }

            return Ok(finished);
        }
    }

    #[inline(never)]
    fn parse_cte_header(&mut self) -> Result<(Ident, Vec<Ident>, RawSpan), ParseError> {
        let name = self.expect_ident()?;
        let start = name.span;
        let mut col_aliases = Vec::new();
        if matches!(self.peek().kind, TokenKind::LParen) {
            self.advance();
            loop {
                col_aliases.push(self.expect_ident()?);
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                    continue;
                }
                break;
            }
            self.expect_rparen()?;
        }
        self.expect_kw("as")?;
        self.expect_lparen()?;
        Ok((name, col_aliases, start))
    }

    #[inline(never)]
    fn parse_select_body(
        &mut self,
        start: RawSpan,
        ctes: Vec<CteDef>,
    ) -> Result<SelectQuery, ParseError> {
        let select_sp = self.expect_kw("select")?;
        let mut distinct = false;
        if self.eat_kw("distinct").is_some() {
            if self.peek_kw("on") {
                return Err(ParseError::unsupported_stmt(
                    "SELECT DISTINCT ON is not supported",
                    self.peek().span,
                ));
            }
            distinct = true;
        }

        let mut items = Vec::new();
        loop {
            let item = self.parse_select_item()?;
            items.push(item);
            if matches!(self.peek().kind, TokenKind::Comma) {
                self.advance();
                continue;
            }
            break;
        }

        let mut end = items.last().map_or(select_sp, |it| match it {
            SelectItem::Star { span, .. } | SelectItem::Expr { span, .. } => *span,
        });

        let mut from = None;
        let mut joins = Vec::new();
        if self.eat_kw("from").is_some() {
            let rel = self.parse_table_ref()?;
            end = rel.span;
            from = Some(rel);

            while let Some(join) = self.try_parse_join()? {
                if joins.len() >= MAX_JOINS {
                    return Err(ParseError::budget(
                        format!("JOIN count exceeded maximum of {MAX_JOINS}"),
                        join.span,
                    ));
                }
                end = join.span;
                joins.push(join);
            }
        }

        let where_clause = if self.eat_kw("where").is_some() {
            let (expr, _) = self.parse_expr()?;
            end = expr.span();
            Some(Box::new(expr))
        } else {
            None
        };

        let mut group_by = Vec::new();
        if self.eat_kw("group").is_some() {
            self.expect_kw("by")?;
            loop {
                let (expr, _) = self.parse_expr()?;
                end = expr.span();
                group_by.push(expr);
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                    continue;
                }
                break;
            }
        }

        let having = if self.eat_kw("having").is_some() {
            let (expr, _) = self.parse_expr()?;
            end = expr.span();
            Some(Box::new(expr))
        } else {
            None
        };

        let mut order_by = Vec::new();
        if self.eat_kw("order").is_some() {
            self.expect_kw("by")?;
            loop {
                let (oi, _) = self.parse_order_item()?;
                end = oi.span;
                order_by.push(oi);
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                    continue;
                }
                break;
            }
        }

        let limit = if self.eat_kw("limit").is_some() {
            let tok = self.peek().clone();
            match tok.kind {
                TokenKind::IntLit(raw) => {
                    self.advance();
                    let val = raw
                        .parse::<u64>()
                        .map_err(|_| ParseError::syntax("LIMIT value out of range", tok.span))?;
                    end = tok.span;
                    Some(val)
                }
                _ => {
                    return Err(ParseError::syntax(
                        "LIMIT requires a non-negative integer literal",
                        tok.span,
                    ));
                }
            }
        } else {
            None
        };

        if self.peek_kw("union")
            || self.peek_kw("intersect")
            || self.peek_kw("except")
            || self.peek_kw("for")
        {
            return Err(ParseError::unsupported_stmt(
                "set operations and row-locking clauses are not supported",
                self.peek().span,
            ));
        }

        Ok(SelectQuery {
            ctes,
            distinct,
            items,
            from,
            joins,
            where_clause,
            group_by,
            having,
            order_by,
            limit,
            span: start.join(end),
        })
    }

    fn parse_select_item(&mut self) -> Result<SelectItem, ParseError> {
        let start = self.peek().span;
        self.debit_node(start)?;

        if matches!(self.peek().kind, TokenKind::Star) {
            let sp = self.advance().span;
            return Ok(SelectItem::Star {
                qualifier: None,
                span: sp,
            });
        }
        // LL(3) check for `<ident>.*`
        if matches!(self.peek().kind, TokenKind::Ident(_))
            && matches!(self.peek_at(1).kind, TokenKind::Dot)
            && matches!(self.peek_at(2).kind, TokenKind::Star)
        {
            let qual = self.expect_ident()?;
            self.advance(); // '.'
            let star_sp = self.advance().span; // '*'
            return Ok(SelectItem::Star {
                qualifier: Some(qual),
                span: start.join(star_sp),
            });
        }

        let (expr, _) = self.parse_expr()?;
        let mut end = expr.span();
        let alias = if self.eat_kw("as").is_some() {
            let a = self.expect_ident()?;
            end = a.span;
            Some(a)
        } else {
            None
        };
        Ok(SelectItem::Expr {
            expr,
            alias,
            span: start.join(end),
        })
    }

    fn parse_table_ref(&mut self) -> Result<TableRef, ParseError> {
        if matches!(self.peek().kind, TokenKind::LParen) || self.peek_kw("lateral") {
            return Err(ParseError::unsupported_stmt(
                "subqueries and LATERAL items in FROM are not supported; use WITH CTEs",
                self.peek().span,
            ));
        }
        let table = self.expect_ident()?;
        let start = table.span;
        let mut end = start;
        let alias = if self.eat_kw("as").is_some() {
            let a = self.expect_ident()?;
            end = a.span;
            Some(a)
        } else if let TokenKind::Ident(ref next_word) = self.peek().kind {
            if !is_clause_or_join_keyword(next_word) && !is_strictly_reserved(next_word) {
                let a = self.expect_ident()?;
                end = a.span;
                Some(a)
            } else {
                None
            }
        } else {
            None
        };
        Ok(TableRef {
            table,
            alias,
            span: start.join(end),
        })
    }

    fn try_parse_join(&mut self) -> Result<Option<JoinClause>, ParseError> {
        let start = self.peek().span;
        if self.peek_kw("natural") {
            return Err(ParseError::unsupported_stmt(
                "NATURAL JOIN is not supported",
                start,
            ));
        }
        let kind = if self.eat_kw("join").is_some() {
            JoinKind::Inner
        } else if self.eat_kw("inner").is_some() {
            self.expect_kw("join")?;
            JoinKind::Inner
        } else if self.eat_kw("left").is_some() {
            let _ = self.eat_kw("outer");
            self.expect_kw("join")?;
            JoinKind::Left
        } else if self.eat_kw("right").is_some() {
            let _ = self.eat_kw("outer");
            self.expect_kw("join")?;
            JoinKind::Right
        } else if self.eat_kw("full").is_some() {
            let _ = self.eat_kw("outer");
            self.expect_kw("join")?;
            JoinKind::Full
        } else if self.eat_kw("cross").is_some() {
            self.expect_kw("join")?;
            JoinKind::Cross
        } else {
            return Ok(None);
        };

        let rel = self.parse_table_ref()?;
        let mut end = rel.span;
        let on = if kind == JoinKind::Cross {
            if self.peek_kw("on") || self.peek_kw("using") {
                return Err(ParseError::syntax(
                    "CROSS JOIN does not accept ON or USING",
                    self.peek().span,
                ));
            }
            None
        } else {
            if self.peek_kw("using") {
                return Err(ParseError::unsupported_stmt(
                    "JOIN ... USING (...) is not supported; use ON",
                    self.peek().span,
                ));
            }
            self.expect_kw("on")?;
            let (pred, _) = self.parse_expr()?;
            end = pred.span();
            Some(pred)
        };

        Ok(Some(JoinClause {
            kind,
            rel,
            on,
            span: start.join(end),
        }))
    }

    fn parse_order_item(&mut self) -> Result<(OrderItem, usize), ParseError> {
        let (expr, expr_h) = self.parse_expr()?;
        let start = expr.span();
        let mut end = start;
        let mut desc = false;
        if let Some(sp) = self.eat_kw("asc") {
            end = sp;
        } else if let Some(sp) = self.eat_kw("desc") {
            desc = true;
            end = sp;
        }
        if self.eat_kw("nulls").is_some() {
            if let Some(sp) = self.eat_kw("first").or_else(|| self.eat_kw("last")) {
                end = sp;
            } else {
                return Err(ParseError::syntax(
                    "expected FIRST or LAST after NULLS",
                    self.peek().span,
                ));
            }
        }
        Ok((
            OrderItem {
                expr,
                desc,
                span: start.join(end),
            },
            expr_h,
        ))
    }

    // ---- Zero-backtracking LL(2) iterative precedence-climbing parser with AST height ceiling ----

    fn parse_expr(&mut self) -> Result<(Expr, usize), ParseError> {
        let (boxed, h) = self.parse_expr_box(0).map_err(|e| *e)?;
        Ok((*boxed, h))
    }

    #[inline(never)]
    fn parse_expr_box(&mut self, min_bp: u8) -> ExprRes {
        let (mut lhs, mut lhs_h) = self.parse_prefix_or_primary(min_bp)?;
        loop {
            match self.parse_infix_step(min_bp, lhs, lhs_h)? {
                InfixStep::More(next_lhs, next_h) => {
                    lhs = next_lhs;
                    lhs_h = next_h;
                }
                InfixStep::Done(done_lhs, done_h) => return Ok((done_lhs, done_h)),
            }
        }
    }

    #[inline(never)]
    fn parse_prefix_or_primary(&mut self, min_bp: u8) -> ExprRes {
        if min_bp <= 30 && self.peek_kw("not") {
            self.parse_prefix_not()
        } else if matches!(self.peek().kind, TokenKind::Minus) {
            self.parse_prefix_neg()
        } else {
            self.parse_primary()
        }
    }

    #[inline(never)]
    fn parse_infix_step(
        &mut self,
        min_bp: u8,
        lhs: Box<Expr>,
        lhs_h: usize,
    ) -> Result<InfixStep, Box<ParseError>> {
        if min_bp <= 70 && matches!(self.peek().kind, TokenKind::Star | TokenKind::Slash) {
            let (e, h) = self.parse_mul_tail(lhs, lhs_h)?;
            return Ok(InfixStep::More(e, h));
        }
        if min_bp <= 60 && matches!(self.peek().kind, TokenKind::Plus | TokenKind::Minus) {
            let (e, h) = self.parse_add_tail(lhs, lhs_h)?;
            return Ok(InfixStep::More(e, h));
        }
        if min_bp <= 50 && matches!(self.peek().kind, TokenKind::Concat) {
            let (e, h) = self.parse_concat_tail(lhs, lhs_h)?;
            return Ok(InfixStep::More(e, h));
        }
        if min_bp <= 40 && self.peek_kw("is") {
            let (e, h) = self.parse_is_null_tail(lhs, lhs_h)?;
            return Ok(InfixStep::More(e, h));
        }
        if min_bp <= 40 && is_cmp_tok(&self.peek().kind) {
            let (e, h) = self.parse_cmp_tail(lhs, lhs_h)?;
            return Ok(InfixStep::More(e, h));
        }
        if min_bp <= 20 && self.peek_kw("and") {
            let (e, h) = self.parse_and_tail(lhs, lhs_h)?;
            return Ok(InfixStep::More(e, h));
        }
        if min_bp <= 10 && self.peek_kw("or") {
            let (e, h) = self.parse_or_tail(lhs, lhs_h)?;
            return Ok(InfixStep::More(e, h));
        }
        Ok(InfixStep::Done(lhs, lhs_h))
    }

    #[inline(never)]
    fn parse_prefix_not(&mut self) -> ExprRes {
        let start = self.advance().span;
        self.debit_node(start)?;
        let (inner, inner_h) = self.with_depth_expr(start, 30)?;
        let span = start.join(inner.span());
        let h = self.check_height(inner_h + 1, span)?;
        Ok((
            Box::new(Expr::Unary {
                op: UnaryOp::Not,
                expr: inner,
                span,
            }),
            h,
        ))
    }

    #[inline(never)]
    fn parse_prefix_neg(&mut self) -> ExprRes {
        let start = self.advance().span;
        self.debit_node(start)?;
        let (inner, inner_h) = self.with_depth_expr(start, 80)?;
        let span = start.join(inner.span());
        let h = self.check_height(inner_h + 1, span)?;
        Ok((
            Box::new(Expr::Unary {
                op: UnaryOp::Neg,
                expr: inner,
                span,
            }),
            h,
        ))
    }

    #[inline(never)]
    fn parse_mul_tail(&mut self, lhs: Box<Expr>, lhs_h: usize) -> ExprRes {
        let start = lhs.span();
        self.debit_node(start)?;
        let mut rest = Vec::new();
        let mut max_h = lhs_h;
        let mut end = start;
        while matches!(self.peek().kind, TokenKind::Star | TokenKind::Slash) {
            let tok = self.advance();
            self.debit_node(tok.span)?;
            let op = match tok.kind {
                TokenKind::Star => MulOp::Mul,
                _ => MulOp::Div,
            };
            let (rhs, rhs_h) = self.with_depth_expr(tok.span, 71)?;
            end = rhs.span();
            if rhs_h > max_h {
                max_h = rhs_h;
            }
            rest.push((op, *rhs));
        }
        let span = start.join(end);
        let h = self.check_height(max_h + 1, span)?;
        Ok((
            Box::new(Expr::MulChain {
                first: lhs,
                rest,
                span,
            }),
            h,
        ))
    }

    #[inline(never)]
    fn parse_add_tail(&mut self, lhs: Box<Expr>, lhs_h: usize) -> ExprRes {
        let start = lhs.span();
        self.debit_node(start)?;
        let mut rest = Vec::new();
        let mut max_h = lhs_h;
        let mut end = start;
        while matches!(self.peek().kind, TokenKind::Plus | TokenKind::Minus) {
            let tok = self.advance();
            self.debit_node(tok.span)?;
            let op = match tok.kind {
                TokenKind::Plus => AddOp::Add,
                _ => AddOp::Sub,
            };
            let (rhs, rhs_h) = self.with_depth_expr(tok.span, 61)?;
            end = rhs.span();
            if rhs_h > max_h {
                max_h = rhs_h;
            }
            rest.push((op, *rhs));
        }
        let span = start.join(end);
        let h = self.check_height(max_h + 1, span)?;
        Ok((
            Box::new(Expr::AddChain {
                first: lhs,
                rest,
                span,
            }),
            h,
        ))
    }

    #[inline(never)]
    #[allow(clippy::boxed_local)]
    fn parse_concat_tail(&mut self, lhs: Box<Expr>, lhs_h: usize) -> ExprRes {
        let start = lhs.span();
        self.debit_node(start)?;
        let mut items = vec![*lhs];
        let mut max_h = lhs_h;
        let mut end = start;
        while matches!(self.peek().kind, TokenKind::Concat) {
            let op_sp = self.advance().span;
            self.debit_node(op_sp)?;
            let (rhs, rhs_h) = self.with_depth_expr(op_sp, 51)?;
            end = rhs.span();
            if rhs_h > max_h {
                max_h = rhs_h;
            }
            items.push(*rhs);
        }
        let span = start.join(end);
        let h = self.check_height(max_h + 1, span)?;
        Ok((Box::new(Expr::ConcatChain { items, span }), h))
    }

    #[inline(never)]
    fn parse_is_null_tail(&mut self, lhs: Box<Expr>, lhs_h: usize) -> ExprRes {
        let start = lhs.span();
        self.advance(); // 'is'
        let negated = self.eat_kw("not").is_some();
        let null_sp = self.expect_kw("null")?;
        let span = start.join(null_sp);
        self.debit_node(span)?;
        let h = self.check_height(lhs_h + 1, span)?;
        Ok((
            Box::new(Expr::IsNull {
                expr: lhs,
                negated,
                span,
            }),
            h,
        ))
    }

    #[inline(never)]
    fn parse_cmp_tail(&mut self, lhs: Box<Expr>, lhs_h: usize) -> ExprRes {
        let start = lhs.span();
        let tok = self.advance();
        self.debit_node(tok.span)?;
        let op = match tok.kind {
            TokenKind::Eq => CmpOp::Eq,
            TokenKind::Neq => CmpOp::Neq,
            TokenKind::Lt => CmpOp::Lt,
            TokenKind::Lte => CmpOp::Lte,
            TokenKind::Gt => CmpOp::Gt,
            _ => CmpOp::Gte,
        };
        let (rhs, rhs_h) = self.with_depth_expr(tok.span, 41)?;
        let span = start.join(rhs.span());
        let h = self.check_height(lhs_h.max(rhs_h) + 1, span)?;
        if is_cmp_tok(&self.peek().kind) {
            return Err(Box::new(ParseError::syntax(
                "chained comparisons require explicit parentheses or AND",
                self.peek().span,
            )));
        }
        Ok((Box::new(Expr::Compare { op, lhs, rhs, span }), h))
    }

    #[inline(never)]
    #[allow(clippy::boxed_local)]
    fn parse_and_tail(&mut self, lhs: Box<Expr>, lhs_h: usize) -> ExprRes {
        let start = lhs.span();
        self.debit_node(start)?;
        let mut items = vec![*lhs];
        let mut max_h = lhs_h;
        let mut end = start;
        while self.peek_kw("and") {
            let op_sp = self.advance().span;
            self.debit_node(op_sp)?;
            let (rhs, rhs_h) = self.with_depth_expr(op_sp, 21)?;
            end = rhs.span();
            if rhs_h > max_h {
                max_h = rhs_h;
            }
            items.push(*rhs);
        }
        let span = start.join(end);
        let h = self.check_height(max_h + 1, span)?;
        Ok((Box::new(Expr::AndChain { items, span }), h))
    }

    #[inline(never)]
    #[allow(clippy::boxed_local)]
    fn parse_or_tail(&mut self, lhs: Box<Expr>, lhs_h: usize) -> ExprRes {
        let start = lhs.span();
        self.debit_node(start)?;
        let mut items = vec![*lhs];
        let mut max_h = lhs_h;
        let mut end = start;
        while self.peek_kw("or") {
            let op_sp = self.advance().span;
            self.debit_node(op_sp)?;
            let (rhs, rhs_h) = self.with_depth_expr(op_sp, 11)?;
            end = rhs.span();
            if rhs_h > max_h {
                max_h = rhs_h;
            }
            items.push(*rhs);
        }
        let span = start.join(end);
        let h = self.check_height(max_h + 1, span)?;
        Ok((Box::new(Expr::OrChain { items, span }), h))
    }

    #[inline(never)]
    fn parse_primary(&mut self) -> ExprRes {
        match &self.peek().kind {
            TokenKind::LParen => self.parse_paren_expr(),
            TokenKind::IntLit(_)
            | TokenKind::DecLit(_)
            | TokenKind::SciLit(_)
            | TokenKind::StrLit { .. } => self.parse_lit_expr(),
            TokenKind::Ident(word) => {
                if word == "null"
                    || word == "true"
                    || word == "false"
                    || self.is_typed_timestamp_literal()
                {
                    return self.parse_lit_expr();
                }
                if word == "cast" && matches!(self.peek_at(1).kind, TokenKind::LParen) {
                    return self.parse_cast_expr();
                }
                if word == "coalesce" && matches!(self.peek_at(1).kind, TokenKind::LParen) {
                    return self.parse_coalesce_expr();
                }
                if word == "nullif" && matches!(self.peek_at(1).kind, TokenKind::LParen) {
                    return self.parse_nullif_expr();
                }
                if word == "case" {
                    return self.parse_case_expr();
                }
                if matches!(self.peek_at(1).kind, TokenKind::LParen) {
                    return self.parse_func_call();
                }
                self.parse_col_ref_expr()
            }
            _ => Err(Box::new(ParseError::syntax(
                "expected expression",
                self.peek().span,
            ))),
        }
    }

    #[inline(never)]
    fn parse_paren_expr(&mut self) -> ExprRes {
        let start = self.advance().span;
        self.debit_node(start)?;
        let (inner, inner_h) = self.with_depth_expr(start, 0)?;
        let end = self.expect_rparen()?;
        let span = start.join(end);
        let h = self.check_height(inner_h + 1, span)?;
        Ok((Box::new(Expr::Paren { expr: inner, span }), h))
    }

    #[inline(never)]
    fn parse_lit_expr(&mut self) -> ExprRes {
        let (lit, span) = self.parse_literal_token()?;
        self.debit_node(span)?;
        let h = self.check_height(1, span)?;
        Ok((Box::new(Expr::Literal { lit, span }), h))
    }

    #[inline(never)]
    fn parse_col_ref_expr(&mut self) -> ExprRes {
        let first = self.expect_ident()?;
        self.debit_node(first.span)?;
        let (qualifier, col, span) = if matches!(self.peek().kind, TokenKind::Dot) {
            self.advance();
            let col = self.expect_ident()?;
            let sp = first.span.join(col.span);
            (Some(first), col, sp)
        } else {
            let sp = first.span;
            (None, first, sp)
        };
        let h = self.check_height(1, span)?;
        Ok((
            Box::new(Expr::ColRef {
                qualifier,
                col,
                span,
            }),
            h,
        ))
    }

    fn is_typed_timestamp_literal(&self) -> bool {
        if self.peek_kw("timestamptz") && matches!(self.peek_at(1).kind, TokenKind::StrLit { .. }) {
            return true;
        }
        if self.peek_kw("timestamp") {
            if matches!(self.peek_at(1).kind, TokenKind::StrLit { .. }) {
                return true;
            }
            if (self.peek_kw_at(1, "with") || self.peek_kw_at(1, "without"))
                && self.peek_kw_at(2, "time")
                && self.peek_kw_at(3, "zone")
                && matches!(self.peek_at(4).kind, TokenKind::StrLit { .. })
            {
                return true;
            }
        }
        false
    }

    fn parse_literal_token(&mut self) -> Result<(Literal, RawSpan), ParseError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::IntLit(raw) => {
                self.advance();
                let val_i128 = raw.parse::<i128>().ok();
                let stripped = raw.trim_start_matches('0');
                let int_digits = if stripped.is_empty() {
                    0u16
                } else {
                    u16::try_from(stripped.len()).unwrap_or(u16::MAX)
                };
                Ok((
                    Literal::Int {
                        val_i128,
                        int_digits,
                    },
                    tok.span,
                ))
            }
            TokenKind::DecLit(raw) => {
                self.advance();
                let (int_part, frac_part) = raw.split_once('.').unwrap_or((&raw, ""));
                let stripped = int_part.trim_start_matches('0');
                let int_digits = if stripped.is_empty() {
                    0u16
                } else {
                    u16::try_from(stripped.len()).unwrap_or(u16::MAX)
                };
                let scale = u16::try_from(frac_part.len()).unwrap_or(u16::MAX);
                Ok((Literal::Decimal { int_digits, scale }, tok.span))
            }
            TokenKind::SciLit(_) => {
                self.advance();
                Ok((Literal::Scientific, tok.span))
            }
            TokenKind::StrLit { char_len, .. } => {
                self.advance();
                Ok((Literal::Text { char_len }, tok.span))
            }
            TokenKind::Ident(ref w) if w == "null" => {
                self.advance();
                Ok((Literal::Null, tok.span))
            }
            TokenKind::Ident(ref w) if w == "true" => {
                self.advance();
                Ok((Literal::Bool(true), tok.span))
            }
            TokenKind::Ident(ref w) if w == "false" => {
                self.advance();
                Ok((Literal::Bool(false), tok.span))
            }
            TokenKind::Ident(ref w) if w == "timestamp" || w == "timestamptz" => {
                let start = self.advance().span;
                let with_tz = if w == "timestamptz" {
                    true
                } else if self.eat_kw("with").is_some() {
                    self.expect_kw("time")?;
                    self.expect_kw("zone")?;
                    true
                } else if self.eat_kw("without").is_some() {
                    self.expect_kw("time")?;
                    self.expect_kw("zone")?;
                    false
                } else {
                    false
                };
                let str_tok = self.peek().clone();
                let TokenKind::StrLit { text, .. } = str_tok.kind else {
                    return Err(ParseError::syntax(
                        "expected string literal after TIMESTAMP/TIMESTAMPTZ",
                        str_tok.span,
                    ));
                };
                self.advance();
                if let Err(msg) = validate_timestamp_literal(&text, with_tz) {
                    return Err(ParseError {
                        rule_id: "DQT003",
                        code: "bad_lexeme",
                        message: msg.to_string(),
                        span: str_tok.span,
                    });
                }
                let lit = if with_tz {
                    Literal::Timestamptz
                } else {
                    Literal::Timestamp
                };
                Ok((lit, start.join(str_tok.span)))
            }
            _ => Err(ParseError::syntax("expected literal", tok.span)),
        }
    }

    #[inline(never)]
    fn parse_cast_expr(&mut self) -> ExprRes {
        let start = self.advance().span; // 'cast'
        self.debit_node(start)?;
        self.expect_lparen()?;
        let (expr, expr_h) = self.with_depth_expr(start, 0)?;
        self.expect_kw("as")?;
        let (target, target_span) = self.parse_type()?;
        let end = self.expect_rparen()?;
        let span = start.join(end);
        let h = self.check_height(expr_h + 1, span)?;
        Ok((
            Box::new(Expr::Cast {
                expr,
                target,
                target_span,
                span,
            }),
            h,
        ))
    }

    #[inline(never)]
    fn parse_coalesce_expr(&mut self) -> ExprRes {
        let start = self.advance().span; // 'coalesce'
        self.debit_node(start)?;
        self.expect_lparen()?;
        let mut args = Vec::new();
        let mut max_h = 0usize;
        if !matches!(self.peek().kind, TokenKind::RParen) {
            loop {
                let (arg, arg_h) = self.with_depth_expr(start, 0)?;
                if arg_h > max_h {
                    max_h = arg_h;
                }
                args.push(*arg);
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                    continue;
                }
                break;
            }
        }
        let end = self.expect_rparen()?;
        let span = start.join(end);
        if self.peek_kw("over") {
            return Err(Box::new(ParseError {
                rule_id: "DQT111",
                code: "invalid_window_fn",
                message: "COALESCE cannot be used with an OVER clause".to_string(),
                span: self.peek().span,
            }));
        }
        let h = self.check_height(max_h + 1, span)?;
        Ok((Box::new(Expr::Coalesce { args, span }), h))
    }

    #[inline(never)]
    fn parse_nullif_expr(&mut self) -> ExprRes {
        let start = self.advance().span; // 'nullif'
        self.debit_node(start)?;
        self.expect_lparen()?;
        let mut args = Vec::new();
        let mut max_h = 0usize;
        if !matches!(self.peek().kind, TokenKind::RParen) {
            loop {
                let (arg, arg_h) = self.with_depth_expr(start, 0)?;
                if arg_h > max_h {
                    max_h = arg_h;
                }
                args.push(arg);
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                    continue;
                }
                break;
            }
        }
        let end = self.expect_rparen()?;
        let span = start.join(end);
        if args.len() != 2 {
            return Err(Box::new(ParseError {
                rule_id: "DQT117",
                code: "invalid_arity",
                message: format!("NULLIF expects exactly 2 arguments, got {}", args.len()),
                span,
            }));
        }
        if self.peek_kw("over") {
            return Err(Box::new(ParseError {
                rule_id: "DQT111",
                code: "invalid_window_fn",
                message: "NULLIF cannot be used with an OVER clause".to_string(),
                span: self.peek().span,
            }));
        }
        let mut iter = args.into_iter();
        let first = iter.next().unwrap_or_else(|| {
            Box::new(Expr::Literal {
                lit: Literal::Null,
                span,
            })
        });
        let second = iter.next().unwrap_or_else(|| {
            Box::new(Expr::Literal {
                lit: Literal::Null,
                span,
            })
        });
        let h = self.check_height(max_h + 1, span)?;
        Ok((
            Box::new(Expr::NullIf {
                first,
                second,
                span,
            }),
            h,
        ))
    }

    #[inline(never)]
    fn parse_case_expr(&mut self) -> ExprRes {
        let start = self.advance().span; // 'case'
        self.debit_node(start)?;
        if !self.peek_kw("when") {
            return Err(Box::new(ParseError::syntax(
                "expected WHEN after CASE (only searched CASE WHEN ... THEN ... END is supported)",
                self.peek().span,
            )));
        }
        let mut whens = Vec::new();
        let mut max_h = 0usize;
        while self.eat_kw("when").is_some() {
            let (cond, ch) = self.with_depth_expr(start, 0)?;
            self.expect_kw("then")?;
            let (then_e, th) = self.with_depth_expr(start, 0)?;
            max_h = max_h.max(ch).max(th);
            whens.push((*cond, *then_e));
        }
        let else_branch = if self.eat_kw("else").is_some() {
            let (el, eh) = self.with_depth_expr(start, 0)?;
            max_h = max_h.max(eh);
            Some(el)
        } else {
            None
        };
        let end = self.expect_kw("end")?;
        let span = start.join(end);
        let h = self.check_height(max_h + 1, span)?;
        Ok((
            Box::new(Expr::Case {
                whens,
                else_branch,
                span,
            }),
            h,
        ))
    }

    #[inline(never)]
    fn parse_func_call(&mut self) -> ExprRes {
        let name_tok = self.advance();
        let TokenKind::Ident(name_str) = name_tok.kind else {
            return Err(Box::new(ParseError::syntax(
                "expected function name",
                name_tok.span,
            )));
        };
        let name = Ident {
            name: name_str,
            span: name_tok.span,
        };
        let start = name.span;
        self.debit_node(start)?;
        self.expect_lparen()?;

        let mut star = false;
        let mut args = Vec::new();
        let mut max_h = 0usize;

        if matches!(self.peek().kind, TokenKind::Star) {
            star = true;
            self.advance();
        } else if !matches!(self.peek().kind, TokenKind::RParen) {
            loop {
                let (arg, arg_h) = self.with_depth_expr(start, 0)?;
                if arg_h > max_h {
                    max_h = arg_h;
                }
                args.push(*arg);
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                    continue;
                }
                break;
            }
        }

        let mut end = self.expect_rparen()?;

        let over = if self.peek_kw("over") {
            let over_start = self.advance().span;
            let (win_spec, win_h, over_end) = self.parse_window_spec(over_start)?;
            if win_h > max_h {
                max_h = win_h;
            }
            end = over_end;
            Some(win_spec)
        } else {
            None
        };

        let span = start.join(end);
        let h = self.check_height(max_h + 1, span)?;
        Ok((
            Box::new(Expr::FuncCall {
                name,
                star,
                args,
                over,
                span,
            }),
            h,
        ))
    }

    #[inline(never)]
    fn parse_window_spec(
        &mut self,
        over_start: RawSpan,
    ) -> Result<(Box<WindowSpec>, usize, RawSpan), Box<ParseError>> {
        self.expect_lparen()?;
        let mut partition_by = Vec::new();
        let mut order_by = Vec::new();
        let mut max_h = 0usize;

        if self.eat_kw("partition").is_some() {
            self.expect_kw("by")?;
            loop {
                let (pe, ph) = self.with_depth_expr(over_start, 0)?;
                if ph > max_h {
                    max_h = ph;
                }
                partition_by.push(*pe);
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                    continue;
                }
                break;
            }
        }
        if self.eat_kw("order").is_some() {
            self.expect_kw("by")?;
            loop {
                let (expr, oh) = self.with_depth_expr(over_start, 0)?;
                if oh > max_h {
                    max_h = oh;
                }
                let oi = self.parse_order_suffix(expr)?;
                order_by.push(oi);
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.advance();
                    continue;
                }
                break;
            }
        }
        if self.peek_kw("rows")
            || self.peek_kw("range")
            || self.peek_kw("groups")
            || self.peek_kw("exclude")
        {
            return Err(Box::new(ParseError::unsupported_stmt(
                "explicit window frame clauses (ROWS/RANGE/GROUPS) are not supported",
                self.peek().span,
            )));
        }
        let over_end = self.expect_rparen()?;
        Ok((
            Box::new(WindowSpec {
                partition_by,
                order_by,
                span: over_start.join(over_end),
            }),
            max_h,
            over_end,
        ))
    }

    #[inline(never)]
    #[allow(clippy::boxed_local)]
    fn parse_order_suffix(&mut self, expr: Box<Expr>) -> Result<OrderItem, Box<ParseError>> {
        let start = expr.span();
        let mut end = start;
        let mut desc = false;
        if let Some(sp) = self.eat_kw("asc") {
            end = sp;
        } else if let Some(sp) = self.eat_kw("desc") {
            desc = true;
            end = sp;
        }
        if self.eat_kw("nulls").is_some() {
            if let Some(sp) = self.eat_kw("first").or_else(|| self.eat_kw("last")) {
                end = sp;
            } else {
                return Err(Box::new(ParseError::syntax(
                    "expected FIRST or LAST after NULLS",
                    self.peek().span,
                )));
            }
        }
        Ok(OrderItem {
            expr: *expr,
            desc,
            span: start.join(end),
        })
    }
}

fn is_cmp_tok(kind: &TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::Eq
            | TokenKind::Neq
            | TokenKind::Lt
            | TokenKind::Lte
            | TokenKind::Gt
            | TokenKind::Gte
    )
}

fn is_strictly_reserved(word: &str) -> bool {
    matches!(
        word,
        "select"
            | "from"
            | "where"
            | "join"
            | "inner"
            | "left"
            | "right"
            | "full"
            | "outer"
            | "cross"
            | "on"
            | "as"
            | "and"
            | "or"
            | "not"
            | "is"
            | "null"
            | "true"
            | "false"
            | "case"
            | "when"
            | "then"
            | "else"
            | "end"
            | "cast"
            | "with"
            | "group"
            | "having"
            | "order"
            | "limit"
            | "create"
            | "alter"
            | "drop"
            | "table"
            | "distinct"
            | "union"
            | "intersect"
            | "except"
    )
}

fn is_clause_or_join_keyword(word: &str) -> bool {
    matches!(
        word,
        "where"
            | "group"
            | "having"
            | "order"
            | "limit"
            | "join"
            | "inner"
            | "left"
            | "right"
            | "full"
            | "outer"
            | "cross"
            | "natural"
            | "on"
            | "using"
            | "union"
            | "intersect"
            | "except"
            | "for"
    )
}
