use std::mem;

const MAX_WORD_BYTES: usize = 31;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Diag {
    pub code: &'static str,
    pub at: usize,
}

impl Diag {
    pub const fn new(code: &'static str, at: usize) -> Self {
        Self { code, at }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarType {
    Int,
    Text,
}

impl ScalarType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Int => "int",
            Self::Text => "text",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Ident {
    pub name: String,
    pub at: usize,
}

#[derive(Debug, Clone)]
pub struct ColDef {
    pub name: Ident,
    pub ty: ScalarType,
    pub required: bool,
}

#[derive(Debug, Clone)]
pub enum Ddl {
    Create {
        start_at: usize,
        table: Ident,
        cols: Vec<ColDef>,
    },
    AlterAdd {
        start_at: usize,
        table: Ident,
        col: ColDef,
    },
}

impl Ddl {
    pub const fn start_at(&self) -> usize {
        match self {
            Self::Create { start_at, .. } | Self::AlterAdd { start_at, .. } => *start_at,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Rel {
    pub table: Ident,
    pub alias: Option<Ident>,
}

#[derive(Debug, Clone)]
pub struct ColRef {
    pub qualifier: Option<Ident>,
    pub col: Ident,
}

impl ColRef {
    pub fn start_at(&self) -> usize {
        match &self.qualifier {
            Some(q) => q.at,
            None => self.col.at,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinKind {
    Inner,
    Left,
}

#[derive(Debug, Clone)]
pub struct JoinClause {
    pub kind: JoinKind,
    pub rel: Rel,
    pub on_lhs: ColRef,
    pub on_rhs: ColRef,
}

#[derive(Debug, Clone)]
pub enum Fallback {
    Ref(ColRef),
    Lit { ty: ScalarType, at: usize },
}

#[derive(Debug, Clone)]
pub enum ItemExpr {
    Ref(ColRef),
    Coalesce { first: ColRef, second: Fallback },
}

#[derive(Debug, Clone)]
pub struct SelectItem {
    pub start_at: usize,
    pub expr: ItemExpr,
    pub alias: Option<Ident>,
}

#[derive(Debug, Clone)]
pub struct Query {
    pub items: Vec<SelectItem>,
    pub from: Rel,
    pub join: Option<JoinClause>,
}

#[derive(Debug, Clone)]
pub struct File {
    pub ddls: Vec<Ddl>,
    pub query: Query,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kw {
    Select,
    From,
    Inner,
    Left,
    Join,
    On,
    Create,
    Table,
    Alter,
    Add,
    Column,
    Int,
    Text,
    Not,
    Null,
    As,
    Coalesce,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Kw(Kw),
    Ident(String),
    Nat,
    Str,
    LParen,
    RParen,
    Comma,
    Dot,
    Eq,
    Semi,
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    at: usize,
}

fn classify_word(folded: String) -> TokenKind {
    match folded.as_str() {
        "select" => TokenKind::Kw(Kw::Select),
        "from" => TokenKind::Kw(Kw::From),
        "inner" => TokenKind::Kw(Kw::Inner),
        "left" => TokenKind::Kw(Kw::Left),
        "join" => TokenKind::Kw(Kw::Join),
        "on" => TokenKind::Kw(Kw::On),
        "create" => TokenKind::Kw(Kw::Create),
        "table" => TokenKind::Kw(Kw::Table),
        "alter" => TokenKind::Kw(Kw::Alter),
        "add" => TokenKind::Kw(Kw::Add),
        "column" => TokenKind::Kw(Kw::Column),
        "int" => TokenKind::Kw(Kw::Int),
        "text" => TokenKind::Kw(Kw::Text),
        "not" => TokenKind::Kw(Kw::Not),
        "null" => TokenKind::Kw(Kw::Null),
        "as" => TokenKind::Kw(Kw::As),
        "coalesce" => TokenKind::Kw(Kw::Coalesce),
        _ => TokenKind::Ident(folded),
    }
}

fn lex(input: &[u8]) -> Result<Vec<Token>, Diag> {
    let mut tokens = Vec::new();
    let mut i = 0;

    while i < input.len() {
        let b = input[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => {
                i += 1;
            }
            b'(' => {
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    at: i,
                });
                i += 1;
            }
            b')' => {
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    at: i,
                });
                i += 1;
            }
            b',' => {
                tokens.push(Token {
                    kind: TokenKind::Comma,
                    at: i,
                });
                i += 1;
            }
            b'.' => {
                tokens.push(Token {
                    kind: TokenKind::Dot,
                    at: i,
                });
                i += 1;
            }
            b'=' => {
                tokens.push(Token {
                    kind: TokenKind::Eq,
                    at: i,
                });
                i += 1;
            }
            b';' => {
                tokens.push(Token {
                    kind: TokenKind::Semi,
                    at: i,
                });
                i += 1;
            }
            b'\'' => {
                let start = i;
                i += 1;
                let mut closed = false;
                while i < input.len() {
                    let ch = input[i];
                    if ch == b'\'' {
                        i += 1;
                        closed = true;
                        break;
                    }
                    if ch.is_ascii_alphanumeric() || ch == b' ' || ch == b'_' {
                        i += 1;
                    } else {
                        return Err(Diag::new("bad_string", start));
                    }
                }
                if !closed {
                    return Err(Diag::new("bad_string", start));
                }
                tokens.push(Token {
                    kind: TokenKind::Str,
                    at: start,
                });
            }
            b'0'..=b'9' => {
                let start = i;
                let mut val: i32 = 0;
                let mut overflow = false;
                while i < input.len() && input[i].is_ascii_digit() {
                    let digit = i32::from(input[i] - b'0');
                    match val.checked_mul(10).and_then(|v| v.checked_add(digit)) {
                        Some(next) => val = next,
                        None => overflow = true,
                    }
                    i += 1;
                }
                if overflow {
                    return Err(Diag::new("integer_range", start));
                }
                tokens.push(Token {
                    kind: TokenKind::Nat,
                    at: start,
                });
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let start = i;
                while i < input.len() && (input[i].is_ascii_alphanumeric() || input[i] == b'_') {
                    i += 1;
                }
                if i - start > MAX_WORD_BYTES {
                    return Err(Diag::new("word_limit", start));
                }
                let mut folded = String::with_capacity(i - start);
                for &ch in &input[start..i] {
                    folded.push(ch.to_ascii_lowercase() as char);
                }
                tokens.push(Token {
                    kind: classify_word(folded),
                    at: start,
                });
            }
            _ => {
                return Err(Diag::new("bad_byte", i));
            }
        }
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        at: input.len(),
    });
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos]
    }

    fn expect_kw(&mut self, kw: Kw) -> Result<usize, Diag> {
        let tok = self.peek();
        if tok.kind == TokenKind::Kw(kw) {
            let at = tok.at;
            self.pos += 1;
            Ok(at)
        } else {
            Err(Diag::new("syntax", tok.at))
        }
    }

    fn expect_token(&mut self, expected: TokenKind) -> Result<usize, Diag> {
        let tok = self.peek();
        if tok.kind == expected {
            let at = tok.at;
            if tok.kind != TokenKind::Eof {
                self.pos += 1;
            }
            Ok(at)
        } else {
            Err(Diag::new("syntax", tok.at))
        }
    }

    fn expect_ident(&mut self) -> Result<Ident, Diag> {
        let at = self.tokens[self.pos].at;
        if matches!(self.tokens[self.pos].kind, TokenKind::Ident(_)) {
            let taken = mem::replace(&mut self.tokens[self.pos].kind, TokenKind::Eof);
            self.pos += 1;
            if let TokenKind::Ident(name) = taken {
                return Ok(Ident { name, at });
            }
        }
        Err(Diag::new("syntax", at))
    }

    fn parse_col(&mut self) -> Result<ColDef, Diag> {
        let name = self.expect_ident()?;
        let ty = match self.peek().kind {
            TokenKind::Kw(Kw::Int) => {
                self.pos += 1;
                ScalarType::Int
            }
            TokenKind::Kw(Kw::Text) => {
                self.pos += 1;
                ScalarType::Text
            }
            _ => return Err(Diag::new("syntax", self.peek().at)),
        };
        let required = if self.peek().kind == TokenKind::Kw(Kw::Not) {
            self.pos += 1;
            self.expect_kw(Kw::Null)?;
            true
        } else {
            false
        };
        Ok(ColDef { name, ty, required })
    }

    fn parse_ddl(&mut self) -> Result<Ddl, Diag> {
        match self.peek().kind {
            TokenKind::Kw(Kw::Create) => {
                let start_at = self.peek().at;
                self.pos += 1;
                self.expect_kw(Kw::Table)?;
                let table = self.expect_ident()?;
                self.expect_token(TokenKind::LParen)?;
                let mut cols = Vec::new();
                cols.push(self.parse_col()?);
                while self.peek().kind == TokenKind::Comma {
                    self.pos += 1;
                    cols.push(self.parse_col()?);
                }
                self.expect_token(TokenKind::RParen)?;
                self.expect_token(TokenKind::Semi)?;
                Ok(Ddl::Create {
                    start_at,
                    table,
                    cols,
                })
            }
            TokenKind::Kw(Kw::Alter) => {
                let start_at = self.peek().at;
                self.pos += 1;
                self.expect_kw(Kw::Table)?;
                let table = self.expect_ident()?;
                self.expect_kw(Kw::Add)?;
                self.expect_kw(Kw::Column)?;
                let col = self.parse_col()?;
                self.expect_token(TokenKind::Semi)?;
                Ok(Ddl::AlterAdd {
                    start_at,
                    table,
                    col,
                })
            }
            _ => Err(Diag::new("syntax", self.peek().at)),
        }
    }

    fn parse_rel(&mut self) -> Result<Rel, Diag> {
        let table = self.expect_ident()?;
        let alias = if self.peek().kind == TokenKind::Kw(Kw::As) {
            self.pos += 1;
            Some(self.expect_ident()?)
        } else {
            None
        };
        Ok(Rel { table, alias })
    }

    fn parse_ref(&mut self) -> Result<ColRef, Diag> {
        let first = self.expect_ident()?;
        if self.peek().kind == TokenKind::Dot {
            self.pos += 1;
            let second = self.expect_ident()?;
            Ok(ColRef {
                qualifier: Some(first),
                col: second,
            })
        } else {
            Ok(ColRef {
                qualifier: None,
                col: first,
            })
        }
    }

    fn parse_item(&mut self) -> Result<SelectItem, Diag> {
        if self.peek().kind == TokenKind::Kw(Kw::Coalesce) {
            let start_at = self.peek().at;
            self.pos += 1;
            self.expect_token(TokenKind::LParen)?;
            let first = self.parse_ref()?;
            self.expect_token(TokenKind::Comma)?;
            let second = match self.peek().kind {
                TokenKind::Ident(_) => Fallback::Ref(self.parse_ref()?),
                TokenKind::Nat => {
                    let at = self.peek().at;
                    self.pos += 1;
                    Fallback::Lit {
                        ty: ScalarType::Int,
                        at,
                    }
                }
                TokenKind::Str => {
                    let at = self.peek().at;
                    self.pos += 1;
                    Fallback::Lit {
                        ty: ScalarType::Text,
                        at,
                    }
                }
                _ => return Err(Diag::new("syntax", self.peek().at)),
            };
            self.expect_token(TokenKind::RParen)?;
            self.expect_kw(Kw::As)?;
            let alias = self.expect_ident()?;
            Ok(SelectItem {
                start_at,
                expr: ItemExpr::Coalesce { first, second },
                alias: Some(alias),
            })
        } else {
            let col_ref = self.parse_ref()?;
            let start_at = col_ref.start_at();
            let alias = if self.peek().kind == TokenKind::Kw(Kw::As) {
                self.pos += 1;
                Some(self.expect_ident()?)
            } else {
                None
            };
            Ok(SelectItem {
                start_at,
                expr: ItemExpr::Ref(col_ref),
                alias,
            })
        }
    }

    fn parse_query(&mut self) -> Result<Query, Diag> {
        self.expect_kw(Kw::Select)?;
        let mut items = Vec::new();
        items.push(self.parse_item()?);
        while self.peek().kind == TokenKind::Comma {
            self.pos += 1;
            items.push(self.parse_item()?);
        }
        self.expect_kw(Kw::From)?;
        let from = self.parse_rel()?;

        let join_kind = match self.peek().kind {
            TokenKind::Kw(Kw::Inner) => Some(JoinKind::Inner),
            TokenKind::Kw(Kw::Left) => Some(JoinKind::Left),
            _ => None,
        };
        let join = if let Some(kind) = join_kind {
            self.pos += 1;
            self.expect_kw(Kw::Join)?;
            let rel = self.parse_rel()?;
            self.expect_kw(Kw::On)?;
            let on_lhs = self.parse_ref()?;
            self.expect_token(TokenKind::Eq)?;
            let on_rhs = self.parse_ref()?;
            Some(JoinClause {
                kind,
                rel,
                on_lhs,
                on_rhs,
            })
        } else {
            None
        };

        self.expect_token(TokenKind::Semi)?;
        Ok(Query { items, from, join })
    }

    fn parse_file(&mut self) -> Result<File, Diag> {
        let mut ddls = Vec::new();
        ddls.push(self.parse_ddl()?);
        while matches!(self.peek().kind, TokenKind::Kw(Kw::Create | Kw::Alter)) {
            ddls.push(self.parse_ddl()?);
        }
        let query = self.parse_query()?;
        self.expect_token(TokenKind::Eof)?;
        Ok(File { ddls, query })
    }
}

pub fn parse(input: &[u8]) -> Result<File, Diag> {
    let tokens = lex(input)?;
    let mut parser = Parser::new(tokens);
    parser.parse_file()
}
