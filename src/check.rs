use crate::parse::{
    ColRef, Ddl, Diag, Fallback, File, ItemExpr, JoinKind, Query, Rel, ScalarType, SelectItem,
};

const MAX_DDLS: usize = 32;
const MAX_COLS_PER_TABLE: usize = 32;
const MAX_ITEMS: usize = 32;

#[derive(Debug, Clone)]
pub struct RefSource {
    pub visible: String,
    pub base_table: String,
    pub base_col: String,
    pub declared_required: bool,
}

#[derive(Debug, Clone)]
pub enum CoalesceSecond {
    Ref(RefSource),
    Lit(ScalarType),
}

#[derive(Debug, Clone)]
pub enum Source {
    Ref(RefSource),
    Coalesce(RefSource, CoalesceSecond),
}

#[derive(Debug, Clone)]
pub struct OutputCol {
    pub name: String,
    pub ty: ScalarType,
    pub fact_never: bool,
    pub source: Source,
}

struct ColumnSchema {
    name: String,
    ty: ScalarType,
    required: bool,
}

struct TableSchema {
    name: String,
    cols: Vec<ColumnSchema>,
}

struct BoundCol {
    name: String,
    ty: ScalarType,
    declared_required: bool,
    fact_never: bool,
}

struct Binding {
    visible: String,
    base_table: String,
    cols: Vec<BoundCol>,
}

fn fold_ddls(ddls: &[Ddl]) -> Result<Vec<TableSchema>, Diag> {
    let mut tables: Vec<TableSchema> = Vec::new();

    for (idx, ddl) in ddls.iter().enumerate() {
        if idx >= MAX_DDLS {
            return Err(Diag::new("ddl_limit", ddl.start_at()));
        }
        match ddl {
            Ddl::Create { table, cols, .. } => {
                if tables.iter().any(|t| t.name == table.name) {
                    return Err(Diag::new("duplicate_table", table.at));
                }
                let mut schema_cols: Vec<ColumnSchema> = Vec::new();
                for col in cols {
                    if schema_cols.len() >= MAX_COLS_PER_TABLE {
                        return Err(Diag::new("column_limit", col.name.at));
                    }
                    if schema_cols.iter().any(|c| c.name == col.name.name) {
                        return Err(Diag::new("duplicate_column", col.name.at));
                    }
                    schema_cols.push(ColumnSchema {
                        name: col.name.name.clone(),
                        ty: col.ty,
                        required: col.required,
                    });
                }
                tables.push(TableSchema {
                    name: table.name.clone(),
                    cols: schema_cols,
                });
            }
            Ddl::AlterAdd { table, col, .. } => {
                let Some(existing) = tables.iter_mut().find(|t| t.name == table.name) else {
                    return Err(Diag::new("unknown_table", table.at));
                };
                if existing.cols.len() >= MAX_COLS_PER_TABLE {
                    return Err(Diag::new("column_limit", col.name.at));
                }
                if existing.cols.iter().any(|c| c.name == col.name.name) {
                    return Err(Diag::new("duplicate_column", col.name.at));
                }
                existing.cols.push(ColumnSchema {
                    name: col.name.name.clone(),
                    ty: col.ty,
                    required: col.required,
                });
            }
        }
    }

    Ok(tables)
}

fn bind_rel(tables: &[TableSchema], rel: &Rel) -> Result<Binding, Diag> {
    let Some(schema) = tables.iter().find(|t| t.name == rel.table.name) else {
        return Err(Diag::new("unknown_table", rel.table.at));
    };
    let visible = match &rel.alias {
        Some(alias) => alias.name.clone(),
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

fn resolve_ref(bindings: &[Binding], col_ref: &ColRef) -> Result<(usize, usize), Diag> {
    if let Some(qual) = &col_ref.qualifier {
        let Some(b_idx) = bindings.iter().position(|b| b.visible == qual.name) else {
            return Err(Diag::new("unknown_binding", qual.at));
        };
        let Some(c_idx) = bindings[b_idx]
            .cols
            .iter()
            .position(|c| c.name == col_ref.col.name)
        else {
            return Err(Diag::new("unknown_column", col_ref.col.at));
        };
        Ok((b_idx, c_idx))
    } else {
        let mut found: Option<(usize, usize)> = None;
        for (b_idx, binding) in bindings.iter().enumerate() {
            if let Some(c_idx) = binding.cols.iter().position(|c| c.name == col_ref.col.name) {
                if found.is_some() {
                    return Err(Diag::new("ambiguous_column", col_ref.col.at));
                }
                found = Some((b_idx, c_idx));
            }
        }
        found.ok_or_else(|| Diag::new("unknown_column", col_ref.col.at))
    }
}

fn make_ref_source(bindings: &[Binding], b_idx: usize, c_idx: usize) -> RefSource {
    let binding = &bindings[b_idx];
    let col = &binding.cols[c_idx];
    RefSource {
        visible: binding.visible.clone(),
        base_table: binding.base_table.clone(),
        base_col: col.name.clone(),
        declared_required: col.declared_required,
    }
}

fn bind_query(tables: &[TableSchema], query: &Query) -> Result<Vec<Binding>, Diag> {
    let mut bindings = Vec::with_capacity(2);
    bindings.push(bind_rel(tables, &query.from)?);

    if let Some(join) = &query.join {
        let right = bind_rel(tables, &join.rel)?;
        let vis_tok = join.rel.alias.as_ref().unwrap_or(&join.rel.table);
        if right.visible == bindings[0].visible {
            return Err(Diag::new("duplicate_binding", vis_tok.at));
        }
        bindings.push(right);

        let (l_b, l_c) = resolve_ref(&bindings, &join.on_lhs)?;
        let (r_b, r_c) = resolve_ref(&bindings, &join.on_rhs)?;
        if l_b == r_b {
            return Err(Diag::new("same_side", join.on_rhs.start_at()));
        }
        if bindings[l_b].cols[l_c].ty != bindings[r_b].cols[r_c].ty {
            return Err(Diag::new("type_mismatch", join.on_rhs.start_at()));
        }

        match join.kind {
            JoinKind::Inner => {
                bindings[l_b].cols[l_c].fact_never = true;
                bindings[r_b].cols[r_c].fact_never = true;
            }
            JoinKind::Left => {
                for col in &mut bindings[1].cols {
                    col.fact_never = false;
                }
            }
        }
    }

    Ok(bindings)
}

fn project_items(bindings: &[Binding], items: &[SelectItem]) -> Result<Vec<OutputCol>, Diag> {
    let mut outputs: Vec<OutputCol> = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        if idx >= MAX_ITEMS {
            return Err(Diag::new("item_limit", item.start_at));
        }
        let (ty, fact_never, source, out_tok) = match &item.expr {
            ItemExpr::Ref(col_ref) => {
                let (b_idx, c_idx) = resolve_ref(bindings, col_ref)?;
                let col = &bindings[b_idx].cols[c_idx];
                let src = Source::Ref(make_ref_source(bindings, b_idx, c_idx));
                let name_tok = item.alias.as_ref().unwrap_or(&col_ref.col);
                (col.ty, col.fact_never, src, name_tok)
            }
            ItemExpr::Coalesce { first, second } => {
                let (b1, c1) = resolve_ref(bindings, first)?;
                let col1 = &bindings[b1].cols[c1];
                let src1 = make_ref_source(bindings, b1, c1);

                let (ty2, never2, src2, second_at) = match second {
                    Fallback::Ref(r2) => {
                        let (b2, c2) = resolve_ref(bindings, r2)?;
                        let col2 = &bindings[b2].cols[c2];
                        let s2 = CoalesceSecond::Ref(make_ref_source(bindings, b2, c2));
                        (col2.ty, col2.fact_never, s2, r2.start_at())
                    }
                    Fallback::Lit { ty, at } => (*ty, true, CoalesceSecond::Lit(*ty), *at),
                };

                if col1.ty != ty2 {
                    return Err(Diag::new("type_mismatch", second_at));
                }

                let Some(alias) = item.alias.as_ref() else {
                    return Err(Diag::new("syntax", item.start_at));
                };
                (
                    col1.ty,
                    col1.fact_never || never2,
                    Source::Coalesce(src1, src2),
                    alias,
                )
            }
        };

        if outputs.iter().any(|o| o.name == out_tok.name) {
            return Err(Diag::new("duplicate_output", out_tok.at));
        }
        outputs.push(OutputCol {
            name: out_tok.name.clone(),
            ty,
            fact_never,
            source,
        });
    }

    Ok(outputs)
}

pub fn check(file: &File) -> Result<Vec<OutputCol>, Diag> {
    let tables = fold_ddls(&file.ddls)?;
    let bindings = bind_query(&tables, &file.query)?;
    project_items(&bindings, &file.query.items)
}
