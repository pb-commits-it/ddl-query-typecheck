use std::fmt::Write;

use crate::check::{CoalesceSecond, OutputCol, RefSource, Source};
use crate::parse::Diag;

fn write_ref_source(out: &mut String, src: &RefSource) {
    let decl = if src.declared_required {
        "required"
    } else {
        "optional"
    };
    let _ = write!(
        out,
        "[\"ref\",\"{}\",\"{}\",\"{}\",\"{}\"]",
        src.visible, src.base_table, src.base_col, decl
    );
}

fn write_source(out: &mut String, source: &Source) {
    match source {
        Source::Ref(r) => write_ref_source(out, r),
        Source::Coalesce(first, second) => {
            out.push_str("[\"coalesce\",");
            write_ref_source(out, first);
            out.push(',');
            match second {
                CoalesceSecond::Ref(r) => write_ref_source(out, r),
                CoalesceSecond::Lit(ty) => {
                    let _ = write!(out, "[\"lit\",\"{}\"]", ty.as_str());
                }
            }
            out.push(']');
        }
    }
}

pub fn render_columns(cols: &[OutputCol]) -> String {
    let mut out = String::from("{\"columns\":[");
    for (idx, col) in cols.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let null_str = if col.fact_never { "never" } else { "maybe" };
        let _ = write!(
            out,
            "{{\"name\":\"{}\",\"type\":\"{}\",\"null\":\"{}\",\"source\":",
            col.name,
            col.ty.as_str(),
            null_str
        );
        write_source(&mut out, &col.source);
        out.push('}');
    }
    out.push_str("]}\n");
    out
}

pub fn render_error(diag: Diag) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{{\"error\":\"{}\",\"at\":{}}}", diag.code, diag.at);
    out
}
