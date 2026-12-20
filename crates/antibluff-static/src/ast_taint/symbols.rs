//! File-wide symbol table: import/method aliases, constant folding, diagnostic callees.

mod collect;
mod diagnostics;
mod fold;
mod fold_decode;
mod normalize;

pub(super) use collect::{collect_symbol_table, SymbolTable};
pub(super) use diagnostics::{call_is_diagnostic, string_in_diagnostic_context};
#[cfg(test)]
pub(super) use fold::fold_and_normalize_syntax;
pub(super) use normalize::normalize_aliased_expression;
