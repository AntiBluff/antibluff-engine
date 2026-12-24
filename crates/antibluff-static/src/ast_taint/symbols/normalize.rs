//! Constant and alias propagation into AST expressions.

use super::collect::SymbolTable;
use super::fold::fold_and_normalize_syntax;
use regex::Regex;
use std::sync::LazyLock;

static WP_INLINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[a-zA-Z_$][a-zA-Z0-9_$]*\((\d{1,5})\)\.").expect("valid regex")
});

/// Propagate file-level string constants (`string_consts`) and module/method aliases (`aliases`)
/// into `expr`, then run `fold_and_normalize_syntax` to reach a canonical form.
pub(crate) fn normalize_aliased_expression(expr: &str, sym_table: &SymbolTable) -> String {
    let mut out = fold_and_normalize_syntax(expr);

    // 0. Substitute Webpack numeric module calls (`r(317).exec` -> `child_process.exec`)
    if !sym_table.webpack_modules.is_empty() && out.contains('(') {
        for mod_id in sym_table.webpack_modules.keys() {
            let pat = format!("({}).", mod_id);
            if out.contains(&pat) {
                out = WP_INLINE_RE
                    .replace_all(&out, |caps: &regex::Captures<'_>| {
                        if let Some(m) = sym_table.webpack_modules.get(&caps[1]) {
                            format!("{}.", m)
                        } else {
                            caps[0].to_string()
                        }
                    })
                    .into_owned();
                break;
            }
        }
    }

    // 1. Substitute propagated string constants into template interpolations (`${var}`),
    //    subscript brackets (`[var]`), function arguments (`(var)`, `, var)`), and concatenations
    if !sym_table.string_consts.is_empty() {
        for (var_name, str_val) in &sym_table.string_consts {
            if !out.contains(var_name.as_str()) {
                continue;
            }
            let quoted = format!("\"{}\"", str_val);
            let tpl_pat = format!("${{{}}}", var_name);
            if out.contains(&tpl_pat) {
                out = out.replace(&tpl_pat, str_val);
            }
            let fstr_pat = format!("{{{}}}", var_name);
            if out.contains(&fstr_pat) {
                out = out.replace(&fstr_pat, str_val);
            }
            let brk_pat = format!("[{}]", var_name);
            if out.contains(&brk_pat) {
                out = out.replace(&brk_pat, &format!("[{}]", quoted));
            }
            let arg_only = format!("({})", var_name);
            if out.contains(&arg_only) {
                out = out.replace(&arg_only, &format!("({})", quoted));
            }
            let arg_first = format!("({},", var_name);
            if out.contains(&arg_first) {
                out = out.replace(&arg_first, &format!("({},", quoted));
            }
            let arg_second = format!(", {})", var_name);
            if out.contains(&arg_second) {
                out = out.replace(&arg_second, &format!(", {})", quoted));
            }
            let arg_second_tight = format!(",{})", var_name);
            if out.contains(&arg_second_tight) {
                out = out.replace(&arg_second_tight, &format!(",{})", quoted));
            }
            let lhs_plus = format!("{} +", var_name);
            if out.contains(&lhs_plus) {
                out = out.replace(&lhs_plus, &format!("{} +", quoted));
            }
            let rhs_plus = format!("+ {}", var_name);
            if out.contains(&rhs_plus) {
                out = out.replace(&rhs_plus, &format!("+ {}", quoted));
            }
        }
        if out.contains('`') && !out.contains("${") {
            out = out.replace('`', "\"");
        }
        if (out.contains("f\"") || out.contains("f'")) && !out.contains('{') {
            out = out.replace("f\"", "\"").replace("f'", "'");
        }
        out = fold_and_normalize_syntax(&out);
    }

    // 2. Substitute module and function aliases (`mod.get` -> `http.get`, `send(...)` -> `http.get(...)`,
    //    `r("child_process")` -> `require("child_process")`, `new S()` -> `new net.Socket()`).
    //    Run up to 4 fixed-point passes so multi-hop minified chains (`z -> c.exec`, `c -> child_process`)
    //    resolve regardless of alphabetical key order.
    if !sym_table.aliases.is_empty() {
        for _pass in 0..4 {
            let prev = out.clone();
            let (leading_kw, body) = if let Some(rest) = out.strip_prefix("new ") {
                ("new ", rest.trim_start())
            } else if let Some(rest) = out.strip_prefix("await ") {
                ("await ", rest.trim_start())
            } else {
                ("", out.as_str())
            };
            let mut next_body = body.to_string();
            for (alias, canonical) in &sym_table.aliases {
                if alias == canonical || !next_body.contains(alias.as_str()) {
                    continue;
                }
                if next_body == *alias {
                    next_body = canonical.clone();
                    continue;
                }
                let dot_prefix = format!("{}.", alias);
                if let Some(rest) = next_body.strip_prefix(&dot_prefix) {
                    next_body = format!("{}.{}", canonical, rest);
                }
                let brk_prefix = format!("{}[", alias);
                if let Some(rest) = next_body.strip_prefix(&brk_prefix) {
                    next_body = format!("{}[{}", canonical, rest);
                }
                let call_prefix = format!("{}(", alias);
                if let Some(rest) = next_body.strip_prefix(&call_prefix) {
                    next_body = format!("{}({}", canonical, rest);
                }
                let getattr_prefix = format!("getattr({},", alias);
                if next_body.contains(&getattr_prefix) {
                    next_body =
                        next_body.replace(&getattr_prefix, &format!("getattr({},", canonical));
                }
            }
            out = if leading_kw.is_empty() {
                next_body
            } else {
                format!("{}{}", leading_kw, next_body)
            };
            out = fold_and_normalize_syntax(&out);
            if out == prev {
                break;
            }
        }
    }

    out
}
