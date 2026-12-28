use crate::predicates::emit_opaque_true;
use crate::rng::MacroRng;
use proc_macro::TokenStream;
use proc_macro2::{Ident, Span, TokenStream as TokenStream2, TokenTree};
use quote::{format_ident, quote, ToTokens};
use std::collections::{HashMap, HashSet};
use syn::parse::{Parse, ParseStream};
use syn::{
    Block, Expr, FnArg, ItemFn, Local, Pat, ReturnType, Stmt, Type,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ObfLevel {
    Standard,
    Heavy,
}

#[derive(Clone, Copy)]
struct ObfOptions {
    level: ObfLevel,
    strict: bool,
}

impl Parse for ObfOptions {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut level = ObfLevel::Standard;
        let mut strict = false;
        while !input.is_empty() {
            let ident: Ident = input.parse()?;
            match ident.to_string().as_str() {
                "heavy" => level = ObfLevel::Heavy,
                "standard" | "default" | "light" => level = ObfLevel::Standard,
                "strict" => strict = true,
                _ => {
                    return Err(syn::Error::new_spanned(
                        ident,
                        "expected `#[kiwi_obf]`, `#[kiwi_obf(heavy)]`, or `#[kiwi_obf(strict)]`",
                    ));
                }
            }
            if !input.is_empty() {
                let _comma: syn::Token![,] = input.parse()?;
            }
        }
        Ok(Self { level, strict })
    }
}

/// Compile-time mirror of a single runtime MBA/ARX accumulator transition step.
#[derive(Clone, Copy)]
struct AccStep {
    variant: u8,
    c1: u64,
    c2: u64,
    odd_m: u64,
    r1: u32,
    r2: u32,
}

impl AccStep {
    fn random(rng: &mut MacroRng) -> Self {
        Self {
            variant: (rng.next_u64() % 3) as u8,
            c1: rng.next_u64(),
            c2: rng.next_u64(),
            odd_m: rng.next_odd_u64(),
            r1: rng.next_range(5, 59),
            r2: rng.next_range(7, 37),
        }
    }

    fn eval(&self, acc: u64) -> u64 {
        match self.variant {
            0 => ((acc ^ self.c1).wrapping_add((acc & self.c1) << 1)).rotate_left(self.r1)
                ^ self.c2,
            1 => ((acc | self.c1).wrapping_sub(acc & self.c1))
                .wrapping_mul(self.odd_m)
                .rotate_right(self.r1)
                ^ self.c2,
            _ => (acc.wrapping_mul(self.odd_m).wrapping_add(self.c1) ^ (acc >> self.r2))
                .rotate_left(self.r1),
        }
    }

    fn emit(&self) -> TokenStream2 {
        let c1 = self.c1;
        let c2 = self.c2;
        let odd_m = self.odd_m;
        let r1 = self.r1;
        let r2 = self.r2;
        match self.variant {
            0 => quote! {
                __kw_acc = ::core::hint::black_box(
                    ((__kw_acc ^ (#c1 as u64)).wrapping_add((__kw_acc & (#c1 as u64)) << 1))
                        .rotate_left(#r1)
                        ^ (#c2 as u64)
                );
            },
            1 => quote! {
                __kw_acc = ::core::hint::black_box(
                    ((__kw_acc | (#c1 as u64)).wrapping_sub(__kw_acc & (#c1 as u64)))
                        .wrapping_mul(#odd_m as u64)
                        .rotate_right(#r1)
                        ^ (#c2 as u64)
                );
            },
            _ => quote! {
                __kw_acc = ::core::hint::black_box(
                    (__kw_acc.wrapping_mul(#odd_m as u64).wrapping_add(#c1 as u64)
                        ^ (__kw_acc >> #r2))
                        .rotate_left(#r1)
                );
            },
        }
    }
}

/// Rolling state-masking cipher configuration shared across a function's CFG loops.
struct MaskConfig {
    mask_rot: u32,
    mask_mul: u64,
    mask_salt: u64,
    state_mode: u8,
    state_rot: u32,
}

impl MaskConfig {
    fn random(rng: &mut MacroRng) -> Self {
        Self {
            mask_rot: rng.next_range(5, 59),
            mask_mul: rng.next_odd_u64(),
            mask_salt: rng.next_u64(),
            state_mode: (rng.next_u64() % 3) as u8,
            state_rot: rng.next_range(3, 59),
        }
    }

    fn step_mask(&self, cur_mask: u64, acc: u64) -> u64 {
        (cur_mask.rotate_left(self.mask_rot) ^ acc.wrapping_mul(self.mask_mul))
            .wrapping_add(self.mask_salt)
            | 1
    }

    fn emit_step_mask(&self) -> TokenStream2 {
        let mask_rot = self.mask_rot;
        let mask_mul = self.mask_mul;
        let mask_salt = self.mask_salt;
        quote! {
            __kw_mask = ::core::hint::black_box(
                (__kw_mask.rotate_left(#mask_rot) ^ __kw_acc.wrapping_mul(#mask_mul as u64))
                    .wrapping_add(#mask_salt as u64)
                    | 1
            );
        }
    }

    fn encode(&self, target: u64, mask: u64) -> u64 {
        match self.state_mode {
            0 => target ^ mask,
            1 => target.wrapping_add(mask),
            _ => (target ^ mask).rotate_left(self.state_rot),
        }
    }

    fn emit_decode(&self) -> TokenStream2 {
        let state_rot = self.state_rot;
        match self.state_mode {
            0 => quote! { ::core::hint::black_box((__kw_state ^ __kw_ent) ^ __kw_mask) },
            1 => quote! { ::core::hint::black_box((__kw_state ^ __kw_ent).wrapping_sub(__kw_mask)) },
            _ => quote! {
                ::core::hint::black_box((__kw_state ^ __kw_ent).rotate_right(#state_rot) ^ __kw_mask)
            },
        }
    }
}

fn emit_split_u64(val: u64, rng: &mut MacroRng) -> TokenStream2 {
    let rot = rng.next_range(5, 59);
    let c = rng.next_u64();
    let b = rng.next_u64();
    let a = (val ^ c).rotate_left(rot).wrapping_sub(b);
    quote! {
        ::core::hint::black_box(
            (::core::hint::black_box(#a as u64)
                .wrapping_add(::core::hint::black_box(#b as u64)))
                .rotate_right(#rot)
                ^ ::core::hint::black_box(#c as u64)
        )
    }
}

// ============================================================================
// AST Eligibility & Data-Flow Analyzer for Statement-Level CFG Flattening
// ============================================================================

fn is_primitive_copy_ident(s: &str) -> bool {
    matches!(
        s,
        "u8" | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
            | "bool"
            | "char"
    )
}

fn is_known_copy_type(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) if tp.qself.is_none() => tp
            .path
            .segments
            .last()
            .map(|seg| seg.arguments.is_empty() && is_primitive_copy_ident(&seg.ident.to_string()))
            .unwrap_or(false),
        Type::Tuple(t) => t.elems.iter().all(is_known_copy_type),
        Type::Array(a) => is_known_copy_type(&a.elem),
        Type::Paren(p) => is_known_copy_type(&p.elem),
        Type::Group(g) => is_known_copy_type(&g.elem),
        _ => false,
    }
}

fn is_known_owned_non_borrowing_type(ty: &Type) -> bool {
    if is_known_copy_type(ty) {
        return true;
    }
    match ty {
        Type::Path(tp) if tp.qself.is_none() => {
            let Some(last) = tp.path.segments.last() else {
                return false;
            };
            let name = last.ident.to_string();
            if name == "String" && last.arguments.is_empty() {
                return true;
            }
            if matches!(name.as_str(), "Vec" | "Option" | "Box" | "Zeroizing") {
                if let syn::PathArguments::AngleBracketed(ab) = &last.arguments {
                    return ab.args.iter().all(|arg| match arg {
                        syn::GenericArgument::Type(inner) => {
                            is_known_owned_non_borrowing_type(inner)
                        }
                        syn::GenericArgument::Const(_) => true,
                        _ => false,
                    });
                }
            }
            false
        }
        Type::Tuple(t) => t.elems.iter().all(is_known_owned_non_borrowing_type),
        Type::Array(a) => is_known_owned_non_borrowing_type(&a.elem),
        Type::Paren(p) => is_known_owned_non_borrowing_type(&p.elem),
        Type::Group(g) => is_known_owned_non_borrowing_type(&g.elem),
        _ => false,
    }
}

fn type_contains_ref_or_impl_trait(ty: &Type) -> bool {
    match ty {
        Type::Reference(_) | Type::ImplTrait(_) | Type::BareFn(_) | Type::Infer(_) => true,
        Type::Path(tp) => {
            if let Some(q) = &tp.qself {
                if type_contains_ref_or_impl_trait(&q.ty) {
                    return true;
                }
            }
            tp.path.segments.iter().any(|seg| match &seg.arguments {
                syn::PathArguments::AngleBracketed(ab) => ab.args.iter().any(|a| match a {
                    syn::GenericArgument::Lifetime(_) => true,
                    syn::GenericArgument::Type(t) => type_contains_ref_or_impl_trait(t),
                    syn::GenericArgument::AssocType(at) => type_contains_ref_or_impl_trait(&at.ty),
                    _ => false,
                }),
                syn::PathArguments::Parenthesized(p) => {
                    p.inputs.iter().any(type_contains_ref_or_impl_trait)
                        || match &p.output {
                            ReturnType::Default => false,
                            ReturnType::Type(_, t) => type_contains_ref_or_impl_trait(t),
                        }
                }
                syn::PathArguments::None => false,
            })
        }
        Type::Tuple(t) => t.elems.iter().any(type_contains_ref_or_impl_trait),
        Type::Array(a) => type_contains_ref_or_impl_trait(&a.elem),
        Type::Slice(s) => type_contains_ref_or_impl_trait(&s.elem),
        Type::Ptr(p) => type_contains_ref_or_impl_trait(&p.elem),
        Type::Paren(p) => type_contains_ref_or_impl_trait(&p.elem),
        Type::Group(g) => type_contains_ref_or_impl_trait(&g.elem),
        Type::TraitObject(_) => true,
        _ => false,
    }
}

fn is_shared_ref_type(ty: &Type) -> bool {
    match ty {
        Type::Reference(r) => r.mutability.is_none(),
        Type::Paren(p) => is_shared_ref_type(&p.elem),
        Type::Group(g) => is_shared_ref_type(&g.elem),
        _ => false,
    }
}

fn expr_contains_forbidden_construct(expr: &Expr) -> bool {
    match expr {
        Expr::Unsafe(_) | Expr::Await(_) | Expr::Yield(_) | Expr::TryBlock(_) => true,
        Expr::Array(e) => e.elems.iter().any(expr_contains_forbidden_construct),
        Expr::Assign(e) => {
            expr_contains_forbidden_construct(&e.left)
                || expr_contains_forbidden_construct(&e.right)
        }
        Expr::Async(_) => true,
        Expr::Binary(e) => {
            expr_contains_forbidden_construct(&e.left)
                || expr_contains_forbidden_construct(&e.right)
        }
        Expr::Block(e) => block_contains_forbidden_construct(&e.block),
        Expr::Break(e) => e.expr.as_deref().is_some_and(expr_contains_forbidden_construct),
        Expr::Call(e) => {
            expr_contains_forbidden_construct(&e.func)
                || e.args.iter().any(expr_contains_forbidden_construct)
        }
        Expr::Cast(e) => expr_contains_forbidden_construct(&e.expr),
        Expr::Closure(e) => {
            e.asyncness.is_some() || expr_contains_forbidden_construct(&e.body)
        }
        Expr::Field(e) => expr_contains_forbidden_construct(&e.base),
        Expr::ForLoop(e) => {
            expr_contains_forbidden_construct(&e.expr) || block_contains_forbidden_construct(&e.body)
        }
        Expr::Group(e) => expr_contains_forbidden_construct(&e.expr),
        Expr::If(e) => {
            expr_contains_forbidden_construct(&e.cond)
                || block_contains_forbidden_construct(&e.then_branch)
                || e.else_branch
                    .as_ref()
                    .is_some_and(|(_, eb)| expr_contains_forbidden_construct(eb))
        }
        Expr::Index(e) => {
            expr_contains_forbidden_construct(&e.expr)
                || expr_contains_forbidden_construct(&e.index)
        }
        Expr::Let(e) => expr_contains_forbidden_construct(&e.expr),
        Expr::Loop(e) => block_contains_forbidden_construct(&e.body),
        Expr::Match(e) => {
            expr_contains_forbidden_construct(&e.expr)
                || e.arms.iter().any(|arm| {
                    arm.guard
                        .as_ref()
                        .is_some_and(|(_, g)| expr_contains_forbidden_construct(g))
                        || expr_contains_forbidden_construct(&arm.body)
                })
        }
        Expr::MethodCall(e) => {
            expr_contains_forbidden_construct(&e.receiver)
                || e.args.iter().any(expr_contains_forbidden_construct)
        }
        Expr::Paren(e) => expr_contains_forbidden_construct(&e.expr),
        Expr::Range(e) => {
            e.start
                .as_deref()
                .is_some_and(expr_contains_forbidden_construct)
                || e.end
                    .as_deref()
                    .is_some_and(expr_contains_forbidden_construct)
        }
        Expr::Reference(e) => expr_contains_forbidden_construct(&e.expr),
        Expr::Repeat(e) => {
            expr_contains_forbidden_construct(&e.expr) || expr_contains_forbidden_construct(&e.len)
        }
        Expr::Return(e) => e.expr.as_deref().is_some_and(expr_contains_forbidden_construct),
        Expr::Struct(e) => {
            e.fields
                .iter()
                .any(|f| expr_contains_forbidden_construct(&f.expr))
                || e.rest
                    .as_deref()
                    .is_some_and(expr_contains_forbidden_construct)
        }
        Expr::Try(e) => expr_contains_forbidden_construct(&e.expr),
        Expr::Tuple(e) => e.elems.iter().any(expr_contains_forbidden_construct),
        Expr::Unary(e) => expr_contains_forbidden_construct(&e.expr),
        Expr::While(e) => {
            expr_contains_forbidden_construct(&e.cond)
                || block_contains_forbidden_construct(&e.body)
        }
        Expr::Const(_) | Expr::Continue(_) | Expr::Infer(_) | Expr::Lit(_) | Expr::Macro(_)
        | Expr::Path(_) | Expr::Verbatim(_) => false,
        _ => true,
    }
}

fn stmt_contains_forbidden_construct(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Local(l) => {
            l.init.as_ref().is_some_and(|init| {
                expr_contains_forbidden_construct(&init.expr)
                    || init
                        .diverge
                        .as_ref()
                        .is_some_and(|(_, d)| expr_contains_forbidden_construct(d))
            })
        }
        Stmt::Item(_) => false,
        Stmt::Expr(e, _) => expr_contains_forbidden_construct(e),
        Stmt::Macro(_) => false,
    }
}

fn block_contains_forbidden_construct(block: &Block) -> bool {
    block.stmts.iter().any(stmt_contains_forbidden_construct)
}

/// Checks if an expression might construct an RAII lock/borrow guard whose drop
/// timing is semantically critical (e.g., `Mutex::lock`, `RwLock::read`, `RefCell::borrow`).
fn expr_looks_like_raii_guard(expr: &Expr) -> bool {
    match expr {
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            if matches!(
                m.as_str(),
                "lock"
                    | "try_lock"
                    | "read"
                    | "try_read"
                    | "write"
                    | "try_write"
                    | "borrow"
                    | "borrow_mut"
                    | "try_borrow"
                    | "try_borrow_mut"
                    | "enter"
                    | "entered"
            ) {
                return true;
            }
            expr_looks_like_raii_guard(&mc.receiver)
                || mc.args.iter().any(expr_looks_like_raii_guard)
        }
        Expr::Call(c) => {
            expr_looks_like_raii_guard(&c.func) || c.args.iter().any(expr_looks_like_raii_guard)
        }
        Expr::Try(t) => expr_looks_like_raii_guard(&t.expr),
        Expr::Paren(p) => expr_looks_like_raii_guard(&p.expr),
        Expr::Group(g) => expr_looks_like_raii_guard(&g.expr),
        Expr::Block(b) => b.block.stmts.last().is_some_and(|s| match s {
            Stmt::Expr(e, None) => expr_looks_like_raii_guard(e),
            _ => false,
        }),
        _ => false,
    }
}

/// Returns `true` when `expr` is guaranteed by syntax to evaluate to an owned,
/// non-borrowing value (so binding `let v = expr;` cannot hold a borrow of any
/// earlier hoisted local or parameter).
fn expr_guaranteed_owned_value(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(_) => true,
        Expr::Binary(_) => true,
        Expr::Unary(u) => !matches!(u.op, syn::UnOp::Deref(_)),
        Expr::Cast(c) => is_known_copy_type(&c.ty),
        Expr::Array(a) => a.elems.iter().all(expr_guaranteed_owned_value),
        Expr::Repeat(r) => expr_guaranteed_owned_value(&r.expr),
        Expr::Tuple(t) => t.elems.iter().all(expr_guaranteed_owned_value),
        Expr::Paren(p) => expr_guaranteed_owned_value(&p.expr),
        Expr::Group(g) => expr_guaranteed_owned_value(&g.expr),
        Expr::Try(t) => expr_guaranteed_owned_value(&t.expr),
        Expr::Macro(em) => {
            let name = em
                .mac
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default();
            matches!(
                name.as_str(),
                "format"
                    | "obf_str"
                    | "obf_bytes"
                    | "obf_wstr"
                    | "obf_cstr"
                    | "obf_u32"
                    | "obf_u64"
                    | "obf_opaque_true"
                    | "obf_opaque_false"
                    | "mod_hash"
                    | "api_hash"
            )
        }
        Expr::MethodCall(mc) => {
            let name = mc.method.to_string();
            matches!(
                name.as_str(),
                "wrapping_add"
                    | "wrapping_sub"
                    | "wrapping_mul"
                    | "wrapping_div"
                    | "wrapping_rem"
                    | "wrapping_neg"
                    | "wrapping_shl"
                    | "wrapping_shr"
                    | "saturating_add"
                    | "saturating_sub"
                    | "saturating_mul"
                    | "checked_add"
                    | "checked_sub"
                    | "checked_mul"
                    | "checked_div"
                    | "rotate_left"
                    | "rotate_right"
                    | "swap_bytes"
                    | "reverse_bits"
                    | "leading_zeros"
                    | "trailing_zeros"
                    | "count_ones"
                    | "count_zeros"
                    | "to_le_bytes"
                    | "to_be_bytes"
                    | "to_ne_bytes"
                    | "len"
                    | "is_empty"
                    | "capacity"
                    | "to_string"
                    | "to_owned"
                    | "to_vec"
                    | "to_ascii_lowercase"
                    | "to_ascii_uppercase"
                    | "into_bytes"
                    | "starts_with"
                    | "ends_with"
                    | "contains"
                    | "eq_ignore_ascii_case"
                    | "abs"
                    | "pow"
                    | "rem_euclid"
                    | "div_euclid"
                    | "ilog2"
                    | "abs_diff"
                    | "into_owned"
            )
        }
        Expr::If(ei) => {
            let then_ok = ei.then_branch.stmts.last().is_some_and(|s| match s {
                Stmt::Expr(e, None) => expr_guaranteed_owned_value(e),
                _ => false,
            });
            let else_ok = ei.else_branch.as_ref().is_some_and(|(_, eb)| {
                expr_guaranteed_owned_value(eb)
            });
            then_ok && else_ok
        }
        Expr::Block(eb) => eb.block.stmts.last().is_some_and(|s| match s {
            Stmt::Expr(e, None) => expr_guaranteed_owned_value(e),
            _ => false,
        }),
        Expr::Call(ec) => {
            if let Expr::Path(ep) = &*ec.func {
                let segs: Vec<String> =
                    ep.path.segments.iter().map(|s| s.ident.to_string()).collect();
                let last = segs.last().map(String::as_str).unwrap_or("");
                if matches!(
                    last,
                    "from_le_bytes"
                        | "from_be_bytes"
                        | "from_ne_bytes"
                        | "from_utf8"
                        | "from_utf8_lossy"
                ) {
                    return last != "from_utf8_lossy";
                }
                if segs.len() >= 2 {
                    let parent = segs[segs.len() - 2].as_str();
                    if matches!(parent, "String" | "Vec" | "Zeroizing")
                        && matches!(last, "new" | "from" | "with_capacity")
                    {
                        return ec.args.iter().all(expr_guaranteed_owned_value);
                    }
                }
            }
            false
        }
        _ => false,
    }
}

/// Extracts `{ident}` and `{expr:width$}` format-string capture identifiers
/// from a Rust string literal token so macros like `format!("{name}:{n}")`
/// never miss hoisted variables.
fn extract_format_captures(lit_str: &str, out: &mut HashSet<String>) {
    let bytes = lit_str.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'}' && bytes[i] != b':' {
                i += 1;
            }
            let name = &lit_str[start..i];
            if is_valid_rust_ident(name) {
                out.insert(name.to_string());
            }
            // Also scan format spec for `$` dynamic width/precision captures (`:width$`, `:.prec$`)
            if i < bytes.len() && bytes[i] == b':' {
                i += 1;
                let spec_start = i;
                while i < bytes.len() && bytes[i] != b'}' {
                    i += 1;
                }
                let spec = &lit_str[spec_start..i];
                for part in spec.split('$') {
                    let trimmed: String = part
                        .chars()
                        .rev()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect();
                    if !trimmed.is_empty() && is_valid_rust_ident(&trimmed) {
                        out.insert(trimmed);
                    }
                }
            }
        } else {
            i += 1;
        }
    }
}

fn is_valid_rust_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn collect_macro_tokens_idents(ts: TokenStream2, out: &mut HashSet<String>) {
    for tt in ts {
        match tt {
            TokenTree::Ident(id) => {
                out.insert(id.to_string());
            }
            TokenTree::Group(g) => {
                collect_macro_tokens_idents(g.stream(), out);
            }
            TokenTree::Literal(lit) => {
                if let Ok(parsed) = syn::parse_str::<syn::LitStr>(&lit.to_string()) {
                    extract_format_captures(&parsed.value(), out);
                }
            }
            TokenTree::Punct(_) => {}
        }
    }
}

fn collect_pat_bound_idents(pat: &Pat, out: &mut HashSet<String>) {
    match pat {
        Pat::Ident(pi) => {
            let name = pi.ident.to_string();
            if name != "_" {
                out.insert(name);
            }
            if let Some((_, sub)) = &pi.subpat {
                collect_pat_bound_idents(sub, out);
            }
        }
        Pat::Tuple(pt) => {
            for p in &pt.elems {
                collect_pat_bound_idents(p, out);
            }
        }
        Pat::TupleStruct(pts) => {
            for p in &pts.elems {
                collect_pat_bound_idents(p, out);
            }
        }
        Pat::Struct(ps) => {
            for f in &ps.fields {
                collect_pat_bound_idents(&f.pat, out);
            }
        }
        Pat::Slice(ps) => {
            for p in &ps.elems {
                collect_pat_bound_idents(p, out);
            }
        }
        Pat::Reference(pr) => collect_pat_bound_idents(&pr.pat, out),
        Pat::Type(pt) => collect_pat_bound_idents(&pt.pat, out),
        Pat::Paren(pp) => collect_pat_bound_idents(&pp.pat, out),
        Pat::Or(po) => {
            for p in &po.cases {
                collect_pat_bound_idents(p, out);
            }
        }
        _ => {}
    }
}

fn collect_expr_free_idents(expr: &Expr, out: &mut HashSet<String>) {
    match expr {
        Expr::Path(ep) => {
            if ep.qself.is_none() && ep.path.leading_colon.is_none() && ep.path.segments.len() == 1
            {
                out.insert(ep.path.segments[0].ident.to_string());
            }
        }
        Expr::Array(e) => {
            for el in &e.elems {
                collect_expr_free_idents(el, out);
            }
        }
        Expr::Assign(e) => {
            collect_expr_free_idents(&e.left, out);
            collect_expr_free_idents(&e.right, out);
        }
        Expr::Binary(e) => {
            collect_expr_free_idents(&e.left, out);
            collect_expr_free_idents(&e.right, out);
        }
        Expr::Block(e) => collect_block_free_idents(&e.block, out),
        Expr::Break(e) => {
            if let Some(inner) = &e.expr {
                collect_expr_free_idents(inner, out);
            }
        }
        Expr::Call(e) => {
            collect_expr_free_idents(&e.func, out);
            for arg in &e.args {
                collect_expr_free_idents(arg, out);
            }
        }
        Expr::Cast(e) => collect_expr_free_idents(&e.expr, out),
        Expr::Closure(e) => {
            let mut inner = HashSet::new();
            collect_expr_free_idents(&e.body, &mut inner);
            let mut bound = HashSet::new();
            for pat in &e.inputs {
                collect_pat_bound_idents(pat, &mut bound);
            }
            for id in inner {
                if !bound.contains(&id) {
                    out.insert(id);
                }
            }
        }
        Expr::Field(e) => collect_expr_free_idents(&e.base, out),
        Expr::ForLoop(e) => {
            collect_expr_free_idents(&e.expr, out);
            let mut inner = HashSet::new();
            collect_block_free_idents(&e.body, &mut inner);
            let mut bound = HashSet::new();
            collect_pat_bound_idents(&e.pat, &mut bound);
            for id in inner {
                if !bound.contains(&id) {
                    out.insert(id);
                }
            }
        }
        Expr::Group(e) => collect_expr_free_idents(&e.expr, out),
        Expr::If(e) => {
            collect_expr_free_idents(&e.cond, out);
            let mut bound = HashSet::new();
            if let Expr::Let(el) = &*e.cond {
                collect_pat_bound_idents(&el.pat, &mut bound);
            }
            let mut then_ids = HashSet::new();
            collect_block_free_idents(&e.then_branch, &mut then_ids);
            for id in then_ids {
                if !bound.contains(&id) {
                    out.insert(id);
                }
            }
            if let Some((_, eb)) = &e.else_branch {
                collect_expr_free_idents(eb, out);
            }
        }
        Expr::Index(e) => {
            collect_expr_free_idents(&e.expr, out);
            collect_expr_free_idents(&e.index, out);
        }
        Expr::Let(e) => collect_expr_free_idents(&e.expr, out),
        Expr::Loop(e) => collect_block_free_idents(&e.body, out),
        Expr::Macro(e) => collect_macro_tokens_idents(e.mac.tokens.clone(), out),
        Expr::Match(e) => {
            collect_expr_free_idents(&e.expr, out);
            for arm in &e.arms {
                let mut bound = HashSet::new();
                collect_pat_bound_idents(&arm.pat, &mut bound);
                let mut arm_ids = HashSet::new();
                if let Some((_, g)) = &arm.guard {
                    collect_expr_free_idents(g, &mut arm_ids);
                }
                collect_expr_free_idents(&arm.body, &mut arm_ids);
                for id in arm_ids {
                    if !bound.contains(&id) {
                        out.insert(id);
                    }
                }
            }
        }
        Expr::MethodCall(e) => {
            collect_expr_free_idents(&e.receiver, out);
            for arg in &e.args {
                collect_expr_free_idents(arg, out);
            }
        }
        Expr::Paren(e) => collect_expr_free_idents(&e.expr, out),
        Expr::Range(e) => {
            if let Some(s) = &e.start {
                collect_expr_free_idents(s, out);
            }
            if let Some(end) = &e.end {
                collect_expr_free_idents(end, out);
            }
        }
        Expr::Reference(e) => collect_expr_free_idents(&e.expr, out),
        Expr::Repeat(e) => {
            collect_expr_free_idents(&e.expr, out);
            collect_expr_free_idents(&e.len, out);
        }
        Expr::Return(e) => {
            if let Some(inner) = &e.expr {
                collect_expr_free_idents(inner, out);
            }
        }
        Expr::Struct(e) => {
            for f in &e.fields {
                collect_expr_free_idents(&f.expr, out);
            }
            if let Some(r) = &e.rest {
                collect_expr_free_idents(r, out);
            }
        }
        Expr::Try(e) => collect_expr_free_idents(&e.expr, out),
        Expr::Tuple(e) => {
            for el in &e.elems {
                collect_expr_free_idents(el, out);
            }
        }
        Expr::Unary(e) => collect_expr_free_idents(&e.expr, out),
        Expr::While(e) => {
            collect_expr_free_idents(&e.cond, out);
            collect_block_free_idents(&e.body, out);
        }
        Expr::Const(_) | Expr::Continue(_) | Expr::Infer(_) | Expr::Lit(_) | Expr::Verbatim(_) => {}
        other => {
            // Conservative fallback for any exotic expression variant
            collect_macro_tokens_idents(other.to_token_stream(), out);
        }
    }
}

fn collect_stmt_free_idents(stmt: &Stmt, out: &mut HashSet<String>) {
    match stmt {
        Stmt::Local(l) => {
            if let Some(init) = &l.init {
                collect_expr_free_idents(&init.expr, out);
                if let Some((_, div)) = &init.diverge {
                    collect_expr_free_idents(div, out);
                }
            }
        }
        Stmt::Item(_) => {}
        Stmt::Expr(e, _) => collect_expr_free_idents(e, out),
        Stmt::Macro(m) => collect_macro_tokens_idents(m.mac.tokens.clone(), out),
    }
}

fn collect_block_free_idents(block: &Block, out: &mut HashSet<String>) {
    for stmt in &block.stmts {
        collect_stmt_free_idents(stmt, out);
    }
}

/// Checks if an expression contains a plain assignment `v = rhs` to any hoisted
/// variable where `rhs` either borrows another hoisted variable or overwrites `v`
/// without reading `v` (which could re-initialize a previously moved value).
fn expr_has_unsafe_assignment(expr: &Expr, hoisted: &HashSet<String>) -> bool {
    match expr {
        Expr::Assign(a) => {
            if let Expr::Path(ep) = &*a.left {
                if ep.qself.is_none() && ep.path.segments.len() == 1 {
                    let lhs_name = ep.path.segments[0].ident.to_string();
                    if hoisted.contains(&lhs_name) {
                        let mut rhs_idents = HashSet::new();
                        collect_expr_free_idents(&a.right, &mut rhs_idents);
                        // Overwriting a hoisted variable without reading it might mean it was
                        // moved in an earlier state (re-init after move).
                        if !rhs_idents.contains(&lhs_name) {
                            return true;
                        }
                        // Assigning a value derived from another hoisted variable must be owned.
                        let touches_other_hoisted = rhs_idents
                            .iter()
                            .any(|id| id != &lhs_name && hoisted.contains(id));
                        if touches_other_hoisted && !expr_guaranteed_owned_value(&a.right) {
                            return true;
                        }
                    }
                }
            }
            expr_has_unsafe_assignment(&a.left, hoisted)
                || expr_has_unsafe_assignment(&a.right, hoisted)
        }
        Expr::Block(b) => b
            .block
            .stmts
            .iter()
            .any(|s| stmt_has_unsafe_assignment(s, hoisted)),
        Expr::If(i) => {
            expr_has_unsafe_assignment(&i.cond, hoisted)
                || i.then_branch
                    .stmts
                    .iter()
                    .any(|s| stmt_has_unsafe_assignment(s, hoisted))
                || i.else_branch
                    .as_ref()
                    .is_some_and(|(_, eb)| expr_has_unsafe_assignment(eb, hoisted))
        }
        Expr::Loop(l) => l
            .body
            .stmts
            .iter()
            .any(|s| stmt_has_unsafe_assignment(s, hoisted)),
        Expr::While(w) => {
            expr_has_unsafe_assignment(&w.cond, hoisted)
                || w.body
                    .stmts
                    .iter()
                    .any(|s| stmt_has_unsafe_assignment(s, hoisted))
        }
        Expr::ForLoop(f) => {
            expr_has_unsafe_assignment(&f.expr, hoisted)
                || f.body
                    .stmts
                    .iter()
                    .any(|s| stmt_has_unsafe_assignment(s, hoisted))
        }
        Expr::Match(m) => {
            expr_has_unsafe_assignment(&m.expr, hoisted)
                || m.arms.iter().any(|arm| {
                    arm.guard
                        .as_ref()
                        .is_some_and(|(_, g)| expr_has_unsafe_assignment(g, hoisted))
                        || expr_has_unsafe_assignment(&arm.body, hoisted)
                })
        }
        Expr::Paren(p) => expr_has_unsafe_assignment(&p.expr, hoisted),
        Expr::Group(g) => expr_has_unsafe_assignment(&g.expr, hoisted),
        _ => false,
    }
}

fn stmt_has_unsafe_assignment(stmt: &Stmt, hoisted: &HashSet<String>) -> bool {
    match stmt {
        Stmt::Expr(e, _) => expr_has_unsafe_assignment(e, hoisted),
        Stmt::Local(l) => l
            .init
            .as_ref()
            .is_some_and(|i| expr_has_unsafe_assignment(&i.expr, hoisted)),
        _ => false,
    }
}

struct HoistedVar {
    ident: Ident,
    slot_ident: Ident,
    is_mut: bool,
    ty: Option<Type>,
    /// `None` for hoisted function parameters; `Some(stmt_idx)` for hoisted `let` locals.
    decl_stmt: Option<usize>,
    last_use: Option<usize>,
}

enum FlatStmtKind {
    HoistedLocal {
        var_idx: usize,
        ty: Option<Type>,
        init_expr: Expr,
    },
    WildLocal {
        init_expr: Expr,
    },
    RawStmt(Stmt),
}

struct FlatPlan {
    hoisted_items: Vec<Stmt>,
    vars: Vec<HoistedVar>,
    stmts: Vec<FlatStmtKind>,
    stmt_used_vars: Vec<Vec<usize>>,
}

type SimpleLocalBinding = (Ident, bool, Option<Type>);

fn extract_simple_local(local: &Local) -> Option<(Option<SimpleLocalBinding>, &Expr)> {
    if !local.attrs.is_empty() {
        return None;
    }
    let init = local.init.as_ref()?;
    if init.diverge.is_some() {
        return None;
    }

    match &local.pat {
        Pat::Wild(_) => Some((None, &init.expr)),
        Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => {
            let name = pi.ident.to_string();
            if name == "_" || name.starts_with("__kw_") {
                return None;
            }
            Some((Some((pi.ident.clone(), pi.mutability.is_some(), None)), &init.expr))
        }
        Pat::Type(pt) => {
            if let Pat::Ident(pi) = &*pt.pat {
                if pi.by_ref.is_none() && pi.subpat.is_none() {
                    let name = pi.ident.to_string();
                    if name == "_" || name.starts_with("__kw_") {
                        return None;
                    }
                    return Some((
                        Some((pi.ident.clone(), pi.mutability.is_some(), Some((*pt.ty).clone()))),
                        &init.expr,
                    ));
                }
            }
            None
        }
        _ => None,
    }
}

/// Attempts to build a sound statement-level CFG flattening plan for `input`.
/// Returns `None` whenever the function requires the closure-free fallback wrapper
/// (`async`, `unsafe`, `-> impl Trait`, elided ref returns, `&mut self`, complex
/// lifetimes/borrows, `#[cfg]` statements, single-statement bodies, etc.).
fn try_plan_statement_flattening(input: &ItemFn) -> Option<FlatPlan> {
    let sig = &input.sig;
    if sig.asyncness.is_some()
        || sig.unsafety.is_some()
        || sig.constness.is_some()
        || sig.variadic.is_some()
    {
        return None;
    }

    // Do not flatten functions returning `impl Trait` or borrowed references (use
    // our closure-free direct-exec fallback which preserves exact lifetimes & TAIT).
    if let ReturnType::Type(_, ret_ty) = &sig.output {
        if type_contains_ref_or_impl_trait(ret_ty) {
            return None;
        }
    }

    let stmts = &input.block.stmts;
    if stmts.len() < 2 {
        return None;
    }

    // Collect function parameters and determine which non-Copy/mut-ref params must be hoisted.
    let mut vars: Vec<HoistedVar> = Vec::new();
    let mut name_to_var: HashMap<String, usize> = HashMap::new();
    let mut all_declared_names: HashSet<String> = HashSet::new();

    for arg in &sig.inputs {
        match arg {
            FnArg::Receiver(r) => {
                // `&self` is `Copy` and safe across all states without hoisting;
                // by-value `self` or `&mut self` cannot be rebound -> fallback.
                if r.reference.is_none() || r.mutability.is_some() {
                    return None;
                }
                all_declared_names.insert("self".to_string());
            }
            FnArg::Typed(pt) => {
                let Pat::Ident(pi) = &*pt.pat else {
                    return None;
                };
                if pi.by_ref.is_some() || pi.subpat.is_some() {
                    return None;
                }
                let name = pi.ident.to_string();
                if name == "_" || name.starts_with("__kw_") || !all_declared_names.insert(name.clone())
                {
                    return None;
                }

                // Shared refs `&T` and immutable Copy primitives do not move across loop
                // iterations, so they stay directly in scope across every state!
                // Mutable Copy parameters are hoisted so locals cannot hold stale borrows across mutations.
                if pi.mutability.is_some() || (!is_shared_ref_type(&pt.ty) && !is_known_copy_type(&pt.ty)) {
                    let idx = vars.len();
                    let slot_ident = format_ident!("__kw_arg_{}_{}", idx, pi.ident, span = Span::mixed_site());
                    vars.push(HoistedVar {
                        ident: pi.ident.clone(),
                        slot_ident,
                        is_mut: pi.mutability.is_some(),
                        ty: None,
                        decl_stmt: None,
                        last_use: None,
                    });
                    name_to_var.insert(name, idx);
                }
            }
        }
    }

    let mut hoisted_items: Vec<Stmt> = Vec::new();
    let mut active_stmts: Vec<&Stmt> = Vec::with_capacity(stmts.len());
    for stmt in stmts {
        if matches!(stmt, Stmt::Item(_)) {
            hoisted_items.push(stmt.clone());
        } else {
            active_stmts.push(stmt);
        }
    }
    if active_stmts.len() < 2 {
        return None;
    }

    let mut flat_stmts = Vec::with_capacity(active_stmts.len());
    let mut raw_idents_per_stmt: Vec<HashSet<String>> = Vec::with_capacity(active_stmts.len());

    for (stmt_idx, &stmt) in active_stmts.iter().enumerate() {
        if stmt_contains_forbidden_construct(stmt) {
            return None;
        }

        let mut used_idents = HashSet::new();
        collect_stmt_free_idents(stmt, &mut used_idents);

        match stmt {
            Stmt::Item(_) => unreachable!(),
            Stmt::Macro(sm) => {
                if !sm.attrs.is_empty() {
                    return None;
                }
                let mname = sm
                    .mac
                    .path
                    .segments
                    .last()
                    .map(|s| s.ident.to_string())
                    .unwrap_or_default();
                let known_safe_stmt_macro = matches!(
                    mname.as_str(),
                    "assert"
                        | "assert_eq"
                        | "assert_ne"
                        | "debug_assert"
                        | "debug_assert_eq"
                        | "debug_assert_ne"
                        | "println"
                        | "eprintln"
                        | "print"
                        | "eprint"
                        | "write"
                        | "writeln"
                        | "dbg"
                        | "panic"
                        | "unreachable"
                        | "todo"
                        | "unimplemented"
                );
                if !known_safe_stmt_macro {
                    return None;
                }
                flat_stmts.push(FlatStmtKind::RawStmt(stmt.clone()));
            }
            Stmt::Expr(expr, _) => {
                if expr_has_attrs(expr) {
                    return None;
                }
                flat_stmts.push(FlatStmtKind::RawStmt(stmt.clone()));
            }
            Stmt::Local(local) => {
                let (binding_opt, init_expr) = extract_simple_local(local)?;
                if expr_looks_like_raii_guard(init_expr) {
                    return None;
                }
                if let Some((ident, is_mut, ty_opt)) = binding_opt {
                    let name = ident.to_string();
                    if !all_declared_names.insert(name.clone()) {
                        // Shadowing an existing parameter or local -> fallback
                        return None;
                    }
                    // Reject locals typed as references (e.g. `let r: &str = ...`) when
                    // they depend on any hoisted variable, and verify non-borrowing init.
                    if let Some(ref t) = ty_opt {
                        if type_contains_ref_or_impl_trait(t)
                            && used_idents.iter().any(|id| name_to_var.contains_key(id))
                        {
                            return None;
                        }
                    }
                    let references_hoisted =
                        used_idents.iter().any(|id| name_to_var.contains_key(id));
                    if references_hoisted {
                        let ty_owned = ty_opt
                            .as_ref()
                            .is_some_and(is_known_owned_non_borrowing_type);
                        if !ty_owned && !expr_guaranteed_owned_value(init_expr) {
                            return None;
                        }
                    }

                    let var_idx = vars.len();
                    let slot_ident =
                        format_ident!("__kw_slot_{}_{}", var_idx, ident, span = Span::mixed_site());
                    vars.push(HoistedVar {
                        ident,
                        slot_ident,
                        is_mut,
                        ty: ty_opt.clone(),
                        decl_stmt: Some(stmt_idx),
                        last_use: None,
                    });
                    name_to_var.insert(name, var_idx);
                    flat_stmts.push(FlatStmtKind::HoistedLocal {
                        var_idx,
                        ty: ty_opt,
                        init_expr: init_expr.clone(),
                    });
                } else {
                    flat_stmts.push(FlatStmtKind::WildLocal {
                        init_expr: init_expr.clone(),
                    });
                }
            }
        }

        raw_idents_per_stmt.push(used_idents);
    }

    let hoisted_names: HashSet<String> = name_to_var.keys().cloned().collect();
    for &stmt in &active_stmts {
        if stmt_has_unsafe_assignment(stmt, &hoisted_names) {
            return None;
        }
    }

    let mut stmt_used_vars: Vec<Vec<usize>> = Vec::with_capacity(active_stmts.len());
    for (stmt_idx, idents) in raw_idents_per_stmt.iter().enumerate() {
        let mut used_indices = Vec::new();
        for (var_idx, var) in vars.iter_mut().enumerate() {
            let declared_before = match var.decl_stmt {
                None => true,
                Some(d) => d < stmt_idx,
            };
            if declared_before && idents.contains(&var.ident.to_string()) {
                used_indices.push(var_idx);
                var.last_use = Some(stmt_idx);
            }
        }
        stmt_used_vars.push(used_indices);
    }

    Some(FlatPlan {
        hoisted_items,
        vars,
        stmts: flat_stmts,
        stmt_used_vars,
    })
}

fn expr_has_attrs(expr: &Expr) -> bool {
    match expr {
        Expr::Array(e) => !e.attrs.is_empty(),
        Expr::Assign(e) => !e.attrs.is_empty(),
        Expr::Async(e) => !e.attrs.is_empty(),
        Expr::Await(e) => !e.attrs.is_empty(),
        Expr::Binary(e) => !e.attrs.is_empty(),
        Expr::Block(e) => !e.attrs.is_empty(),
        Expr::Break(e) => !e.attrs.is_empty(),
        Expr::Call(e) => !e.attrs.is_empty(),
        Expr::Cast(e) => !e.attrs.is_empty(),
        Expr::Closure(e) => !e.attrs.is_empty(),
        Expr::Const(e) => !e.attrs.is_empty(),
        Expr::Continue(e) => !e.attrs.is_empty(),
        Expr::Field(e) => !e.attrs.is_empty(),
        Expr::ForLoop(e) => !e.attrs.is_empty(),
        Expr::Group(e) => !e.attrs.is_empty(),
        Expr::If(e) => !e.attrs.is_empty(),
        Expr::Index(e) => !e.attrs.is_empty(),
        Expr::Infer(e) => !e.attrs.is_empty(),
        Expr::Let(e) => !e.attrs.is_empty(),
        Expr::Lit(e) => !e.attrs.is_empty(),
        Expr::Loop(e) => !e.attrs.is_empty(),
        Expr::Macro(e) => !e.attrs.is_empty(),
        Expr::Match(e) => !e.attrs.is_empty(),
        Expr::MethodCall(e) => !e.attrs.is_empty(),
        Expr::Paren(e) => !e.attrs.is_empty(),
        Expr::Path(e) => !e.attrs.is_empty(),
        Expr::Range(e) => !e.attrs.is_empty(),
        Expr::Reference(e) => !e.attrs.is_empty(),
        Expr::Repeat(e) => !e.attrs.is_empty(),
        Expr::Return(e) => !e.attrs.is_empty(),
        Expr::Struct(e) => !e.attrs.is_empty(),
        Expr::Try(e) => !e.attrs.is_empty(),
        Expr::TryBlock(e) => !e.attrs.is_empty(),
        Expr::Tuple(e) => !e.attrs.is_empty(),
        Expr::Unary(e) => !e.attrs.is_empty(),
        Expr::Unsafe(e) => !e.attrs.is_empty(),
        Expr::While(e) => !e.attrs.is_empty(),
        Expr::Yield(e) => !e.attrs.is_empty(),
        _ => true,
    }
}

// ============================================================================
// Shuffled CFG Dispatcher Emitter (Flattened + Closure-Free Fallback)
// ============================================================================

fn emit_decoy_arms(
    decoy_ids: &[u64],
    mask_cfg: &MaskConfig,
    rng: &mut MacroRng,
) -> Vec<(u64, TokenStream2)> {
    let mut arms = Vec::with_capacity(decoy_ids.len());
    for (idx, &did) in decoy_ids.iter().enumerate() {
        let next_decoy = decoy_ids[(idx + 1) % decoy_ids.len()];
        let step = AccStep::random(rng);
        let acc_toks = step.emit();
        let mask_toks = mask_cfg.emit_step_mask();
        let fake_mask = rng.next_u64() | 1;
        let fake_enc = mask_cfg.encode(next_decoy, fake_mask);
        arms.push((
            did,
            quote! {
                #acc_toks
                #mask_toks
                __kw_state = (#fake_enc as u64) ^ __kw_ent;
            },
        ));
    }
    arms
}

fn emit_opaque_transition(
    next_state: u64,
    decoy_target: u64,
    cur_acc: &mut u64,
    cur_mask: &mut u64,
    mask_cfg: &MaskConfig,
    rng: &mut MacroRng,
) -> TokenStream2 {
    let pred_variant = (rng.next_u64() % 8) as u8;
    let pred_rot = rng.next_range(5, 59);
    let pred_salt = rng.next_u64();
    let pred = emit_opaque_true(
        pred_variant,
        quote! { __kw_acc ^ __kw_cur ^ __kw_mask },
        pred_rot,
        pred_salt,
    );

    let true_step = AccStep::random(rng);
    *cur_acc = true_step.eval(*cur_acc);
    *cur_mask = mask_cfg.step_mask(*cur_mask, *cur_acc);
    let enc_true = mask_cfg.encode(next_state, *cur_mask);
    let true_acc_toks = true_step.emit();
    let true_mask_toks = mask_cfg.emit_step_mask();

    let false_step = AccStep::random(rng);
    let false_acc_toks = false_step.emit();
    let false_mask_toks = mask_cfg.emit_step_mask();
    let enc_false = mask_cfg.encode(decoy_target, rng.next_u64() | 1);

    quote! {
        if #pred {
            #true_acc_toks
            #true_mask_toks
            __kw_state = (#enc_true as u64) ^ __kw_ent;
        } else {
            #false_acc_toks
            #false_mask_toks
            __kw_state = (#enc_false as u64) ^ __kw_ent;
        }
    }
}

fn emit_match_dispatch(
    ordered_arms: Vec<(u64, TokenStream2)>,
    mut shuffled_arms: Vec<(u64, TokenStream2)>,
    default_decoy: u64,
    mask_cfg: &MaskConfig,
    rng: &mut MacroRng,
) -> TokenStream2 {
    // Interleave randomly shuffled pre/post/decoy arms around the statement arms
    // while preserving relative source order among real statement arms so rustc's
    // top-to-bottom type inference sees every `__kw_slot_* = Some(...)` initialization
    // before any `.take()` method call on that slot. Because every arm matches a
    // unique random 64-bit state ID, LLVM's compiled jump/branch layout is fully
    // randomized regardless of source order.
    rng.shuffle(&mut shuffled_arms);
    let total = ordered_arms.len() + shuffled_arms.len();
    let mut combined: Vec<(u64, TokenStream2)> = Vec::with_capacity(total);

    if ordered_arms.is_empty() {
        combined = shuffled_arms;
    } else {
        let slots = ordered_arms.len() + 1;
        let mut buckets: Vec<Vec<(u64, TokenStream2)>> = (0..slots).map(|_| Vec::new()).collect();
        for arm in shuffled_arms {
            let bucket = (rng.next_u64() as usize) % slots;
            buckets[bucket].push(arm);
        }
        let mut ordered_iter = ordered_arms.into_iter();
        for (idx, mut bucket) in buckets.into_iter().enumerate() {
            combined.append(&mut bucket);
            if idx < slots - 1 {
                if let Some(arm) = ordered_iter.next() {
                    combined.push(arm);
                }
            }
        }
    }

    let match_arms: Vec<TokenStream2> = combined
        .into_iter()
        .map(|(st, body)| {
            quote! {
                #st => {
                    #body
                }
            }
        })
        .collect();

    let fallback_step = AccStep::random(rng);
    let fb_acc = fallback_step.emit();
    let fb_mask = mask_cfg.emit_step_mask();
    let fb_enc = mask_cfg.encode(default_decoy, rng.next_u64() | 1);

    quote! {
        match __kw_cur {
            #(#match_arms)*
            _ => {
                #fb_acc
                #fb_mask
                __kw_state = (#fb_enc as u64) ^ __kw_ent;
            }
        }
    }
}

pub fn expand_kiwi_obf(attr: TokenStream, item: TokenStream) -> TokenStream {
    let opts = syn::parse_macro_input!(attr as ObfOptions);
    let level = opts.level;
    let input = syn::parse_macro_input!(item as ItemFn);

    let attrs = &input.attrs;
    let vis = &input.vis;
    let sig = &input.sig;
    let orig_block = &input.block;

    let span = proc_macro::Span::call_site();
    let fn_ctx = format!(
        "{}:{}:{}",
        sig.ident,
        orig_block.stmts.len(),
        if level == ObfLevel::Heavy { "H" } else { "S" }
    );
    let mut rng = MacroRng::for_callsite("kiwi_obf", fn_ctx.as_bytes(), span.line(), span.column());

    let mask_cfg = MaskConfig::random(&mut rng);
    let decode_expr = mask_cfg.emit_decode();
    let ent_rot = rng.next_range(5, 59);
    let ent_salt = rng.next_u64();

    let init_acc = rng.next_u64();
    let init_mask = rng.next_u64() | 1;
    let init_acc_toks = emit_split_u64(init_acc, &mut rng);
    let init_mask_toks = emit_split_u64(init_mask, &mut rng);

    let mut cur_acc = init_acc;
    let mut cur_mask = init_mask;
    let mut used_states: Vec<u64> = Vec::with_capacity(32);

    let num_pre = match level {
        ObfLevel::Standard => 2usize,
        ObfLevel::Heavy => 4usize,
    };
    let num_post = match level {
        ObfLevel::Standard => 2usize,
        ObfLevel::Heavy => 3usize,
    };
    let num_loop1_decoys = match level {
        ObfLevel::Standard => 4usize,
        ObfLevel::Heavy => 8usize,
    };
    let num_loop2_decoys = match level {
        ObfLevel::Standard => 2usize,
        ObfLevel::Heavy => 4usize,
    };

    let s_init = rng.next_unique_state(&mut used_states);
    let pre_states: Vec<u64> = (0..num_pre)
        .map(|_| rng.next_unique_state(&mut used_states))
        .collect();
    let loop1_decoys: Vec<u64> = (0..num_loop1_decoys)
        .map(|_| rng.next_unique_state(&mut used_states))
        .collect();

    let post_states: Vec<u64> = (0..num_post)
        .map(|_| rng.next_unique_state(&mut used_states))
        .collect();
    let s_done = rng.next_unique_state(&mut used_states);
    let loop2_decoys: Vec<u64> = (0..num_loop2_decoys)
        .map(|_| rng.next_unique_state(&mut used_states))
        .collect();

    let enc_init = mask_cfg.encode(s_init, init_mask);

    let flat_plan = try_plan_statement_flattening(&input);
    if opts.strict && flat_plan.is_none() {
        return syn::Error::new_spanned(
            &sig.ident,
            "#[kiwi_obf(strict)] requires statement-level CFG flattening eligibility",
        )
        .to_compile_error()
        .into();
    }

    let mut loop1_ordered_arms: Vec<(u64, TokenStream2)> = Vec::new();
    let mut loop1_shuffled_arms: Vec<(u64, TokenStream2)> = Vec::new();
    let mut slot_decls: Vec<TokenStream2> = Vec::new();
    let mut hoisted_item_toks: Vec<TokenStream2> = Vec::new();

    // Entry state -> pre_states[0] -> ... -> first body state
    let first_body_state = rng.next_unique_state(&mut used_states);
    {
        let mut chain = Vec::with_capacity(1 + pre_states.len());
        chain.push(s_init);
        chain.extend_from_slice(&pre_states);

        for idx in 0..chain.len() {
            let from_st = chain[idx];
            let to_st = if idx + 1 < chain.len() {
                chain[idx + 1]
            } else {
                first_body_state
            };
            let decoy = loop1_decoys[(rng.next_u64() as usize) % loop1_decoys.len()];
            let trans = emit_opaque_transition(
                to_st,
                decoy,
                &mut cur_acc,
                &mut cur_mask,
                &mask_cfg,
                &mut rng,
            );
            loop1_shuffled_arms.push((from_st, trans));
        }
    }

    if let Some(plan) = flat_plan {
        for item_stmt in &plan.hoisted_items {
            hoisted_item_toks.push(quote! { #item_stmt });
        }
        for var in &plan.vars {
            let slot = &var.slot_ident;
            if var.decl_stmt.is_none() {
                let param = &var.ident;
                slot_decls.push(quote! {
                    #[allow(unused_variables, unused_mut)]
                    let mut #slot = ::core::option::Option::Some(#param);
                });
            } else if let Some(ref ty) = var.ty {
                slot_decls.push(quote! {
                    #[allow(unused_variables, unused_assignments, unused_mut)]
                    let mut #slot: ::core::option::Option<#ty> = ::core::option::Option::None;
                });
            } else {
                slot_decls.push(quote! {
                    #[allow(unused_variables, unused_assignments, unused_mut)]
                    let mut #slot = ::core::option::Option::None;
                });
            }
        }

        let stmt_count = plan.stmts.len();
        let mut stmt_states = Vec::with_capacity(stmt_count);
        stmt_states.push(first_body_state);
        for _ in 1..stmt_count {
            stmt_states.push(rng.next_unique_state(&mut used_states));
        }

        // In heavy mode, insert opaque MBA guard states between sequential statements.
        let mut guard_states: Vec<Option<u64>> = vec![None; stmt_count];
        if level == ObfLevel::Heavy {
            for slot in guard_states.iter_mut().take(stmt_count.saturating_sub(1)) {
                *slot = Some(rng.next_unique_state(&mut used_states));
            }
        }

        let is_unit_ret = match &sig.output {
            ReturnType::Default => true,
            ReturnType::Type(_, ty) => matches!(&**ty, Type::Tuple(t) if t.elems.is_empty()),
        };

        for stmt_idx in 0..stmt_count {
            let is_last = stmt_idx + 1 == stmt_count;
            let cur_state_id = stmt_states[stmt_idx];
            let used_vars = &plan.stmt_used_vars[stmt_idx];

            // Unwrap every hoisted variable used in this statement.
            // Missing slot (impossible on valid path) diverts into decoy state with zero panic strings.
            let mut take_toks = Vec::with_capacity(used_vars.len());
            let mut put_back_toks = Vec::new();
            for &var_idx in used_vars {
                let var = &plan.vars[var_idx];
                let v_ident = &var.ident;
                let v_slot = &var.slot_ident;
                let decoy_miss = loop1_decoys[(rng.next_u64() as usize) % loop1_decoys.len()];
                let enc_miss = mask_cfg.encode(decoy_miss, rng.next_u64() | 1);
                if var.is_mut {
                    take_toks.push(quote! {
                        #[allow(unused_mut)]
                        let ::core::option::Option::Some(mut #v_ident) = #v_slot.take() else {
                            __kw_state = (#enc_miss as u64) ^ __kw_ent;
                            continue;
                        };
                    });
                } else {
                    take_toks.push(quote! {
                        let ::core::option::Option::Some(#v_ident) = #v_slot.take() else {
                            __kw_state = (#enc_miss as u64) ^ __kw_ent;
                            continue;
                        };
                    });
                }

                // Put back if referenced again in a later statement.
                if !is_last && var.last_use.is_some_and(|lu| lu > stmt_idx) {
                    put_back_toks.push(quote! {
                        #v_slot = ::core::option::Option::Some(#v_ident);
                    });
                }
            }

            if !is_last {
                let exec_toks = match &plan.stmts[stmt_idx] {
                    FlatStmtKind::HoistedLocal {
                        var_idx,
                        ty,
                        init_expr,
                    } => {
                        let slot = &plan.vars[*var_idx].slot_ident;
                        if let Some(t) = ty {
                            quote! {
                                let __kw_init: #t = #init_expr;
                                #slot = ::core::option::Option::Some(__kw_init);
                            }
                        } else {
                            quote! {
                                let __kw_init = #init_expr;
                                #slot = ::core::option::Option::Some(__kw_init);
                            }
                        }
                    }
                    FlatStmtKind::WildLocal { init_expr } => {
                        quote! { let _ = #init_expr; }
                    }
                    FlatStmtKind::RawStmt(s) => quote! { #s },
                };

                let next_target = guard_states[stmt_idx].unwrap_or(stmt_states[stmt_idx + 1]);
                let decoy = loop1_decoys[(rng.next_u64() as usize) % loop1_decoys.len()];
                let trans_toks = emit_opaque_transition(
                    next_target,
                    decoy,
                    &mut cur_acc,
                    &mut cur_mask,
                    &mask_cfg,
                    &mut rng,
                );

                loop1_ordered_arms.push((
                    cur_state_id,
                    quote! {
                        #(#take_toks)*
                        #exec_toks
                        #(#put_back_toks)*
                        #trans_toks
                    },
                ));

                if let Some(guard_id) = guard_states[stmt_idx] {
                    let g_decoy = loop1_decoys[(rng.next_u64() as usize) % loop1_decoys.len()];
                    let g_trans = emit_opaque_transition(
                        stmt_states[stmt_idx + 1],
                        g_decoy,
                        &mut cur_acc,
                        &mut cur_mask,
                        &mask_cfg,
                        &mut rng,
                    );
                    loop1_shuffled_arms.push((guard_id, g_trans));
                }
            } else {
                // Final statement: compute return value, advance rolling mask/acc for post loop, and `break`.
                let post_step = AccStep::random(&mut rng);
                cur_acc = post_step.eval(cur_acc);
                cur_mask = mask_cfg.step_mask(cur_mask, cur_acc);
                let enc_post0 = mask_cfg.encode(post_states[0], cur_mask);
                let post_acc_toks = post_step.emit();
                let post_mask_toks = mask_cfg.emit_step_mask();

                let final_toks = match &plan.stmts[stmt_idx] {
                    FlatStmtKind::RawStmt(Stmt::Expr(expr, None)) => {
                        quote! {
                            let __kw_val = { #expr };
                            #[allow(unreachable_code)]
                            {
                                #post_acc_toks
                                #post_mask_toks
                                __kw_state = (#enc_post0 as u64) ^ __kw_ent;
                                break __kw_val;
                            }
                        }
                    }
                    FlatStmtKind::HoistedLocal {
                        var_idx,
                        ty,
                        init_expr,
                    } => {
                        let slot = &plan.vars[*var_idx].slot_ident;
                        let init_assign = if let Some(t) = ty {
                            quote! {
                                let __kw_init: #t = #init_expr;
                                #slot = ::core::option::Option::Some(__kw_init);
                            }
                        } else {
                            quote! {
                                let __kw_init = #init_expr;
                                #slot = ::core::option::Option::Some(__kw_init);
                            }
                        };
                        if is_unit_ret {
                            quote! {
                                #init_assign
                                #[allow(unreachable_code)]
                                {
                                    #post_acc_toks
                                    #post_mask_toks
                                    __kw_state = (#enc_post0 as u64) ^ __kw_ent;
                                    break ();
                                }
                            }
                        } else {
                            quote! {
                                #init_assign
                                #[allow(unreachable_code)]
                                ::core::unreachable!()
                            }
                        }
                    }
                    FlatStmtKind::WildLocal { init_expr } => {
                        if is_unit_ret {
                            quote! {
                                let _ = #init_expr;
                                #[allow(unreachable_code)]
                                {
                                    #post_acc_toks
                                    #post_mask_toks
                                    __kw_state = (#enc_post0 as u64) ^ __kw_ent;
                                    break ();
                                }
                            }
                        } else {
                            quote! {
                                let _ = #init_expr;
                                #[allow(unreachable_code)]
                                ::core::unreachable!()
                            }
                        }
                    }
                    FlatStmtKind::RawStmt(s) => {
                        if is_unit_ret {
                            quote! {
                                #s
                                #[allow(unreachable_code)]
                                {
                                    #post_acc_toks
                                    #post_mask_toks
                                    __kw_state = (#enc_post0 as u64) ^ __kw_ent;
                                    break ();
                                }
                            }
                        } else {
                            quote! {
                                #s
                            }
                        }
                    }
                };

                loop1_ordered_arms.push((
                    cur_state_id,
                    quote! {
                        #(#take_toks)*
                        #final_toks
                    },
                ));
            }
        }
    } else {
        // Closure-free direct-exec hardened CFG arm:
        // Executes `#orig_block` directly in `first_body_state` and `break`s with the result.
        // Zero closure boundary -> works seamlessly for `-> impl Trait`, `&self -> &str`,
        // `&mut self -> &mut str`, `async fn`, `unsafe fn`, early `return`, `?`, and moves!
        let post_step = AccStep::random(&mut rng);
        cur_acc = post_step.eval(cur_acc);
        cur_mask = mask_cfg.step_mask(cur_mask, cur_acc);
        let enc_post0 = mask_cfg.encode(post_states[0], cur_mask);
        let post_acc_toks = post_step.emit();
        let post_mask_toks = mask_cfg.emit_step_mask();

        loop1_shuffled_arms.push((
            first_body_state,
            quote! {
                let __kw_val = #orig_block;
                #[allow(unreachable_code)]
                {
                    #post_acc_toks
                    #post_mask_toks
                    __kw_state = (#enc_post0 as u64) ^ __kw_ent;
                    break __kw_val;
                }
            },
        ));
    }

    loop1_shuffled_arms.extend(emit_decoy_arms(&loop1_decoys, &mask_cfg, &mut rng));
    let loop1_dispatch = emit_match_dispatch(
        loop1_ordered_arms,
        loop1_shuffled_arms,
        loop1_decoys[0],
        &mask_cfg,
        &mut rng,
    );

    // Post-execution CFG dispatcher loop (continues the exact rolling acc/mask chain).
    let mut loop2_arms: Vec<(u64, TokenStream2)> = Vec::new();
    for idx in 0..post_states.len() {
        let from_st = post_states[idx];
        let to_st = if idx + 1 < post_states.len() {
            post_states[idx + 1]
        } else {
            s_done
        };
        let decoy = loop2_decoys[(rng.next_u64() as usize) % loop2_decoys.len()];
        let trans = emit_opaque_transition(
            to_st,
            decoy,
            &mut cur_acc,
            &mut cur_mask,
            &mask_cfg,
            &mut rng,
        );
        loop2_arms.push((from_st, trans));
    }
    loop2_arms.push((
        s_done,
        quote! {
            ::core::hint::black_box(__kw_acc ^ __kw_mask);
            break __kw_ret;
        },
    ));
    loop2_arms.extend(emit_decoy_arms(&loop2_decoys, &mask_cfg, &mut rng));
    let loop2_dispatch =
        emit_match_dispatch(Vec::new(), loop2_arms, loop2_decoys[0], &mask_cfg, &mut rng);

    let expanded = quote! {
        #(#attrs)*
        #[allow(unused_mut)]
        #vis #sig {
            #(#hoisted_item_toks)*
            let __kw_marker: u8 = 0;
            let __kw_ent: u64 = ::core::hint::black_box(
                ((&__kw_marker as *const u8) as usize as u64).rotate_left(#ent_rot)
                    ^ (#ent_salt as u64)
            );
            let mut __kw_acc: u64 = #init_acc_toks;
            let mut __kw_mask: u64 = #init_mask_toks;
            let mut __kw_state: u64 = ::core::hint::black_box((#enc_init as u64) ^ __kw_ent);
            #(#slot_decls)*

            let __kw_ret = loop {
                let __kw_cur: u64 = #decode_expr;
                #loop1_dispatch
            };

            #[allow(unreachable_code)]
            loop {
                let __kw_cur: u64 = #decode_expr;
                #loop2_dispatch
            }
        }
    };

    TokenStream::from(expanded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_flattening_activates_for_eligible_multi_stmt_fns() {
        let f: ItemFn = syn::parse_quote! {
            fn pipeline(x: u32, y: u32) -> u32 {
                let a = x.wrapping_add(1);
                let mut b = a.wrapping_mul(y);
                b = b.wrapping_add(7);
                b ^ a
            }
        };
        let plan = try_plan_statement_flattening(&f)
            .expect("multi-statement pure function must be statement-flattened");
        assert_eq!(plan.stmts.len(), 4);
        assert_eq!(plan.vars.len(), 2);
        assert_eq!(plan.vars[0].ident, "a");
        assert_eq!(plan.vars[0].last_use, Some(3));
        assert_eq!(plan.vars[1].ident, "b");
        assert_eq!(plan.vars[1].last_use, Some(3));
    }

    #[test]
    fn statement_flattening_falls_back_cleanly_for_special_fns() {
        let async_fn: ItemFn = syn::parse_quote! {
            async fn a(x: u32) -> u32 {
                let y = x + 1;
                y + 2
            }
        };
        assert!(try_plan_statement_flattening(&async_fn).is_none());

        let unsafe_fn: ItemFn = syn::parse_quote! {
            unsafe fn u(p: *const u32) -> u32 {
                let v = *p;
                v + 1
            }
        };
        assert!(try_plan_statement_flattening(&unsafe_fn).is_none());

        let impl_trait_fn: ItemFn = syn::parse_quote! {
            fn it(n: u32) -> impl Iterator<Item = u32> {
                let end = n + 1;
                0..end
            }
        };
        assert!(try_plan_statement_flattening(&impl_trait_fn).is_none());

        let elided_ref_fn: ItemFn = syn::parse_quote! {
            fn get_s(&self) -> &str {
                let t = self.s.trim();
                t
            }
        };
        assert!(try_plan_statement_flattening(&elided_ref_fn).is_none());

        let shadow_fn: ItemFn = syn::parse_quote! {
            fn shad(x: u32) -> u32 {
                let x = x + 1;
                let x = x + 2;
                x
            }
        };
        assert!(try_plan_statement_flattening(&shadow_fn).is_none());

        let lock_fn: ItemFn = syn::parse_quote! {
            fn locked(m: &std::sync::Mutex<u32>) -> u32 {
                let g = m.lock().unwrap();
                *g
            }
        };
        assert!(try_plan_statement_flattening(&lock_fn).is_none());
    }

    #[test]
    fn rolling_mask_cipher_roundtrips_all_modes() {
        for mode in 0..3u8 {
            let cfg = MaskConfig {
                mask_rot: 17,
                mask_mul: 0x9E37_79B9_7F4A_7C15,
                mask_salt: 0xDEAD_BEEF_1234_5678,
                state_mode: mode,
                state_rot: 23,
            };
            let mask = cfg.step_mask(0x1111_2222_3333_4445, 0xABCD_EF01_2345_6789);
            let target = 0xCAFE_BABE_1337_0001_u64;
            let ent = 0x0102_0304_0506_0708_u64;
            let enc = cfg.encode(target, mask) ^ ent;
            let decoded = match mode {
                0 => (enc ^ ent) ^ mask,
                1 => (enc ^ ent).wrapping_sub(mask),
                _ => (enc ^ ent).rotate_right(cfg.state_rot) ^ mask,
            };
            assert_eq!(decoded, target);
        }
    }
}
