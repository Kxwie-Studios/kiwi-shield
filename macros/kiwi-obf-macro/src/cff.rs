use crate::mba::{rewrite_block_literals_only, rewrite_block_mba};
use crate::predicates::emit_opaque_true;
use crate::rng::MacroRng;
use proc_macro::TokenStream;
use proc_macro2::{Ident, Span, TokenStream as TokenStream2, TokenTree};
use quote::{format_ident, quote, ToTokens};
use std::collections::{HashMap, HashSet};
use syn::parse::{Parse, ParseStream};
use syn::{Block, Expr, FnArg, Item, ItemFn, Label, Local, Pat, ReturnType, Stmt, Type};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ObfLevel {
    Standard,
    Heavy,
}

#[derive(Clone, Copy)]
struct ObfOptions {
    level: ObfLevel,
    strict: bool,
    mba: bool,
}

impl Parse for ObfOptions {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut level = ObfLevel::Standard;
        let mut strict = false;
        let mut mba_override: Option<bool> = None;
        while !input.is_empty() {
            let ident: Ident = input.parse()?;
            match ident.to_string().as_str() {
                "heavy" => level = ObfLevel::Heavy,
                "standard" | "default" | "light" => level = ObfLevel::Standard,
                "strict" => strict = true,
                "mba" => mba_override = Some(true),
                "no_mba" => mba_override = Some(false),
                _ => {
                    return Err(syn::Error::new_spanned(
                        ident,
                        "expected `#[kiwi_obf]`, `#[kiwi_obf(heavy)]`, `#[kiwi_obf(strict)]`, or `#[kiwi_obf(mba)]`",
                    ));
                }
            }
            if !input.is_empty() {
                let _comma: syn::Token![,] = input.parse()?;
            }
        }
        let mba = mba_override.unwrap_or(level == ObfLevel::Heavy);
        Ok(Self { level, strict, mba })
    }
}

fn mod_inv_u64(a: u64) -> u64 {
    let odd = a | 1;
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(odd.wrapping_mul(inv)));
    }
    inv
}

#[derive(Clone, Copy)]
struct QuadPoly {
    a0: u64,
    a1: u64,
    a1_inv: u64,
    a2: u64,
}

impl QuadPoly {
    fn random(rng: &mut MacroRng) -> Self {
        let a0 = rng.next_u64();
        let a1 = rng.next_odd_u64();
        let a1_inv = mod_inv_u64(a1);
        let a2 = (rng.next_u64() & !3u64) | 4u64;
        Self { a0, a1, a1_inv, a2 }
    }

    #[cfg(test)]
    fn eval(&self, x: u64) -> u64 {
        let t = x ^ (x >> 33);
        let p = self
            .a0
            .wrapping_add(self.a1.wrapping_mul(t))
            .wrapping_add(self.a2.wrapping_mul(t).wrapping_mul(t));
        p ^ (p >> 35)
    }

    #[cfg(test)]
    fn invert(&self, y: u64) -> u64 {
        let y0 = y ^ (y >> 35);
        let mut x = y0.wrapping_sub(self.a0).wrapping_mul(self.a1_inv);
        let mut u = self.a1_inv;
        let two_a2 = self.a2.wrapping_shl(1);
        for step in 0..5 {
            let fx = self
                .a0
                .wrapping_add(self.a1.wrapping_mul(x))
                .wrapping_add(self.a2.wrapping_mul(x).wrapping_mul(x))
                .wrapping_sub(y0);
            x = x.wrapping_sub(fx.wrapping_mul(u));
            if step < 4 {
                let df = self.a1.wrapping_add(two_a2.wrapping_mul(x));
                u = u.wrapping_mul(2u64.wrapping_sub(df.wrapping_mul(u)));
            }
        }
        x ^ (x >> 33)
    }
}

struct LaneCipher {
    p: QuadPoly,
    q: QuadPoly,
    f1: QuadPoly,
    f2: QuadPoly,
    sbox1: [u8; 16],
    sbox2: [u8; 16],
    sm1: u64,
    sm2: u64,
    r1: u32,
    r2: u32,
}

impl LaneCipher {
    fn random(rng: &mut MacroRng) -> Self {
        let mut sbox1 = [0u8; 16];
        let mut sbox2 = [0u8; 16];
        for (i, (a, b)) in sbox1.iter_mut().zip(sbox2.iter_mut()).enumerate() {
            *a = ((rng.next_u64() as u8) & 0xF0) | (i as u8);
            *b = ((rng.next_u64() as u8) & 0xF0) | (i as u8);
        }
        for i in (1..16).rev() {
            let j1 = rng.next_range(0, i as u32) as usize;
            sbox1.swap(i, j1);
            let j2 = rng.next_range(0, i as u32) as usize;
            sbox2.swap(i, j2);
        }
        Self {
            p: QuadPoly::random(rng),
            q: QuadPoly::random(rng),
            f1: QuadPoly::random(rng),
            f2: QuadPoly::random(rng),
            sbox1,
            sbox2,
            sm1: rng.next_odd_u64(),
            sm2: rng.next_odd_u64(),
            r1: rng.next_range(5, 59),
            r2: rng.next_range(7, 57),
        }
    }

    fn emit_helpers(&self) -> TokenStream2 {
        let (p0, p1, p1_inv, p2) = (self.p.a0, self.p.a1, self.p.a1_inv, self.p.a2);
        let two_p2 = p2.wrapping_shl(1);
        let (q0, q1, q2) = (self.q.a0, self.q.a1, self.q.a2);
        let (f10, f11, f12) = (self.f1.a0, self.f1.a1, self.f1.a2);
        let (f20, f21, f22) = (self.f2.a0, self.f2.a1, self.f2.a2);
        let sb1 = self.sbox1;
        let sb2 = self.sbox2;
        let sm1 = self.sm1;
        let sm2 = self.sm2;
        let r1 = self.r1;
        let r2 = self.r2;

        quote! {
            #[inline(always)]
            fn __kw_p_poly(__x: u64) -> u64 {
                let __lin: u64 = (#p0 as u64).wrapping_add((#p1 as u64).wrapping_mul(__x));
                let __sq: u64 = ::core::hint::black_box(__x.wrapping_mul(__x));
                __lin.wrapping_add((#p2 as u64).wrapping_mul(__sq))
            }
            #[inline(always)]
            fn __kw_p_enc(__x: u64) -> u64 {
                let __t: u64 = __x ^ (__x >> 33);
                let __p: u64 = __kw_p_poly(__t);
                __p ^ (__p >> 35)
            }
            #[inline(always)]
            fn __kw_p_dec(__y: u64) -> u64 {
                let __y0: u64 = __y ^ (__y >> 35);
                let mut __x: u64 = __y0.wrapping_sub(#p0 as u64).wrapping_mul(#p1_inv as u64);
                let mut __u: u64 = #p1_inv as u64;
                let mut __step: u32 = 0;
                while __step < 5 {
                    let __fx: u64 = __kw_p_poly(__x).wrapping_sub(__y0);
                    __x = __x.wrapping_sub(__fx.wrapping_mul(__u));
                    if __step < 4 {
                        let __df: u64 = (#p1 as u64).wrapping_add((#two_p2 as u64).wrapping_mul(__x));
                        __u = __u.wrapping_mul(2u64.wrapping_sub(__df.wrapping_mul(__u)));
                    }
                    __step += 1;
                }
                __x ^ (__x >> 33)
            }
            #[inline(always)]
            fn __kw_f1(__x: u64) -> u64 {
                const __SB: [u8; 16] = [#(#sb1),*];
                let __bx: u64 = ::core::hint::black_box(__x);
                let __mx: u64 = __bx ^ (__bx >> 33);
                let __t: u64 = (__SB[(__bx & 15) as usize] as u64)
                    | ((__SB[((__bx >> 4) & 15) as usize] as u64) << 8)
                    | ((__SB[((__bx >> 8) & 15) as usize] as u64) << 16)
                    | ((__SB[((__bx >> 12) & 15) as usize] as u64) << 24);
                let __lin: u64 = (#f10 as u64).wrapping_add((#f11 as u64).wrapping_mul(__mx));
                let __sq: u64 = ::core::hint::black_box(__mx.wrapping_mul(__mx));
                let __poly: u64 = __lin.wrapping_add((#f12 as u64).wrapping_mul(__sq));
                (__poly ^ (__poly >> 35)) ^ __t.wrapping_mul(#sm1 as u64).rotate_left(17)
            }
            #[inline(always)]
            fn __kw_f2(__x: u64) -> u64 {
                const __SB: [u8; 16] = [#(#sb2),*];
                let __bx: u64 = ::core::hint::black_box(__x);
                let __mx: u64 = __bx ^ (__bx >> 33);
                let __t: u64 = (__SB[(__bx & 15) as usize] as u64)
                    | ((__SB[((__bx >> 4) & 15) as usize] as u64) << 8)
                    | ((__SB[((__bx >> 8) & 15) as usize] as u64) << 16)
                    | ((__SB[((__bx >> 12) & 15) as usize] as u64) << 24);
                let __lin: u64 = (#f20 as u64).wrapping_add((#f21 as u64).wrapping_mul(__mx));
                let __sq: u64 = ::core::hint::black_box(__mx.wrapping_mul(__mx));
                let __poly: u64 = __lin.wrapping_add((#f22 as u64).wrapping_mul(__sq));
                (__poly ^ (__poly >> 35)) ^ __t.wrapping_mul(#sm2 as u64).rotate_right(13)
            }
            #[inline(always)]
            fn __kw_step(__target: u64, __s0: u64, __s1: u64, __rt: u64, __salt: u64) -> (u64, u64) {
                let __in1: u64 = __s1 ^ __s0.rotate_left(#r1) ^ __rt ^ __salt;
                let __m1: u64 = __in1 ^ (__in1 >> 33);
                let __qlin: u64 = (#q0 as u64).wrapping_add((#q1 as u64).wrapping_mul(__m1));
                let __qsq: u64 = ::core::hint::black_box(__m1.wrapping_mul(__m1));
                let __q1: u64 = __qlin.wrapping_add((#q2 as u64).wrapping_mul(__qsq));
                let __n1: u64 = __q1 ^ (__q1 >> 35);
                let __l1: u64 = __target.wrapping_add(__kw_f1(__n1));
                let __r_out: u64 = __n1 ^ __kw_f2(__l1);
                let __l_out: u64 = __kw_p_enc(__l1 ^ __r_out.rotate_left(#r2));
                (::core::hint::black_box(__l_out), ::core::hint::black_box(__r_out))
            }
            #[inline(always)]
            fn __kw_decode(__s0: u64, __s1: u64) -> (u64, u64) {
                let __l1: u64 = __kw_p_dec(__s0) ^ __s1.rotate_left(#r2);
                let __n1: u64 = __s1 ^ __kw_f2(__l1);
                let __cur: u64 = __l1.wrapping_sub(__kw_f1(__n1));
                (::core::hint::black_box(__cur), ::core::hint::black_box(__n1))
            }
        }
    }

    #[cfg(test)]
    fn eval_f1(&self, x: u64) -> u64 {
        let t = (self.sbox1[(x & 15) as usize] as u64)
            | ((self.sbox1[((x >> 4) & 15) as usize] as u64) << 8)
            | ((self.sbox1[((x >> 8) & 15) as usize] as u64) << 16)
            | ((self.sbox1[((x >> 12) & 15) as usize] as u64) << 24);
        self.f1.eval(x) ^ t.wrapping_mul(self.sm1).rotate_left(17)
    }

    #[cfg(test)]
    fn eval_f2(&self, x: u64) -> u64 {
        let t = (self.sbox2[(x & 15) as usize] as u64)
            | ((self.sbox2[((x >> 4) & 15) as usize] as u64) << 8)
            | ((self.sbox2[((x >> 8) & 15) as usize] as u64) << 16)
            | ((self.sbox2[((x >> 12) & 15) as usize] as u64) << 24);
        self.f2.eval(x) ^ t.wrapping_mul(self.sm2).rotate_right(13)
    }

    #[cfg(test)]
    fn step(&self, target: u64, s0: u64, s1: u64, rt: u64, salt: u64) -> (u64, u64) {
        let in1 = s1 ^ s0.rotate_left(self.r1) ^ rt ^ salt;
        let n1 = self.q.eval(in1);
        let l1 = target.wrapping_add(self.eval_f1(n1));
        let r_out = n1 ^ self.eval_f2(l1);
        let l_out = self.p.eval(l1 ^ r_out.rotate_left(self.r2));
        (l_out, r_out)
    }

    #[cfg(test)]
    fn decode(&self, s0: u64, s1: u64) -> (u64, u64) {
        let l1 = self.p.invert(s0) ^ s1.rotate_left(self.r2);
        let n1 = s1 ^ self.eval_f2(l1);
        let cur = l1.wrapping_sub(self.eval_f1(n1));
        (cur, n1)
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

fn is_primitive_int_or_bool(s: &str) -> bool {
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
        Type::Ptr(_) => true,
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
            if matches!(
                name.as_str(),
                "String"
                    | "PathBuf"
                    | "Hasher"
                    | "Hash"
                    | "Sha256"
                    | "VerifyingKey"
                    | "SigningKey"
                    | "Signature"
                    | "ChaCha20Poly1305"
                    | "ExecutionProof"
                    | "LockedPlaintext"
                    | "Instant"
                    | "Duration"
                    | "Value"
            ) && last.arguments.is_empty()
            {
                return true;
            }
            if matches!(
                name.as_str(),
                "Vec"
                    | "Option"
                    | "Result"
                    | "Box"
                    | "Zeroizing"
                    | "HashSet"
                    | "HashMap"
                    | "Wrapping"
            ) {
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

fn emit_input_entropy_mix(sig: &syn::Signature, rng: &mut MacroRng) -> TokenStream2 {
    let mut mixes = Vec::new();
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg {
            let Pat::Ident(pi) = &*pt.pat else {
                continue;
            };
            if pi.by_ref.is_some() || pi.subpat.is_some() {
                continue;
            }
            let ident = &pi.ident;
            let k = rng.next_odd_u64();
            let rot = rng.next_range(5, 59);
            match &*pt.ty {
                Type::Path(tp) if tp.qself.is_none() => {
                    if let Some(last) = tp.path.segments.last() {
                        if last.arguments.is_empty()
                            && is_primitive_int_or_bool(&last.ident.to_string())
                        {
                            mixes.push(quote! {
                                __kw_rt = __kw_rt.rotate_left(#rot)
                                    ^ ((#ident as u64).wrapping_mul(#k as u64));
                            });
                        }
                    }
                }
                Type::Ptr(ptr_ty) => {
                    let is_sized_elem =
                        !matches!(&*ptr_ty.elem, Type::Slice(_) | Type::TraitObject(_));
                    if is_sized_elem {
                        mixes.push(quote! {
                            __kw_rt = __kw_rt.rotate_left(#rot)
                                ^ ((#ident as usize as u64).wrapping_mul(#k as u64));
                        });
                    }
                }
                Type::Reference(r) if r.mutability.is_none() => {
                    match &*r.elem {
                        Type::Path(tp)
                            if tp.qself.is_none()
                                && tp.path.segments.last().is_some_and(|s| {
                                    s.ident == "str" && s.arguments.is_empty()
                                }) =>
                        {
                            mixes.push(quote! {
                                __kw_rt = __kw_rt.rotate_left(#rot)
                                    ^ ((#ident.len() as u64).wrapping_mul(#k as u64))
                                    ^ (#ident.as_ptr() as usize as u64);
                            });
                        }
                        Type::Slice(_) => {
                            mixes.push(quote! {
                                __kw_rt = __kw_rt.rotate_left(#rot)
                                    ^ ((#ident.len() as u64).wrapping_mul(#k as u64))
                                    ^ (#ident.as_ptr() as usize as u64);
                            });
                        }
                        Type::Array(_) => {
                            mixes.push(quote! {
                                __kw_rt = __kw_rt.rotate_left(#rot)
                                    ^ ((#ident.len() as u64).wrapping_mul(#k as u64))
                                    ^ (#ident.as_ptr() as usize as u64);
                            });
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }
    quote! { #(#mixes)* }
}

fn expr_contains_forbidden_construct(expr: &Expr) -> bool {
    match expr {
        Expr::Await(_) | Expr::Yield(_) | Expr::TryBlock(_) | Expr::Async(_) => true,
        Expr::Unsafe(e) => block_contains_forbidden_construct(&e.block),
        Expr::Array(e) => e.elems.iter().any(expr_contains_forbidden_construct),
        Expr::Assign(e) => {
            expr_contains_forbidden_construct(&e.left)
                || expr_contains_forbidden_construct(&e.right)
        }
        Expr::Binary(e) => {
            expr_contains_forbidden_construct(&e.left)
                || expr_contains_forbidden_construct(&e.right)
        }
        Expr::Block(e) => block_contains_forbidden_construct(&e.block),
        Expr::Break(e) => e
            .expr
            .as_deref()
            .is_some_and(expr_contains_forbidden_construct),
        Expr::Call(e) => {
            expr_contains_forbidden_construct(&e.func)
                || e.args.iter().any(expr_contains_forbidden_construct)
        }
        Expr::Cast(e) => expr_contains_forbidden_construct(&e.expr),
        Expr::Closure(e) => e.asyncness.is_some() || expr_contains_forbidden_construct(&e.body),
        Expr::Field(e) => expr_contains_forbidden_construct(&e.base),
        Expr::ForLoop(e) => {
            expr_contains_forbidden_construct(&e.expr)
                || block_contains_forbidden_construct(&e.body)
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
        Expr::Return(e) => e
            .expr
            .as_deref()
            .is_some_and(expr_contains_forbidden_construct),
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
        Expr::Const(_)
        | Expr::Continue(_)
        | Expr::Infer(_)
        | Expr::Lit(_)
        | Expr::Macro(_)
        | Expr::Path(_)
        | Expr::Verbatim(_) => false,
        _ => true,
    }
}

fn stmt_contains_forbidden_construct(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Local(l) => l.init.as_ref().is_some_and(|init| {
            expr_contains_forbidden_construct(&init.expr)
                || init
                    .diverge
                    .as_ref()
                    .is_some_and(|(_, d)| expr_contains_forbidden_construct(d))
        }),
        Stmt::Item(_) => false,
        Stmt::Expr(e, _) => expr_contains_forbidden_construct(e),
        Stmt::Macro(_) => false,
    }
}

fn block_contains_forbidden_construct(block: &Block) -> bool {
    block.stmts.iter().any(stmt_contains_forbidden_construct)
}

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
                    | "acquire"
            ) {
                return true;
            }
            expr_looks_like_raii_guard(&mc.receiver)
                || mc.args.iter().any(expr_looks_like_raii_guard)
        }
        Expr::Call(c) => {
            if let Expr::Path(ep) = &*c.func {
                if ep
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "acquire")
                {
                    return true;
                }
            }
            expr_looks_like_raii_guard(&c.func) || c.args.iter().any(expr_looks_like_raii_guard)
        }
        Expr::Try(t) => expr_looks_like_raii_guard(&t.expr),
        Expr::Paren(p) => expr_looks_like_raii_guard(&p.expr),
        Expr::Group(g) => expr_looks_like_raii_guard(&g.expr),
        Expr::Block(b) => b.block.stmts.last().is_some_and(|s| match s {
            Stmt::Expr(e, None) => expr_looks_like_raii_guard(e),
            _ => false,
        }),
        Expr::Unsafe(u) => u.block.stmts.last().is_some_and(|s| match s {
            Stmt::Expr(e, None) => expr_looks_like_raii_guard(e),
            _ => false,
        }),
        _ => false,
    }
}

fn expr_returns_owned_value(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(_) => true,
        Expr::Binary(_) => true,
        Expr::Unary(u) => !matches!(u.op, syn::UnOp::Deref(_)),
        Expr::Cast(c) => is_known_copy_type(&c.ty),
        Expr::Array(a) => a.elems.iter().all(expr_returns_owned_value),
        Expr::Repeat(r) => expr_returns_owned_value(&r.expr),
        Expr::Tuple(t) => t.elems.iter().all(expr_returns_owned_value),
        Expr::Paren(p) => expr_returns_owned_value(&p.expr),
        Expr::Group(g) => expr_returns_owned_value(&g.expr),
        Expr::Try(t) => expr_returns_owned_value(&t.expr),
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
                    | "vec"
                    | "obf_str"
                    | "obf_stack_str"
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
                    | "into_owned"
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
                    | "finalize"
                    | "is_weak"
                    | "is_ok"
                    | "is_err"
                    | "is_some"
                    | "is_none"
                    | "is_null"
                    | "verify_strict"
                    | "sign"
                    | "encrypt"
                    | "decrypt"
                    | "decode"
                    | "encode"
                    | "to_bytes"
                    | "to_hex"
                    | "parse"
                    | "add"
                    | "sub"
            )
        }
        Expr::If(ei) => {
            let then_ok = ei.then_branch.stmts.last().is_some_and(|s| match s {
                Stmt::Expr(e, None) => expr_returns_owned_value(e),
                _ => false,
            });
            let else_ok = ei
                .else_branch
                .as_ref()
                .is_some_and(|(_, eb)| expr_returns_owned_value(eb));
            then_ok && else_ok
        }
        Expr::Block(eb) => eb.block.stmts.last().is_some_and(|s| match s {
            Stmt::Expr(e, None) => expr_returns_owned_value(e),
            _ => false,
        }),
        Expr::Unsafe(eu) => eu.block.stmts.last().is_some_and(|s| match s {
            Stmt::Expr(e, None) => expr_returns_owned_value(e),
            _ => false,
        }),
        Expr::Call(ec) => {
            if let Expr::Path(ep) = &*ec.func {
                let segs: Vec<String> = ep
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                let last = segs.last().map(String::as_str).unwrap_or("");
                if matches!(
                    last,
                    "from_le_bytes"
                        | "from_be_bytes"
                        | "from_ne_bytes"
                        | "from_utf8"
                        | "read_unaligned"
                        | "read_volatile"
                        | "new_keyed"
                        | "new_derive_key"
                        | "from_bytes"
                        | "from_slice"
                        | "hash"
                        | "encode"
                        | "decode"
                        | "to_vec"
                        | "derive_vault_key"
                        | "derive_vault_key_v2"
                        | "open_vault_blob"
                        | "seal_vault_blob"
                ) {
                    return true;
                }
                if segs.len() >= 2 {
                    let parent = segs[segs.len() - 2].as_str();
                    if matches!(
                        parent,
                        "String"
                            | "Vec"
                            | "Zeroizing"
                            | "Hasher"
                            | "Sha256"
                            | "VerifyingKey"
                            | "SigningKey"
                            | "Signature"
                            | "ChaCha20Poly1305"
                            | "PathBuf"
                            | "HashSet"
                            | "HashMap"
                            | "Wrapping"
                    ) && matches!(last, "new" | "from" | "with_capacity" | "generate")
                    {
                        return true;
                    }
                }
            }
            false
        }
        _ => false,
    }
}

fn expr_might_borrow_from(expr: &Expr, targets: &HashSet<String>) -> bool {
    if targets.is_empty() {
        return false;
    }
    match expr {
        Expr::Reference(r) => {
            let mut ids = HashSet::new();
            collect_expr_free_idents(&r.expr, &mut ids);
            ids.iter().any(|id| targets.contains(id))
        }
        Expr::MethodCall(mc) => {
            let mut rec_ids = HashSet::new();
            collect_expr_free_idents(&mc.receiver, &mut rec_ids);
            if rec_ids.iter().any(|id| targets.contains(id)) {
                let m = mc.method.to_string();
                let definitely_owned = matches!(
                    m.as_str(),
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
                        | "rotate_left"
                        | "rotate_right"
                        | "to_le_bytes"
                        | "to_be_bytes"
                        | "to_ne_bytes"
                        | "len"
                        | "is_empty"
                        | "to_string"
                        | "to_owned"
                        | "to_vec"
                        | "into_bytes"
                        | "into_owned"
                        | "finalize"
                        | "is_ok"
                        | "is_err"
                        | "is_some"
                        | "is_none"
                        | "is_null"
                        | "is_weak"
                        | "to_bytes"
                        | "to_hex"
                        | "parse"
                );
                if !definitely_owned {
                    return true;
                }
            }
            mc.args.iter().any(|a| expr_might_borrow_from(a, targets))
        }
        Expr::Macro(em) => {
            let name = em
                .mac
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default();
            if matches!(
                name.as_str(),
                "format"
                    | "vec"
                    | "obf_str"
                    | "obf_stack_str"
                    | "obf_bytes"
                    | "obf_wstr"
                    | "obf_cstr"
                    | "obf_u32"
                    | "obf_u64"
                    | "mod_hash"
                    | "api_hash"
            ) {
                return false;
            }
            let mut ids = HashSet::new();
            collect_macro_tokens_idents(em.mac.tokens.clone(), &mut ids);
            ids.iter().any(|id| targets.contains(id))
        }
        Expr::Closure(c) => {
            let mut ids = HashSet::new();
            collect_expr_free_idents(&c.body, &mut ids);
            let mut bound = HashSet::new();
            for p in &c.inputs {
                collect_pat_bound_idents(p, &mut bound);
            }
            ids.iter()
                .any(|id| !bound.contains(id) && targets.contains(id))
        }
        Expr::Array(e) => e.elems.iter().any(|x| expr_might_borrow_from(x, targets)),
        Expr::Call(e) => {
            expr_might_borrow_from(&e.func, targets)
                || e.args.iter().any(|x| expr_might_borrow_from(x, targets))
        }
        Expr::Cast(e) => expr_might_borrow_from(&e.expr, targets),
        Expr::Field(e) => expr_might_borrow_from(&e.base, targets),
        Expr::Group(e) => expr_might_borrow_from(&e.expr, targets),
        Expr::Paren(e) => expr_might_borrow_from(&e.expr, targets),
        Expr::Index(e) => {
            expr_might_borrow_from(&e.expr, targets) || expr_might_borrow_from(&e.index, targets)
        }
        Expr::If(e) => {
            expr_might_borrow_from(&e.cond, targets)
                || e.then_branch
                    .stmts
                    .iter()
                    .any(|s| stmt_might_borrow_from(s, targets))
                || e.else_branch
                    .as_ref()
                    .is_some_and(|(_, eb)| expr_might_borrow_from(eb, targets))
        }
        Expr::Block(e) => e
            .block
            .stmts
            .iter()
            .any(|s| stmt_might_borrow_from(s, targets)),
        Expr::Unsafe(e) => e
            .block
            .stmts
            .iter()
            .any(|s| stmt_might_borrow_from(s, targets)),
        Expr::Match(e) => {
            expr_might_borrow_from(&e.expr, targets)
                || e.arms
                    .iter()
                    .any(|a| expr_might_borrow_from(&a.body, targets))
        }
        Expr::Range(e) => {
            e.start
                .as_deref()
                .is_some_and(|x| expr_might_borrow_from(x, targets))
                || e.end
                    .as_deref()
                    .is_some_and(|x| expr_might_borrow_from(x, targets))
        }
        Expr::Repeat(e) => expr_might_borrow_from(&e.expr, targets),
        Expr::Struct(e) => {
            e.fields
                .iter()
                .any(|f| expr_might_borrow_from(&f.expr, targets))
                || e.rest
                    .as_deref()
                    .is_some_and(|r| expr_might_borrow_from(r, targets))
        }
        Expr::Try(e) => expr_might_borrow_from(&e.expr, targets),
        Expr::Tuple(e) => e.elems.iter().any(|x| expr_might_borrow_from(x, targets)),
        Expr::Unary(e) => expr_might_borrow_from(&e.expr, targets),
        Expr::Binary(e) => {
            expr_might_borrow_from(&e.left, targets) || expr_might_borrow_from(&e.right, targets)
        }
        _ => false,
    }
}

fn stmt_might_borrow_from(stmt: &Stmt, targets: &HashSet<String>) -> bool {
    match stmt {
        Stmt::Local(l) => l
            .init
            .as_ref()
            .is_some_and(|i| expr_might_borrow_from(&i.expr, targets)),
        Stmt::Expr(e, _) => expr_might_borrow_from(e, targets),
        Stmt::Macro(m) => {
            let mut ids = HashSet::new();
            collect_macro_tokens_idents(m.mac.tokens.clone(), &mut ids);
            ids.iter().any(|id| targets.contains(id))
        }
        Stmt::Item(_) => false,
    }
}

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
        Expr::Unsafe(e) => collect_block_free_idents(&e.block, out),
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
            collect_cond_let_bound(&e.cond, &mut bound);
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
            let mut bound = HashSet::new();
            collect_cond_let_bound(&e.cond, &mut bound);
            let mut body_ids = HashSet::new();
            collect_block_free_idents(&e.body, &mut body_ids);
            for id in body_ids {
                if !bound.contains(&id) {
                    out.insert(id);
                }
            }
        }
        Expr::Const(_) | Expr::Continue(_) | Expr::Infer(_) | Expr::Lit(_) | Expr::Verbatim(_) => {}
        other => {
            collect_macro_tokens_idents(other.to_token_stream(), out);
        }
    }
}

fn collect_cond_let_bound(expr: &Expr, out: &mut HashSet<String>) {
    match expr {
        Expr::Let(el) => collect_pat_bound_idents(&el.pat, out),
        Expr::Binary(b) => {
            collect_cond_let_bound(&b.left, out);
            collect_cond_let_bound(&b.right, out);
        }
        Expr::Paren(p) => collect_cond_let_bound(&p.expr, out),
        Expr::Group(g) => collect_cond_let_bound(&g.expr, out),
        _ => {}
    }
}

fn expr_contains_let_chain(expr: &Expr) -> bool {
    match expr {
        Expr::Let(_) => true,
        Expr::Binary(b) => expr_contains_let_chain(&b.left) || expr_contains_let_chain(&b.right),
        Expr::Paren(p) => expr_contains_let_chain(&p.expr),
        Expr::Group(g) => expr_contains_let_chain(&g.expr),
        _ => false,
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
    let mut local_bound = HashSet::new();
    for stmt in &block.stmts {
        let mut stmt_ids = HashSet::new();
        collect_stmt_free_idents(stmt, &mut stmt_ids);
        for id in stmt_ids {
            if !local_bound.contains(&id) {
                out.insert(id);
            }
        }
        if let Stmt::Local(l) = stmt {
            collect_pat_bound_idents(&l.pat, &mut local_bound);
        }
    }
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

fn item_name(item: &Item) -> Option<String> {
    match item {
        Item::Const(i) => Some(i.ident.to_string()),
        Item::Enum(i) => Some(i.ident.to_string()),
        Item::Fn(i) => Some(i.sig.ident.to_string()),
        Item::Mod(i) => Some(i.ident.to_string()),
        Item::Static(i) => Some(i.ident.to_string()),
        Item::Struct(i) => Some(i.ident.to_string()),
        Item::Trait(i) => Some(i.ident.to_string()),
        Item::TraitAlias(i) => Some(i.ident.to_string()),
        Item::Type(i) => Some(i.ident.to_string()),
        Item::Union(i) => Some(i.ident.to_string()),
        _ => None,
    }
}

fn expr_targets_loop_control_inner(
    expr: &Expr,
    target_label: Option<&str>,
    inside_inner_loop: bool,
) -> bool {
    match expr {
        Expr::Break(eb) => {
            if let Some(ref lbl) = eb.label {
                target_label.is_some_and(|t| lbl.ident == t)
            } else {
                !inside_inner_loop
            }
        }
        Expr::Continue(ec) => {
            if let Some(ref lbl) = ec.label {
                target_label.is_some_and(|t| lbl.ident == t)
            } else {
                !inside_inner_loop
            }
        }
        Expr::Loop(el) => block_targets_loop_control_inner(&el.body, target_label, true),
        Expr::While(ew) => {
            expr_targets_loop_control_inner(&ew.cond, target_label, inside_inner_loop)
                || block_targets_loop_control_inner(&ew.body, target_label, true)
        }
        Expr::ForLoop(ef) => {
            expr_targets_loop_control_inner(&ef.expr, target_label, inside_inner_loop)
                || block_targets_loop_control_inner(&ef.body, target_label, true)
        }
        Expr::If(ei) => {
            expr_targets_loop_control_inner(&ei.cond, target_label, inside_inner_loop)
                || block_targets_loop_control_inner(
                    &ei.then_branch,
                    target_label,
                    inside_inner_loop,
                )
                || ei.else_branch.as_ref().is_some_and(|(_, eb)| {
                    expr_targets_loop_control_inner(eb, target_label, inside_inner_loop)
                })
        }
        Expr::Block(eb) => {
            block_targets_loop_control_inner(&eb.block, target_label, inside_inner_loop)
        }
        Expr::Unsafe(eu) => {
            block_targets_loop_control_inner(&eu.block, target_label, inside_inner_loop)
        }
        Expr::Match(em) => {
            expr_targets_loop_control_inner(&em.expr, target_label, inside_inner_loop)
                || em.arms.iter().any(|a| {
                    a.guard.as_ref().is_some_and(|(_, g)| {
                        expr_targets_loop_control_inner(g, target_label, inside_inner_loop)
                    }) || expr_targets_loop_control_inner(&a.body, target_label, inside_inner_loop)
                })
        }
        Expr::Assign(e) => {
            expr_targets_loop_control_inner(&e.left, target_label, inside_inner_loop)
                || expr_targets_loop_control_inner(&e.right, target_label, inside_inner_loop)
        }
        Expr::Binary(e) => {
            expr_targets_loop_control_inner(&e.left, target_label, inside_inner_loop)
                || expr_targets_loop_control_inner(&e.right, target_label, inside_inner_loop)
        }
        Expr::Call(e) => {
            expr_targets_loop_control_inner(&e.func, target_label, inside_inner_loop)
                || e.args
                    .iter()
                    .any(|a| expr_targets_loop_control_inner(a, target_label, inside_inner_loop))
        }
        Expr::MethodCall(e) => {
            expr_targets_loop_control_inner(&e.receiver, target_label, inside_inner_loop)
                || e.args
                    .iter()
                    .any(|a| expr_targets_loop_control_inner(a, target_label, inside_inner_loop))
        }
        Expr::Cast(e) => expr_targets_loop_control_inner(&e.expr, target_label, inside_inner_loop),
        Expr::Paren(e) => expr_targets_loop_control_inner(&e.expr, target_label, inside_inner_loop),
        Expr::Group(e) => expr_targets_loop_control_inner(&e.expr, target_label, inside_inner_loop),
        Expr::Try(e) => expr_targets_loop_control_inner(&e.expr, target_label, inside_inner_loop),
        Expr::Unary(e) => expr_targets_loop_control_inner(&e.expr, target_label, inside_inner_loop),
        Expr::Reference(e) => {
            expr_targets_loop_control_inner(&e.expr, target_label, inside_inner_loop)
        }
        Expr::Closure(_) => false,
        _ => false,
    }
}

fn block_targets_loop_control_inner(
    block: &Block,
    target_label: Option<&str>,
    inside_inner_loop: bool,
) -> bool {
    block.stmts.iter().any(|s| match s {
        Stmt::Local(l) => l.init.as_ref().is_some_and(|i| {
            expr_targets_loop_control_inner(&i.expr, target_label, inside_inner_loop)
                || i.diverge.as_ref().is_some_and(|(_, d)| {
                    expr_targets_loop_control_inner(d, target_label, inside_inner_loop)
                })
        }),
        Stmt::Expr(e, _) => expr_targets_loop_control_inner(e, target_label, inside_inner_loop),
        _ => false,
    })
}

fn block_has_unrewritable_loop_control(block: &Block, label: &Option<Label>) -> bool {
    let target_label = label.as_ref().map(|l| l.name.ident.to_string());
    let t = target_label.as_deref();
    for stmt in &block.stmts {
        match stmt {
            Stmt::Expr(Expr::Break(eb), _) => {
                if eb.expr.is_some() {
                    return true;
                }
                if let Some(ref l) = eb.label {
                    if t != Some(l.ident.to_string().as_str()) {
                        return true;
                    }
                }
            }
            Stmt::Expr(Expr::Continue(ec), _) => {
                if let Some(ref l) = ec.label {
                    if t != Some(l.ident.to_string().as_str()) {
                        return true;
                    }
                }
            }
            Stmt::Expr(Expr::If(ei), _)
                if ei.attrs.is_empty() && !expr_contains_let_chain(&ei.cond) =>
            {
                if expr_targets_loop_control_inner(&ei.cond, t, false) {
                    return true;
                }
                if block_has_unrewritable_loop_control(&ei.then_branch, label) {
                    return true;
                }
                if let Some((_, eb)) = &ei.else_branch {
                    match &**eb {
                        Expr::Block(b) if b.attrs.is_empty() => {
                            if block_has_unrewritable_loop_control(&b.block, label) {
                                return true;
                            }
                        }
                        Expr::If(nested) => {
                            let wrapped = Block {
                                brace_token: Default::default(),
                                stmts: vec![Stmt::Expr(Expr::If(nested.clone()), None)],
                            };
                            if block_has_unrewritable_loop_control(&wrapped, label) {
                                return true;
                            }
                        }
                        other => {
                            if expr_targets_loop_control_inner(other, t, false) {
                                return true;
                            }
                        }
                    }
                }
            }
            Stmt::Expr(e, _) => {
                if expr_targets_loop_control_inner(e, t, false) {
                    return true;
                }
            }
            Stmt::Local(l) => {
                if let Some(init) = &l.init {
                    if expr_targets_loop_control_inner(&init.expr, t, false)
                        || init
                            .diverge
                            .as_ref()
                            .is_some_and(|(_, d)| expr_targets_loop_control_inner(d, t, false))
                    {
                        return true;
                    }
                }
            }
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    false
}

fn stmt_mentions_break_or_continue(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Expr(e, _) => expr_targets_loop_control_inner(e, None, false),
        Stmt::Local(l) => l.init.as_ref().is_some_and(|i| {
            expr_targets_loop_control_inner(&i.expr, None, false)
                || i.diverge
                    .as_ref()
                    .is_some_and(|(_, d)| expr_targets_loop_control_inner(d, None, false))
        }),
        _ => false,
    }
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
            Some((
                Some((pi.ident.clone(), pi.mutability.is_some(), None)),
                &init.expr,
            ))
        }
        Pat::Type(pt) => {
            if let Pat::Ident(pi) = &*pt.pat {
                if pi.by_ref.is_none() && pi.subpat.is_none() {
                    let name = pi.ident.to_string();
                    if name == "_" || name.starts_with("__kw_") {
                        return None;
                    }
                    return Some((
                        Some((
                            pi.ident.clone(),
                            pi.mutability.is_some(),
                            Some((*pt.ty).clone()),
                        )),
                        &init.expr,
                    ));
                }
            }
            None
        }
        _ => None,
    }
}

struct HoistedVar {
    ident: Ident,
    slot_ident: Ident,
    is_mut: bool,
    is_param: bool,
    is_used_in_cfg: bool,
    is_defined_in_cfg: bool,
}

#[derive(Clone, Copy)]
struct LoopTargets {
    continue_node: usize,
    break_node: usize,
}

enum CfgAction {
    HoistedLocal {
        var_idx: usize,
        ty: Option<Type>,
        init_expr: Expr,
        needs_unsafe: bool,
    },
    WildLocal {
        init_expr: Expr,
        needs_unsafe: bool,
    },
    RawStmt {
        stmt: Stmt,
        needs_unsafe: bool,
    },
    FusedGroup {
        stmts: Vec<(Stmt, bool)>,
        exported_vars: Vec<usize>,
    },
    ReturnExpr {
        prefix_stmts: Vec<(Stmt, bool)>,
        tail_expr: Expr,
        tail_needs_unsafe: bool,
    },
    ReturnBlock {
        stmts: Vec<(Stmt, bool)>,
    },
    BranchCond {
        cond: Expr,
        needs_unsafe: bool,
    },
    Nop,
}

#[derive(Clone, Copy)]
enum CfgTerm {
    Goto(usize),
    Branch { then_node: usize, else_node: usize },
    ReturnVal,
    ReturnUnit,
    Diverge,
}

struct CfgNode {
    action: CfgAction,
    term: CfgTerm,
    used_vars: Vec<usize>,
    def_vars: Vec<usize>,
}

struct CfgPlan {
    hoisted_items: Vec<Stmt>,
    vars: Vec<HoistedVar>,
    nodes: Vec<CfgNode>,
    entry_node: usize,
    has_normal_return: bool,
}

struct CfgBuilder {
    hoisted_items: Vec<Stmt>,
    hoisted_item_names: HashSet<String>,
    vars: Vec<HoistedVar>,
    nodes: Vec<CfgNode>,
    is_unit_ret: bool,
    fn_is_unsafe: bool,
}

impl CfgBuilder {
    fn alloc_var(&mut self, ident: Ident, is_mut: bool, is_param: bool) -> usize {
        let idx = self.vars.len();
        let prefix = if is_param { "__kw_arg" } else { "__kw_slot" };
        let slot_ident = format_ident!("{}_{}_{}", prefix, idx, ident, span = Span::mixed_site());
        self.vars.push(HoistedVar {
            ident,
            slot_ident,
            is_mut,
            is_param,
            is_used_in_cfg: false,
            is_defined_in_cfg: is_param,
        });
        idx
    }

    fn alloc_placeholder_node(&mut self) -> usize {
        let idx = self.nodes.len();
        self.nodes.push(CfgNode {
            action: CfgAction::Nop,
            term: CfgTerm::Diverge,
            used_vars: Vec::new(),
            def_vars: Vec::new(),
        });
        idx
    }

    fn flatten_unsafe_stmts(
        &mut self,
        raw_stmts: &[Stmt],
        parent_unsafe: bool,
        allow_item_hoist: bool,
    ) -> Vec<(Stmt, bool)> {
        let mut out = Vec::with_capacity(raw_stmts.len());
        let total = raw_stmts.len();
        for (idx, stmt) in raw_stmts.iter().enumerate() {
            let is_last = idx + 1 == total;
            if let Stmt::Item(item) = stmt {
                if allow_item_hoist {
                    let can_hoist = match item_name(item) {
                        Some(n) => self.hoisted_item_names.insert(n),
                        None => true,
                    };
                    if can_hoist {
                        self.hoisted_items.push(stmt.clone());
                        continue;
                    }
                }
                out.push((stmt.clone(), parent_unsafe));
                continue;
            }

            if let Stmt::Expr(Expr::Unsafe(eu), semi) = stmt {
                if eu.attrs.is_empty() && eu.block.stmts.len() >= 2 {
                    let has_conflicting_item = eu.block.stmts.iter().any(|s| {
                        if let Stmt::Item(it) = s {
                            item_name(it).is_some_and(|n| self.hoisted_item_names.contains(&n))
                        } else {
                            false
                        }
                    });
                    let has_non_hoistable_item = eu
                        .block
                        .stmts
                        .iter()
                        .any(|s| matches!(s, Stmt::Item(_)) && !allow_item_hoist);
                    let has_tail_expr = matches!(eu.block.stmts.last(), Some(Stmt::Expr(_, None)));
                    let can_unwrap = !has_conflicting_item
                        && !has_non_hoistable_item
                        && (is_last || !has_tail_expr || semi.is_some());
                    if can_unwrap {
                        let inner_len = eu.block.stmts.len();
                        for (j, inner_stmt) in eu.block.stmts.iter().enumerate() {
                            if let Stmt::Item(it) = inner_stmt {
                                if let Some(n) = item_name(it) {
                                    self.hoisted_item_names.insert(n);
                                }
                                self.hoisted_items.push(inner_stmt.clone());
                                continue;
                            }
                            let is_inner_last = j + 1 == inner_len;
                            if is_inner_last && semi.is_some() {
                                if let Stmt::Expr(e, None) = inner_stmt {
                                    out.push((Stmt::Expr(e.clone(), *semi), !self.fn_is_unsafe));
                                    continue;
                                }
                            }
                            out.push((inner_stmt.clone(), !self.fn_is_unsafe));
                        }
                        continue;
                    }
                }
            }

            out.push((stmt.clone(), parent_unsafe));
        }
        out
    }

    fn lower_stmt_list(
        &mut self,
        stmts: &[(Stmt, bool)],
        outer_scope: &HashMap<String, usize>,
        is_tail_position: bool,
        fallthrough_node: Option<usize>,
        loop_ctx: Option<LoopTargets>,
    ) -> Option<usize> {
        let n = stmts.len();
        if n == 0 {
            if is_tail_position && self.is_unit_ret {
                let id = self.alloc_placeholder_node();
                self.nodes[id] = CfgNode {
                    action: CfgAction::Nop,
                    term: CfgTerm::ReturnUnit,
                    used_vars: Vec::new(),
                    def_vars: Vec::new(),
                };
                return Some(id);
            }
            return fallthrough_node;
        }

        let mut stmt_free: Vec<HashSet<String>> = Vec::with_capacity(n);
        let mut has_attrs: Vec<bool> = Vec::with_capacity(n);
        for (s, _) in stmts {
            let mut ids = HashSet::new();
            collect_stmt_free_idents(s, &mut ids);
            stmt_free.push(ids);
            let a = match s {
                Stmt::Local(l) => !l.attrs.is_empty(),
                Stmt::Expr(e, _) => expr_has_attrs(e),
                Stmt::Macro(m) => !m.attrs.is_empty(),
                Stmt::Item(_) => false,
            };
            has_attrs.push(a);
        }

        enum DeclKind {
            None,
            Wild,
            HoistCandidate {
                ident: Ident,
                is_mut: bool,
                ty: Box<Option<Type>>,
                init_expr: Box<Expr>,
            },
            GroupLocal {
                names: Vec<String>,
            },
        }

        let mut decls: Vec<DeclKind> = Vec::with_capacity(n);
        let mut cur_local_names: HashSet<String> = HashSet::new();
        let mut active_hoisted_names: HashSet<String> = outer_scope.keys().cloned().collect();

        for (i, (stmt, _)) in stmts.iter().enumerate() {
            match stmt {
                Stmt::Local(local) => {
                    if let Some((binding_opt, init_expr)) = extract_simple_local(local) {
                        if let Some((ident, is_mut, ty_opt)) = binding_opt {
                            let name = ident.to_string();
                            let raii = expr_looks_like_raii_guard(init_expr);
                            let mut borrow_targets = active_hoisted_names.clone();
                            borrow_targets.extend(cur_local_names.iter().cloned());
                            let touches_targets =
                                stmt_free[i].iter().any(|id| borrow_targets.contains(id));

                            let ty_owned = ty_opt
                                .as_ref()
                                .is_some_and(is_known_owned_non_borrowing_type);
                            let ty_has_ref =
                                ty_opt.as_ref().is_some_and(type_contains_ref_or_impl_trait);

                            let can_hoist = !raii
                                && !(ty_has_ref && touches_targets)
                                && (!touches_targets
                                    || ty_owned
                                    || expr_returns_owned_value(init_expr)
                                    || !expr_might_borrow_from(init_expr, &borrow_targets));

                            if can_hoist {
                                active_hoisted_names.insert(name);
                                decls.push(DeclKind::HoistCandidate {
                                    ident,
                                    is_mut,
                                    ty: Box::new(ty_opt),
                                    init_expr: Box::new(init_expr.clone()),
                                });
                            } else {
                                cur_local_names.insert(name.clone());
                                decls.push(DeclKind::GroupLocal { names: vec![name] });
                            }
                        } else {
                            decls.push(DeclKind::Wild);
                        }
                    } else {
                        let mut bound = HashSet::new();
                        collect_pat_bound_idents(&local.pat, &mut bound);
                        let names: Vec<String> = bound.into_iter().collect();
                        for nm in &names {
                            cur_local_names.insert(nm.clone());
                        }
                        decls.push(DeclKind::GroupLocal { names });
                    }
                }
                Stmt::Item(_) => {
                    decls.push(DeclKind::GroupLocal { names: Vec::new() });
                }
                _ => decls.push(DeclKind::None),
            }
        }

        let mut is_group_local: Vec<bool> = decls
            .iter()
            .map(|d| matches!(d, DeclKind::GroupLocal { .. }))
            .collect();

        loop {
            let mut changed = false;

            let mut local_set: HashSet<String> = HashSet::new();
            for (i, d) in decls.iter().enumerate() {
                if is_group_local[i] {
                    match d {
                        DeclKind::GroupLocal { names } => {
                            for nm in names {
                                local_set.insert(nm.clone());
                            }
                        }
                        DeclKind::HoistCandidate { ident, .. } => {
                            local_set.insert(ident.to_string());
                        }
                        _ => {}
                    }
                }
            }

            let mut intervals: Vec<(usize, usize)> = Vec::new();
            for (i, d) in decls.iter().enumerate() {
                if !is_group_local[i] {
                    continue;
                }
                let names: Vec<String> = match d {
                    DeclKind::GroupLocal { names } => names.clone(),
                    DeclKind::HoistCandidate { ident, .. } => vec![ident.to_string()],
                    _ => Vec::new(),
                };
                let mut end = i;
                for nm in &names {
                    for j in (i + 1)..n {
                        if stmt_free[j].contains(nm) {
                            end = end.max(j);
                        }
                        let shadowed = !has_attrs[j]
                            && match &decls[j] {
                                DeclKind::HoistCandidate { ident, .. } => ident == nm,
                                DeclKind::GroupLocal { names: ns } => ns.iter().any(|x| x == nm),
                                _ => false,
                            };
                        if shadowed {
                            break;
                        }
                    }
                }
                intervals.push((i, end));
            }

            for (i, (stmt, _)) in stmts.iter().enumerate() {
                if let Stmt::Expr(Expr::Assign(ea), _) = stmt {
                    if let Expr::Path(ep) = &*ea.left {
                        if ep.qself.is_none()
                            && ep.path.leading_colon.is_none()
                            && ep.path.segments.len() == 1
                        {
                            let lhs_name = ep.path.segments[0].ident.to_string();
                            let mut rhs_targets = active_hoisted_names.clone();
                            rhs_targets.extend(local_set.iter().cloned());
                            rhs_targets.remove(&lhs_name);
                            if expr_might_borrow_from(&ea.right, &rhs_targets) {
                                for k in (0..i).rev() {
                                    if let DeclKind::HoistCandidate { ident, .. } = &decls[k] {
                                        if ident == &lhs_name && !is_group_local[k] {
                                            is_group_local[k] = true;
                                            changed = true;
                                            break;
                                        }
                                    }
                                }
                                let mut rhs_ids = HashSet::new();
                                collect_expr_free_idents(&ea.right, &mut rhs_ids);
                                for rid in rhs_ids {
                                    for k in (0..i).rev() {
                                        if let DeclKind::HoistCandidate { ident, .. } = &decls[k] {
                                            if ident == &rid && !is_group_local[k] {
                                                is_group_local[k] = true;
                                                changed = true;
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            intervals.sort_by_key(|&(s, _)| s);
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for (s, e) in intervals {
                if let Some(last) = merged.last_mut() {
                    if s <= last.1 {
                        last.1 = last.1.max(e);
                        continue;
                    }
                }
                merged.push((s, e));
            }

            for &(gs, ge) in &merged {
                let mut internal_names = HashSet::new();
                for j in gs..=ge {
                    match &decls[j] {
                        DeclKind::GroupLocal { names } => {
                            for nm in names {
                                internal_names.insert(nm.clone());
                            }
                        }
                        DeclKind::HoistCandidate { ident, .. } if is_group_local[j] => {
                            internal_names.insert(ident.to_string());
                        }
                        _ => {}
                    }
                }
                for j in gs..=ge {
                    if !is_group_local[j] {
                        if let DeclKind::HoistCandidate {
                            ident,
                            ty,
                            init_expr,
                            ..
                        } = &decls[j]
                        {
                            let ty_owned = ty
                                .as_ref()
                                .as_ref()
                                .is_some_and(is_known_owned_non_borrowing_type);
                            let borrows_internal = !ty_owned
                                && !expr_returns_owned_value(init_expr)
                                && expr_might_borrow_from(init_expr, &internal_names);
                            let used_after_group =
                                ((ge + 1)..n).any(|k| stmt_free[k].contains(&ident.to_string()));
                            if borrows_internal || !used_after_group {
                                is_group_local[j] = true;
                                changed = true;
                            }
                        }
                    }
                }
            }

            if !changed {
                break;
            }
        }

        let mut intervals: Vec<(usize, usize)> = Vec::new();
        for (i, d) in decls.iter().enumerate() {
            if !is_group_local[i] {
                continue;
            }
            let names: Vec<String> = match d {
                DeclKind::GroupLocal { names } => names.clone(),
                DeclKind::HoistCandidate { ident, .. } => vec![ident.to_string()],
                _ => Vec::new(),
            };
            let mut end = i;
            for nm in &names {
                for j in (i + 1)..n {
                    if stmt_free[j].contains(nm) {
                        end = end.max(j);
                    }
                    let shadowed = !has_attrs[j]
                        && match &decls[j] {
                            DeclKind::HoistCandidate { ident, .. } => ident == nm,
                            DeclKind::GroupLocal { names: ns } => ns.iter().any(|x| x == nm),
                            _ => false,
                        };
                    if shadowed {
                        break;
                    }
                }
            }
            intervals.push((i, end));
        }
        if is_tail_position && n >= 2 {
            let mut tail_cfg_start = n;
            while tail_cfg_start > 0 {
                let idx = tail_cfg_start - 1;
                if matches!(stmts[idx].0, Stmt::Expr(_, None)) && has_attrs[idx] {
                    tail_cfg_start = idx;
                } else {
                    break;
                }
            }
            if n - tail_cfg_start >= 2 {
                intervals.push((tail_cfg_start, n - 1));
            }
        }
        intervals.sort_by_key(|&(s, _)| s);
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (s, e) in intervals {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        let mut chunks: Vec<(usize, usize, bool)> = Vec::new();
        let mut cursor = 0usize;
        for (gs, ge) in merged {
            while cursor < gs {
                chunks.push((cursor, cursor, false));
                cursor += 1;
            }
            chunks.push((gs, ge, true));
            cursor = ge + 1;
        }
        while cursor < n {
            chunks.push((cursor, cursor, false));
            cursor += 1;
        }

        let mut chunk_scopes: Vec<HashMap<String, usize>> = Vec::with_capacity(chunks.len() + 1);
        let mut cur_scope = outer_scope.clone();
        let mut chunk_exports: Vec<Vec<(usize, String)>> = Vec::with_capacity(chunks.len());
        let mut single_decl_var: HashMap<usize, usize> = HashMap::new();

        for &(cs, ce, is_group) in &chunks {
            chunk_scopes.push(cur_scope.clone());
            let mut exports = Vec::new();
            if is_group {
                let mut internal_bound = HashSet::new();
                for j in cs..=ce {
                    if !is_group_local[j] {
                        if let DeclKind::HoistCandidate { ident, is_mut, .. } = &decls[j] {
                            let name = ident.to_string();
                            let used_later = ((ce + 1)..n).any(|k| stmt_free[k].contains(&name));
                            if used_later {
                                let vid = self.alloc_var(ident.clone(), *is_mut, false);
                                exports.push((vid, name.clone()));
                                cur_scope.insert(name, vid);
                                continue;
                            }
                        }
                    }
                    if let Stmt::Local(l) = &stmts[j].0 {
                        collect_pat_bound_idents(&l.pat, &mut internal_bound);
                    }
                }
            } else if !is_group_local[cs] {
                if let DeclKind::HoistCandidate { ident, is_mut, .. } = &decls[cs] {
                    let name = ident.to_string();
                    let used_later = ((cs + 1)..n).any(|k| stmt_free[k].contains(&name));
                    if used_later {
                        let vid = self.alloc_var(ident.clone(), *is_mut, false);
                        single_decl_var.insert(cs, vid);
                        cur_scope.insert(name, vid);
                    }
                }
            }
            chunk_exports.push(exports);
        }
        chunk_scopes.push(cur_scope);

        let mut chunk_entries: Vec<usize> = Vec::with_capacity(chunks.len());
        for _ in 0..chunks.len() {
            chunk_entries.push(self.alloc_placeholder_node());
        }

        for cidx in 0..chunks.len() {
            let (cs, ce, is_group) = chunks[cidx];
            let is_last_chunk = cidx + 1 == chunks.len();
            let scope = &chunk_scopes[cidx];
            let this_id = chunk_entries[cidx];
            let next_target = if !is_last_chunk {
                Some(chunk_entries[cidx + 1])
            } else {
                fallthrough_node
            };

            if !is_group {
                let (ref stmt, needs_unsafe) = stmts[cs];
                self.lower_single_stmt_into(
                    this_id,
                    stmt,
                    needs_unsafe,
                    &stmt_free[cs],
                    single_decl_var.get(&cs).copied(),
                    scope,
                    is_tail_position && is_last_chunk,
                    next_target,
                    loop_ctx,
                );
            } else {
                let exports = &chunk_exports[cidx];
                let mut free_before: HashSet<String> = HashSet::new();
                let mut bound_so_far: HashSet<String> = HashSet::new();
                for j in cs..=ce {
                    for id in &stmt_free[j] {
                        if !bound_so_far.contains(id) {
                            free_before.insert(id.clone());
                        }
                    }
                    if let Stmt::Local(l) = &stmts[j].0 {
                        collect_pat_bound_idents(&l.pat, &mut bound_so_far);
                    }
                }
                let mut used_vars = Vec::new();
                for (name, &vid) in scope {
                    if free_before.contains(name) {
                        used_vars.push(vid);
                        self.vars[vid].is_used_in_cfg = true;
                    }
                }
                used_vars.sort_unstable();
                used_vars.dedup();

                let mut def_vars = Vec::new();
                for &(vid, _) in exports {
                    def_vars.push(vid);
                    self.vars[vid].is_defined_in_cfg = true;
                }

                let group_stmts: Vec<(Stmt, bool)> = stmts[cs..=ce].to_vec();

                let is_tail_group = is_tail_position && is_last_chunk;
                if is_tail_group {
                    if let Some((Stmt::Expr(tail_expr, None), tail_u)) = group_stmts.last() {
                        let has_multi_cfg_tails = group_stmts.len() >= 2
                            && group_stmts.iter().rev().take(2).all(
                                |(s, _)| matches!(s, Stmt::Expr(e, None) if expr_has_attrs(e)),
                            );
                        if has_multi_cfg_tails {
                            self.nodes[this_id] = CfgNode {
                                action: CfgAction::ReturnBlock { stmts: group_stmts },
                                term: CfgTerm::ReturnVal,
                                used_vars,
                                def_vars: Vec::new(),
                            };
                        } else {
                            let prefix_stmts = group_stmts[..group_stmts.len() - 1].to_vec();
                            let term = if matches!(tail_expr, Expr::Return(_)) {
                                CfgTerm::Diverge
                            } else {
                                CfgTerm::ReturnVal
                            };
                            self.nodes[this_id] = CfgNode {
                                action: CfgAction::ReturnExpr {
                                    prefix_stmts,
                                    tail_expr: tail_expr.clone(),
                                    tail_needs_unsafe: *tail_u,
                                },
                                term,
                                used_vars,
                                def_vars: Vec::new(),
                            };
                        }
                    } else {
                        let term = if self.is_unit_ret {
                            CfgTerm::ReturnUnit
                        } else {
                            CfgTerm::Diverge
                        };
                        self.nodes[this_id] = CfgNode {
                            action: CfgAction::FusedGroup {
                                stmts: group_stmts,
                                exported_vars: Vec::new(),
                            },
                            term,
                            used_vars,
                            def_vars: Vec::new(),
                        };
                    }
                } else {
                    let term = match next_target {
                        Some(nxt) => CfgTerm::Goto(nxt),
                        None if self.is_unit_ret => CfgTerm::ReturnUnit,
                        None => CfgTerm::Diverge,
                    };
                    self.nodes[this_id] = CfgNode {
                        action: CfgAction::FusedGroup {
                            stmts: group_stmts,
                            exported_vars: def_vars.clone(),
                        },
                        term,
                        used_vars,
                        def_vars,
                    };
                }
            }
        }

        chunk_entries.first().copied()
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_single_stmt_into(
        &mut self,
        id: usize,
        stmt: &Stmt,
        needs_unsafe: bool,
        free_idents: &HashSet<String>,
        hoisted_decl_var: Option<usize>,
        scope: &HashMap<String, usize>,
        is_tail: bool,
        fallthrough_node: Option<usize>,
        loop_ctx: Option<LoopTargets>,
    ) {
        if let Some(targets) = loop_ctx {
            match stmt {
                Stmt::Expr(Expr::Break(eb), _) if eb.expr.is_none() && eb.label.is_none() => {
                    self.nodes[id] = CfgNode {
                        action: CfgAction::Nop,
                        term: CfgTerm::Goto(targets.break_node),
                        used_vars: Vec::new(),
                        def_vars: Vec::new(),
                    };
                    return;
                }
                Stmt::Expr(Expr::Continue(ec), _) if ec.label.is_none() => {
                    self.nodes[id] = CfgNode {
                        action: CfgAction::Nop,
                        term: CfgTerm::Goto(targets.continue_node),
                        used_vars: Vec::new(),
                        def_vars: Vec::new(),
                    };
                    return;
                }
                _ => {}
            }
        }

        if let Stmt::Expr(Expr::If(ei), semi) = stmt {
            let can_decompose_if = ei.attrs.is_empty()
                && !expr_contains_let_chain(&ei.cond)
                && (semi.is_some() || !is_tail || self.is_unit_ret || ei.else_branch.is_some());
            if can_decompose_if {
                self.lower_if_expr_into(
                    id,
                    ei,
                    needs_unsafe,
                    scope,
                    is_tail && semi.is_none(),
                    fallthrough_node,
                    loop_ctx,
                );
                return;
            }
        }

        if let Stmt::Expr(Expr::While(ew), _) = stmt {
            let can_decompose_while = ew.attrs.is_empty()
                && !expr_contains_let_chain(&ew.cond)
                && !(is_tail && !self.is_unit_ret)
                && !block_has_unrewritable_loop_control(&ew.body, &ew.label);
            if can_decompose_while {
                self.lower_while_expr_into(id, ew, needs_unsafe, scope, is_tail, fallthrough_node);
                return;
            }
        }

        if let Stmt::Expr(Expr::Loop(el), _) = stmt {
            let can_decompose_loop = el.attrs.is_empty()
                && !(is_tail && !self.is_unit_ret)
                && !block_has_unrewritable_loop_control(&el.body, &el.label);
            if can_decompose_loop {
                self.lower_loop_expr_into(id, el, needs_unsafe, scope, is_tail, fallthrough_node);
                return;
            }
        }

        let mut used_vars = Vec::new();
        for (name, &vid) in scope {
            if free_idents.contains(name) {
                used_vars.push(vid);
                self.vars[vid].is_used_in_cfg = true;
            }
        }
        used_vars.sort_unstable();
        used_vars.dedup();

        if let Some(vid) = hoisted_decl_var {
            if let Stmt::Local(local) = stmt {
                if let Some((Some((_, _, ty_opt)), init_expr)) = extract_simple_local(local) {
                    self.vars[vid].is_defined_in_cfg = true;
                    let term = if is_tail {
                        if self.is_unit_ret {
                            CfgTerm::ReturnUnit
                        } else {
                            CfgTerm::Diverge
                        }
                    } else {
                        match fallthrough_node {
                            Some(nxt) => CfgTerm::Goto(nxt),
                            None if self.is_unit_ret => CfgTerm::ReturnUnit,
                            None => CfgTerm::Diverge,
                        }
                    };
                    self.nodes[id] = CfgNode {
                        action: CfgAction::HoistedLocal {
                            var_idx: vid,
                            ty: ty_opt,
                            init_expr: init_expr.clone(),
                            needs_unsafe,
                        },
                        term,
                        used_vars,
                        def_vars: vec![vid],
                    };
                    return;
                }
            }
        }

        if let Stmt::Local(local) = stmt {
            if let Some((None, init_expr)) = extract_simple_local(local) {
                let term = if is_tail {
                    if self.is_unit_ret {
                        CfgTerm::ReturnUnit
                    } else {
                        CfgTerm::Diverge
                    }
                } else {
                    match fallthrough_node {
                        Some(nxt) => CfgTerm::Goto(nxt),
                        None if self.is_unit_ret => CfgTerm::ReturnUnit,
                        None => CfgTerm::Diverge,
                    }
                };
                self.nodes[id] = CfgNode {
                    action: CfgAction::WildLocal {
                        init_expr: init_expr.clone(),
                        needs_unsafe,
                    },
                    term,
                    used_vars,
                    def_vars: Vec::new(),
                };
                return;
            }
        }

        if let Stmt::Expr(Expr::Return(_), _) = stmt {
            self.nodes[id] = CfgNode {
                action: CfgAction::RawStmt {
                    stmt: stmt.clone(),
                    needs_unsafe,
                },
                term: CfgTerm::Diverge,
                used_vars,
                def_vars: Vec::new(),
            };
            return;
        }

        if is_tail {
            if let Stmt::Expr(expr, None) = stmt {
                self.nodes[id] = CfgNode {
                    action: CfgAction::ReturnExpr {
                        prefix_stmts: Vec::new(),
                        tail_expr: expr.clone(),
                        tail_needs_unsafe: needs_unsafe,
                    },
                    term: CfgTerm::ReturnVal,
                    used_vars,
                    def_vars: Vec::new(),
                };
                return;
            }
            let term = if self.is_unit_ret {
                CfgTerm::ReturnUnit
            } else {
                CfgTerm::Diverge
            };
            self.nodes[id] = CfgNode {
                action: CfgAction::RawStmt {
                    stmt: stmt.clone(),
                    needs_unsafe,
                },
                term,
                used_vars,
                def_vars: Vec::new(),
            };
            return;
        }

        let term = match fallthrough_node {
            Some(nxt) => CfgTerm::Goto(nxt),
            None if self.is_unit_ret => CfgTerm::ReturnUnit,
            None => CfgTerm::Diverge,
        };
        self.nodes[id] = CfgNode {
            action: CfgAction::RawStmt {
                stmt: stmt.clone(),
                needs_unsafe,
            },
            term,
            used_vars,
            def_vars: Vec::new(),
        };
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_if_expr_into(
        &mut self,
        cond_id: usize,
        ei: &syn::ExprIf,
        needs_unsafe: bool,
        scope: &HashMap<String, usize>,
        is_tail: bool,
        fallthrough_node: Option<usize>,
        loop_ctx: Option<LoopTargets>,
    ) {
        let join_target = if is_tail {
            None
        } else if let Some(ft) = fallthrough_node {
            Some(ft)
        } else if self.is_unit_ret {
            let exit = self.alloc_placeholder_node();
            self.nodes[exit] = CfgNode {
                action: CfgAction::Nop,
                term: CfgTerm::ReturnUnit,
                used_vars: Vec::new(),
                def_vars: Vec::new(),
            };
            Some(exit)
        } else {
            None
        };

        let then_stmts = self.flatten_unsafe_stmts(&ei.then_branch.stmts, needs_unsafe, false);
        let then_entry = self
            .lower_stmt_list(&then_stmts, scope, is_tail, join_target, loop_ctx)
            .unwrap_or_else(|| {
                let n = self.alloc_placeholder_node();
                self.nodes[n] = CfgNode {
                    action: CfgAction::Nop,
                    term: match join_target {
                        Some(j) => CfgTerm::Goto(j),
                        None if self.is_unit_ret => CfgTerm::ReturnUnit,
                        None => CfgTerm::Diverge,
                    },
                    used_vars: Vec::new(),
                    def_vars: Vec::new(),
                };
                n
            });

        let else_entry = if let Some((_, ref eb)) = ei.else_branch {
            match &**eb {
                Expr::Block(b) if b.attrs.is_empty() => {
                    let else_stmts = self.flatten_unsafe_stmts(&b.block.stmts, needs_unsafe, false);
                    self.lower_stmt_list(&else_stmts, scope, is_tail, join_target, loop_ctx)
                        .unwrap_or_else(|| {
                            let n = self.alloc_placeholder_node();
                            self.nodes[n] = CfgNode {
                                action: CfgAction::Nop,
                                term: match join_target {
                                    Some(j) => CfgTerm::Goto(j),
                                    None if self.is_unit_ret => CfgTerm::ReturnUnit,
                                    None => CfgTerm::Diverge,
                                },
                                used_vars: Vec::new(),
                                def_vars: Vec::new(),
                            };
                            n
                        })
                }
                Expr::If(nested_if)
                    if nested_if.attrs.is_empty() && !expr_contains_let_chain(&nested_if.cond) =>
                {
                    let nested_id = self.alloc_placeholder_node();
                    self.lower_if_expr_into(
                        nested_id,
                        nested_if,
                        needs_unsafe,
                        scope,
                        is_tail,
                        join_target,
                        loop_ctx,
                    );
                    nested_id
                }
                other => {
                    let wrapped = vec![(
                        Stmt::Expr(
                            other.clone(),
                            if is_tail {
                                None
                            } else {
                                Some(Default::default())
                            },
                        ),
                        needs_unsafe,
                    )];
                    self.lower_stmt_list(&wrapped, scope, is_tail, join_target, loop_ctx)
                        .expect("non-empty else")
                }
            }
        } else if let Some(j) = join_target {
            j
        } else {
            let n = self.alloc_placeholder_node();
            self.nodes[n] = CfgNode {
                action: CfgAction::Nop,
                term: if self.is_unit_ret {
                    CfgTerm::ReturnUnit
                } else {
                    CfgTerm::Diverge
                },
                used_vars: Vec::new(),
                def_vars: Vec::new(),
            };
            n
        };

        let mut cond_ids = HashSet::new();
        collect_expr_free_idents(&ei.cond, &mut cond_ids);
        let mut used_vars = Vec::new();
        for (name, &vid) in scope {
            if cond_ids.contains(name) {
                used_vars.push(vid);
                self.vars[vid].is_used_in_cfg = true;
            }
        }
        used_vars.sort_unstable();
        used_vars.dedup();

        self.nodes[cond_id] = CfgNode {
            action: CfgAction::BranchCond {
                cond: (*ei.cond).clone(),
                needs_unsafe,
            },
            term: CfgTerm::Branch {
                then_node: then_entry,
                else_node: else_entry,
            },
            used_vars,
            def_vars: Vec::new(),
        };
    }

    fn lower_while_expr_into(
        &mut self,
        head_id: usize,
        ew: &syn::ExprWhile,
        needs_unsafe: bool,
        scope: &HashMap<String, usize>,
        is_tail: bool,
        fallthrough_node: Option<usize>,
    ) {
        let exit_node = match fallthrough_node {
            Some(ft) => ft,
            None => {
                let ex = self.alloc_placeholder_node();
                self.nodes[ex] = CfgNode {
                    action: CfgAction::Nop,
                    term: if is_tail || self.is_unit_ret {
                        CfgTerm::ReturnUnit
                    } else {
                        CfgTerm::Diverge
                    },
                    used_vars: Vec::new(),
                    def_vars: Vec::new(),
                };
                ex
            }
        };

        let body_stmts = self.flatten_unsafe_stmts(&ew.body.stmts, needs_unsafe, false);
        let targets = LoopTargets {
            continue_node: head_id,
            break_node: exit_node,
        };
        let body_entry = self
            .lower_stmt_list(&body_stmts, scope, false, Some(head_id), Some(targets))
            .unwrap_or(head_id);

        let mut cond_ids = HashSet::new();
        collect_expr_free_idents(&ew.cond, &mut cond_ids);
        let mut used_vars = Vec::new();
        for (name, &vid) in scope {
            if cond_ids.contains(name) {
                used_vars.push(vid);
                self.vars[vid].is_used_in_cfg = true;
            }
        }
        used_vars.sort_unstable();
        used_vars.dedup();

        self.nodes[head_id] = CfgNode {
            action: CfgAction::BranchCond {
                cond: (*ew.cond).clone(),
                needs_unsafe,
            },
            term: CfgTerm::Branch {
                then_node: body_entry,
                else_node: exit_node,
            },
            used_vars,
            def_vars: Vec::new(),
        };
    }

    fn lower_loop_expr_into(
        &mut self,
        head_id: usize,
        el: &syn::ExprLoop,
        needs_unsafe: bool,
        scope: &HashMap<String, usize>,
        is_tail: bool,
        fallthrough_node: Option<usize>,
    ) {
        let exit_node = match fallthrough_node {
            Some(ft) => ft,
            None => {
                let ex = self.alloc_placeholder_node();
                self.nodes[ex] = CfgNode {
                    action: CfgAction::Nop,
                    term: if is_tail || self.is_unit_ret {
                        CfgTerm::ReturnUnit
                    } else {
                        CfgTerm::Diverge
                    },
                    used_vars: Vec::new(),
                    def_vars: Vec::new(),
                };
                ex
            }
        };

        let body_stmts = self.flatten_unsafe_stmts(&el.body.stmts, needs_unsafe, false);
        let targets = LoopTargets {
            continue_node: head_id,
            break_node: exit_node,
        };
        let body_entry = self
            .lower_stmt_list(&body_stmts, scope, false, Some(head_id), Some(targets))
            .unwrap_or(head_id);

        self.nodes[head_id] = CfgNode {
            action: CfgAction::Nop,
            term: CfgTerm::Goto(body_entry),
            used_vars: Vec::new(),
            def_vars: Vec::new(),
        };
    }
}

fn try_plan_cfg(input: &ItemFn) -> Option<CfgPlan> {
    let sig = &input.sig;
    if sig.asyncness.is_some() || sig.constness.is_some() || sig.variadic.is_some() {
        return None;
    }

    if let ReturnType::Type(_, ret_ty) = &sig.output {
        if type_contains_ref_or_impl_trait(ret_ty) {
            return None;
        }
    }

    if block_contains_forbidden_construct(&input.block) {
        return None;
    }

    let is_unit_ret = match &sig.output {
        ReturnType::Default => true,
        ReturnType::Type(_, ty) => matches!(&**ty, Type::Tuple(t) if t.elems.is_empty()),
    };

    let mut builder = CfgBuilder {
        hoisted_items: Vec::new(),
        hoisted_item_names: HashSet::new(),
        vars: Vec::new(),
        nodes: Vec::new(),
        is_unit_ret,
        fn_is_unsafe: sig.unsafety.is_some(),
    };

    let mut initial_scope: HashMap<String, usize> = HashMap::new();
    let mut seen_params: HashSet<String> = HashSet::new();

    for arg in &sig.inputs {
        match arg {
            FnArg::Receiver(r) => {
                r.reference.as_ref()?;
                seen_params.insert("self".to_string());
            }
            FnArg::Typed(pt) => {
                let Pat::Ident(pi) = &*pt.pat else {
                    return None;
                };
                if pi.by_ref.is_some() || pi.subpat.is_some() {
                    return None;
                }
                let name = pi.ident.to_string();
                if name == "_" || name.starts_with("__kw_") || !seen_params.insert(name.clone()) {
                    return None;
                }
                if pi.mutability.is_some()
                    || (!is_shared_ref_type(&pt.ty) && !is_known_copy_type(&pt.ty))
                {
                    let vid = builder.alloc_var(pi.ident.clone(), pi.mutability.is_some(), true);
                    initial_scope.insert(name, vid);
                }
            }
        }
    }

    let active_stmts = builder.flatten_unsafe_stmts(&input.block.stmts, false, true);
    if active_stmts.is_empty() {
        return None;
    }
    if active_stmts
        .iter()
        .any(|(s, _)| stmt_mentions_break_or_continue(s))
    {
        return None;
    }

    let entry_node = builder.lower_stmt_list(&active_stmts, &initial_scope, true, None, None)?;

    let mut reachable = vec![false; builder.nodes.len()];
    let mut stack = vec![entry_node];
    while let Some(u) = stack.pop() {
        if reachable[u] {
            continue;
        }
        reachable[u] = true;
        match builder.nodes[u].term {
            CfgTerm::Goto(t) => stack.push(t),
            CfgTerm::Branch {
                then_node,
                else_node,
            } => {
                stack.push(then_node);
                stack.push(else_node);
            }
            CfgTerm::ReturnVal | CfgTerm::ReturnUnit | CfgTerm::Diverge => {}
        }
    }

    let reachable_count = reachable.iter().filter(|&&r| r).count();
    if reachable_count < 2 {
        return None;
    }

    let has_normal_return = builder.nodes.iter().enumerate().any(|(idx, node)| {
        reachable[idx] && matches!(node.term, CfgTerm::ReturnVal | CfgTerm::ReturnUnit)
    });

    Some(CfgPlan {
        hoisted_items: builder.hoisted_items,
        vars: builder.vars,
        nodes: builder.nodes,
        entry_node,
        has_normal_return,
    })
}

fn compute_liveness(nodes: &[CfgNode]) -> (Vec<HashSet<usize>>, Vec<HashSet<usize>>) {
    let n = nodes.len();
    let mut live_in: Vec<HashSet<usize>> = vec![HashSet::new(); n];
    let mut live_out: Vec<HashSet<usize>> = vec![HashSet::new(); n];

    loop {
        let mut changed = false;
        for i in (0..n).rev() {
            let mut new_out: HashSet<usize> = HashSet::new();
            match nodes[i].term {
                CfgTerm::Goto(t) => {
                    new_out.extend(live_in[t].iter().copied());
                }
                CfgTerm::Branch {
                    then_node,
                    else_node,
                } => {
                    new_out.extend(live_in[then_node].iter().copied());
                    new_out.extend(live_in[else_node].iter().copied());
                }
                CfgTerm::ReturnVal | CfgTerm::ReturnUnit | CfgTerm::Diverge => {}
            }

            let mut new_in = new_out.clone();
            for &d in &nodes[i].def_vars {
                new_in.remove(&d);
            }
            for &u in &nodes[i].used_vars {
                new_in.insert(u);
            }

            if new_out != live_out[i] || new_in != live_in[i] {
                live_out[i] = new_out;
                live_in[i] = new_in;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    (live_in, live_out)
}

fn emit_step_transition(target: u64, rng: &mut MacroRng) -> TokenStream2 {
    let target_toks = emit_split_u64(target, rng);
    let salt = rng.next_u64();
    quote! {
        let (__kw_ns0, __kw_ns1) = __kw_step(#target_toks, __kw_s0, __kw_s1, __kw_rt, #salt as u64);
        __kw_s0 = __kw_ns0;
        __kw_s1 = __kw_ns1;
    }
}

fn emit_opaque_transition(next_state: u64, decoy_target: u64, rng: &mut MacroRng) -> TokenStream2 {
    let pred = emit_opaque_true(quote! { __kw_s0 ^ __kw_s1 ^ __kw_cur ^ __kw_rt }, rng);
    let true_step = emit_step_transition(next_state, rng);
    let false_step = emit_step_transition(decoy_target, rng);
    quote! {
        if #pred {
            #true_step
        } else {
            #false_step
        }
    }
}

fn emit_decoy_arms(decoy_ids: &[u64], rng: &mut MacroRng) -> Vec<(u64, TokenStream2)> {
    let mut arms = Vec::with_capacity(decoy_ids.len());
    for (idx, &did) in decoy_ids.iter().enumerate() {
        let next_decoy = decoy_ids[(idx + 1) % decoy_ids.len()];
        let step = emit_step_transition(next_decoy, rng);
        arms.push((did, step));
    }
    arms
}

fn bucket_of(st: u64, outer_mul: u64, outer_xor: u64) -> usize {
    (((st.wrapping_mul(outer_mul) ^ outer_xor) >> 29) & 3) as usize
}

fn next_bucketed_state(
    rng: &mut MacroRng,
    used: &mut Vec<u64>,
    outer_mul: u64,
    outer_xor: u64,
    wanted_bucket: usize,
) -> u64 {
    loop {
        let cand = rng.next_u64() | 1;
        let b = bucket_of(cand, outer_mul, outer_xor);
        if b == wanted_bucket && !used.contains(&cand) {
            used.push(cand);
            return cand;
        }
    }
}

fn interleave_ordered_and_shuffled(
    ordered_arms: Vec<(u64, TokenStream2)>,
    mut shuffled_arms: Vec<(u64, TokenStream2)>,
    rng: &mut MacroRng,
) -> Vec<(u64, TokenStream2)> {
    rng.shuffle(&mut shuffled_arms);
    if ordered_arms.is_empty() {
        return shuffled_arms;
    }
    let slots = ordered_arms.len() + 1;
    let mut buckets: Vec<Vec<(u64, TokenStream2)>> = (0..slots).map(|_| Vec::new()).collect();
    for arm in shuffled_arms {
        let b = (rng.next_u64() as usize) % slots;
        buckets[b].push(arm);
    }
    let mut combined =
        Vec::with_capacity(ordered_arms.len() + buckets.iter().map(Vec::len).sum::<usize>());
    let mut ordered_iter = ordered_arms.into_iter();
    for (idx, mut b) in buckets.into_iter().enumerate() {
        combined.append(&mut b);
        if idx < slots - 1 {
            if let Some(arm) = ordered_iter.next() {
                combined.push(arm);
            }
        }
    }
    combined
}

fn emit_flat_match_dispatch(
    ordered_arms: Vec<(u64, TokenStream2)>,
    shuffled_arms: Vec<(u64, TokenStream2)>,
    default_decoy: u64,
    rng: &mut MacroRng,
) -> TokenStream2 {
    let combined = interleave_ordered_and_shuffled(ordered_arms, shuffled_arms, rng);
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
    let fb = emit_step_transition(default_decoy, rng);
    quote! {
        match __kw_cur {
            #(#match_arms)*
            _ => {
                #fb
            }
        }
    }
}

fn emit_nested_heavy_dispatch(
    ordered_arms: Vec<(u64, TokenStream2)>,
    shuffled_arms: Vec<(u64, TokenStream2)>,
    default_decoy: u64,
    outer_mul: u64,
    outer_xor: u64,
    bucket_tags: [u64; 4],
    rng: &mut MacroRng,
) -> TokenStream2 {
    let mut ordered_buckets: [Vec<(u64, TokenStream2)>; 4] = Default::default();
    for (st, body) in ordered_arms {
        let b = bucket_of(st, outer_mul, outer_xor);
        ordered_buckets[b].push((st, body));
    }
    let mut shuffled_buckets: [Vec<(u64, TokenStream2)>; 4] = Default::default();
    for (st, body) in shuffled_arms {
        let b = bucket_of(st, outer_mul, outer_xor);
        shuffled_buckets[b].push((st, body));
    }

    let mut outer_arms = Vec::with_capacity(4);
    for b_idx in 0..4usize {
        let ord = core::mem::take(&mut ordered_buckets[b_idx]);
        let shf = core::mem::take(&mut shuffled_buckets[b_idx]);
        let combined = interleave_ordered_and_shuffled(ord, shf, rng);
        let tag = bucket_tags[b_idx];
        let inner_arms: Vec<TokenStream2> = combined
            .into_iter()
            .map(|(st, body)| {
                quote! {
                    #st => {
                        #body
                    }
                }
            })
            .collect();
        let inner_fb = emit_step_transition(default_decoy, rng);
        outer_arms.push(quote! {
            #tag => {
                match __kw_cur {
                    #(#inner_arms)*
                    _ => {
                        #inner_fb
                    }
                }
            }
        });
    }

    let [b0, b1, b2, b3] = bucket_tags;
    let outer_fb = emit_step_transition(default_decoy, rng);
    quote! {
        let __kw_outer: u64 = match ((__kw_cur.wrapping_mul(#outer_mul as u64) ^ (#outer_xor as u64)) >> 29) & 3 {
            0 => #b0 as u64,
            1 => #b1 as u64,
            2 => #b2 as u64,
            _ => #b3 as u64,
        };
        match __kw_outer {
            #(#outer_arms)*
            _ => {
                #outer_fb
            }
        }
    }
}

fn wrap_stmt_unsafe(stmt: &Stmt, needs_unsafe: bool) -> TokenStream2 {
    if !needs_unsafe {
        return quote! { #stmt };
    }
    match stmt {
        Stmt::Expr(e, Some(_)) => quote! { unsafe { #e }; },
        Stmt::Expr(e, None) => quote! { unsafe { #e } },
        Stmt::Local(l) => {
            if let Some(init) = &l.init {
                let attrs = &l.attrs;
                let pat = &l.pat;
                let expr = &init.expr;
                if let Some((_, div)) = &init.diverge {
                    quote! { #(#attrs)* let #pat = (unsafe { #expr }) else { unsafe { #div } }; }
                } else {
                    quote! { #(#attrs)* let #pat = unsafe { #expr }; }
                }
            } else {
                quote! { #stmt }
            }
        }
        other => quote! { #other },
    }
}

fn wrap_expr_unsafe(expr: &Expr, needs_unsafe: bool) -> TokenStream2 {
    if needs_unsafe {
        quote! { unsafe { #expr } }
    } else {
        quote! { #expr }
    }
}

pub fn expand_kiwi_obf(attr: TokenStream, item: TokenStream) -> TokenStream {
    let opts = syn::parse_macro_input!(attr as ObfOptions);
    let level = opts.level;
    let mut input = syn::parse_macro_input!(item as ItemFn);

    let span = proc_macro::Span::call_site();
    let fn_ctx = format!(
        "{}:{}:{}:{}",
        input.sig.ident,
        input.block.stmts.len(),
        if level == ObfLevel::Heavy { "H" } else { "S" },
        if opts.mba { "M" } else { "N" }
    );
    let mut rng = MacroRng::for_callsite("kiwi_obf", fn_ctx.as_bytes(), span.line(), span.column());

    if opts.mba {
        rewrite_block_mba(&input.sig, &mut input.block, &mut rng);
    } else {
        rewrite_block_literals_only(&input.sig, &mut input.block, &mut rng);
    }

    let attrs = &input.attrs;
    let vis = &input.vis;
    let sig = &input.sig;
    let orig_block = &input.block;

    let lane_cipher = LaneCipher::random(&mut rng);
    let helper_fns = lane_cipher.emit_helpers();
    let input_mix_toks = emit_input_entropy_mix(sig, &mut rng);
    let ent_rot = rng.next_range(5, 59);
    let ent_salt = rng.next_u64();
    let init_s0_seed = rng.next_u64();
    let init_s1_seed = rng.next_u64();
    let init_step_salt = rng.next_u64();

    let mut used_states: Vec<u64> = Vec::with_capacity(64);
    let num_pre = match level {
        ObfLevel::Standard => 2usize,
        ObfLevel::Heavy => 4usize,
    };
    let num_post = match level {
        ObfLevel::Standard => 2usize,
        ObfLevel::Heavy => 3usize,
    };
    let num_decoys = match level {
        ObfLevel::Standard => 4usize,
        ObfLevel::Heavy => 8usize,
    };

    let outer_mul = rng.next_odd_u64();
    let outer_xor = rng.next_u64();

    let s_init = rng.next_unique_state(&mut used_states);
    let pre_states: Vec<u64> = (0..num_pre)
        .map(|_| rng.next_unique_state(&mut used_states))
        .collect();
    let post_states: Vec<u64> = (0..num_post)
        .map(|_| rng.next_unique_state(&mut used_states))
        .collect();
    let s_done = if level == ObfLevel::Heavy {
        next_bucketed_state(&mut rng, &mut used_states, outer_mul, outer_xor, 3)
    } else {
        rng.next_unique_state(&mut used_states)
    };
    let decoys: Vec<u64> = (0..num_decoys)
        .map(|_| rng.next_unique_state(&mut used_states))
        .collect();

    let cfg_plan = try_plan_cfg(&input);
    if opts.strict && cfg_plan.is_none() {
        return syn::Error::new_spanned(
            &sig.ident,
            "#[kiwi_obf(strict)] requires multi-block CFG flattening eligibility",
        )
        .to_compile_error()
        .into();
    }

    let mut ordered_arms: Vec<(u64, TokenStream2)> = Vec::new();
    let mut shuffled_arms: Vec<(u64, TokenStream2)> = Vec::new();
    let mut slot_decls: Vec<TokenStream2> = Vec::new();
    let mut hoisted_item_toks: Vec<TokenStream2> = Vec::new();

    if let Some(plan) = cfg_plan {
        for item_stmt in &plan.hoisted_items {
            hoisted_item_toks.push(quote! { #item_stmt });
        }

        let (_, live_out) = compute_liveness(&plan.nodes);

        let total_nodes = plan.nodes.len();
        let node_states: Vec<u64> = (0..total_nodes)
            .map(|idx| {
                if level == ObfLevel::Heavy {
                    let b = (idx * 4) / total_nodes.max(1);
                    next_bucketed_state(&mut rng, &mut used_states, outer_mul, outer_xor, b.min(3))
                } else {
                    rng.next_unique_state(&mut used_states)
                }
            })
            .collect();
        let first_body_state = node_states[plan.entry_node];

        for var in &plan.vars {
            if !var.is_used_in_cfg {
                continue;
            }
            let slot = &var.slot_ident;
            if var.is_param {
                let param = &var.ident;
                slot_decls.push(quote! {
                    #[allow(unused_variables, unused_mut)]
                    let mut #slot = ::core::option::Option::Some(#param);
                });
            } else {
                slot_decls.push(quote! {
                    #[allow(unused_variables, unused_assignments, unused_mut)]
                    let mut #slot = ::core::option::Option::None;
                });
            }
        }

        if plan.has_normal_return {
            slot_decls.push(quote! {
                #[allow(unused_variables, unused_assignments, unused_mut)]
                let mut __kw_ret_slot = ::core::option::Option::None;
            });
        }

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
                let decoy = decoys[(rng.next_u64() as usize) % decoys.len()];
                let trans = emit_opaque_transition(to_st, decoy, &mut rng);
                shuffled_arms.push((from_st, trans));
            }
        }

        for (node_idx, node) in plan.nodes.iter().enumerate() {
            let cur_st = node_states[node_idx];

            let mut take_toks = Vec::with_capacity(node.used_vars.len());
            let mut put_back_toks = Vec::new();
            for &vid in &node.used_vars {
                let var = &plan.vars[vid];
                if !var.is_used_in_cfg {
                    continue;
                }
                let v_ident = &var.ident;
                let v_slot = &var.slot_ident;
                let miss_decoy = decoys[(rng.next_u64() as usize) % decoys.len()];
                let miss_step = emit_step_transition(miss_decoy, &mut rng);
                if var.is_mut {
                    take_toks.push(quote! {
                        #[allow(unused_mut)]
                        let ::core::option::Option::Some(mut #v_ident) = #v_slot.take() else {
                            #miss_step
                            continue '__kw_disp;
                        };
                    });
                } else {
                    take_toks.push(quote! {
                        let ::core::option::Option::Some(#v_ident) = #v_slot.take() else {
                            #miss_step
                            continue '__kw_disp;
                        };
                    });
                }
                if live_out[node_idx].contains(&vid) {
                    put_back_toks.push(quote! {
                        #v_slot = ::core::option::Option::Some(#v_ident);
                    });
                }
            }

            let arm_body = match (&node.action, node.term) {
                (
                    CfgAction::BranchCond { cond, needs_unsafe },
                    CfgTerm::Branch {
                        then_node,
                        else_node,
                    },
                ) => {
                    let cond_toks = wrap_expr_unsafe(cond, *needs_unsafe);
                    let then_st = node_states[then_node];
                    let else_st = node_states[else_node];
                    let d_t = decoys[(rng.next_u64() as usize) % decoys.len()];
                    let d_f = decoys[(rng.next_u64() as usize) % decoys.len()];
                    let trans_t = emit_opaque_transition(then_st, d_t, &mut rng);
                    let trans_f = emit_opaque_transition(else_st, d_f, &mut rng);
                    quote! {
                        #(#take_toks)*
                        let __kw_cond: bool = #cond_toks;
                        #(#put_back_toks)*
                        if __kw_cond {
                            #trans_t
                        } else {
                            #trans_f
                        }
                    }
                }
                (
                    CfgAction::ReturnExpr {
                        prefix_stmts,
                        tail_expr,
                        tail_needs_unsafe,
                    },
                    CfgTerm::ReturnVal,
                ) => {
                    let pref: Vec<TokenStream2> = prefix_stmts
                        .iter()
                        .map(|(s, u)| wrap_stmt_unsafe(s, *u))
                        .collect();
                    let tail_toks = wrap_expr_unsafe(tail_expr, *tail_needs_unsafe);
                    let d = decoys[(rng.next_u64() as usize) % decoys.len()];
                    let trans = emit_opaque_transition(post_states[0], d, &mut rng);
                    quote! {
                        #(#take_toks)*
                        let __kw_val = {
                            #(#pref)*
                            #tail_toks
                        };
                        #[allow(unreachable_code)]
                        {
                            __kw_ret_slot = ::core::option::Option::Some(__kw_val);
                            #trans
                        }
                    }
                }
                (
                    CfgAction::ReturnExpr {
                        prefix_stmts,
                        tail_expr,
                        tail_needs_unsafe,
                    },
                    CfgTerm::Diverge,
                ) => {
                    let pref: Vec<TokenStream2> = prefix_stmts
                        .iter()
                        .map(|(s, u)| wrap_stmt_unsafe(s, *u))
                        .collect();
                    let tail_toks = wrap_expr_unsafe(tail_expr, *tail_needs_unsafe);
                    quote! {
                        #(#take_toks)*
                        {
                            #(#pref)*
                            #tail_toks
                        }
                    }
                }
                (CfgAction::ReturnBlock { stmts }, CfgTerm::ReturnVal) => {
                    let body_stmts: Vec<TokenStream2> =
                        stmts.iter().map(|(s, u)| wrap_stmt_unsafe(s, *u)).collect();
                    let d = decoys[(rng.next_u64() as usize) % decoys.len()];
                    let trans = emit_opaque_transition(post_states[0], d, &mut rng);
                    quote! {
                        #(#take_toks)*
                        let __kw_val = {
                            #(#body_stmts)*
                        };
                        #[allow(unreachable_code)]
                        {
                            __kw_ret_slot = ::core::option::Option::Some(__kw_val);
                            #trans
                        }
                    }
                }
                (action, term) => {
                    let exec_toks = match action {
                        CfgAction::HoistedLocal {
                            var_idx,
                            ty,
                            init_expr,
                            needs_unsafe,
                        } => {
                            let init_toks = wrap_expr_unsafe(init_expr, *needs_unsafe);
                            let var = &plan.vars[*var_idx];
                            if var.is_used_in_cfg {
                                let slot = &var.slot_ident;
                                if let Some(t) = ty {
                                    quote! {
                                        let __kw_init: #t = #init_toks;
                                        #slot = ::core::option::Option::Some(__kw_init);
                                    }
                                } else {
                                    quote! {
                                        let __kw_init = #init_toks;
                                        #slot = ::core::option::Option::Some(__kw_init);
                                    }
                                }
                            } else if let Some(t) = ty {
                                quote! { let _: #t = #init_toks; }
                            } else {
                                quote! { let _ = #init_toks; }
                            }
                        }
                        CfgAction::WildLocal {
                            init_expr,
                            needs_unsafe,
                        } => {
                            let init_toks = wrap_expr_unsafe(init_expr, *needs_unsafe);
                            quote! { let _ = #init_toks; }
                        }
                        CfgAction::RawStmt { stmt, needs_unsafe } => {
                            wrap_stmt_unsafe(stmt, *needs_unsafe)
                        }
                        CfgAction::FusedGroup {
                            stmts,
                            exported_vars,
                        } => {
                            let body_stmts: Vec<TokenStream2> =
                                stmts.iter().map(|(s, u)| wrap_stmt_unsafe(s, *u)).collect();
                            let active_exports: Vec<usize> = exported_vars
                                .iter()
                                .copied()
                                .filter(|&vid| plan.vars[vid].is_used_in_cfg)
                                .collect();
                            if active_exports.is_empty() {
                                quote! {
                                    {
                                        #(#body_stmts)*
                                    }
                                }
                            } else {
                                let out_names: Vec<&Ident> = active_exports
                                    .iter()
                                    .map(|&vid| &plan.vars[vid].ident)
                                    .collect();
                                let tmp_names: Vec<Ident> = active_exports
                                    .iter()
                                    .enumerate()
                                    .map(|(k, _)| {
                                        format_ident!("__kw_exp_{}", k, span = Span::mixed_site())
                                    })
                                    .collect();
                                let slot_assigns: Vec<TokenStream2> = active_exports
                                    .iter()
                                    .zip(tmp_names.iter())
                                    .map(|(&vid, tmp)| {
                                        let slot = &plan.vars[vid].slot_ident;
                                        quote! { #slot = ::core::option::Option::Some(#tmp); }
                                    })
                                    .collect();
                                quote! {
                                    let (#(#tmp_names,)*) = {
                                        #(#body_stmts)*
                                        (#(#out_names,)*)
                                    };
                                    #(#slot_assigns)*
                                }
                            }
                        }
                        CfgAction::Nop => quote! {},
                        CfgAction::BranchCond { .. }
                        | CfgAction::ReturnExpr { .. }
                        | CfgAction::ReturnBlock { .. } => {
                            unreachable!()
                        }
                    };

                    let tail_toks = match term {
                        CfgTerm::Goto(target_node) => {
                            let target_st = node_states[target_node];
                            let d = decoys[(rng.next_u64() as usize) % decoys.len()];
                            let trans = emit_opaque_transition(target_st, d, &mut rng);
                            quote! {
                                #[allow(unreachable_code)]
                                {
                                    #(#put_back_toks)*
                                    #trans
                                }
                            }
                        }
                        CfgTerm::ReturnUnit => {
                            let d = decoys[(rng.next_u64() as usize) % decoys.len()];
                            let trans = emit_opaque_transition(post_states[0], d, &mut rng);
                            quote! {
                                #[allow(unreachable_code)]
                                {
                                    __kw_ret_slot = ::core::option::Option::Some(());
                                    #trans
                                }
                            }
                        }
                        CfgTerm::Diverge => quote! {},
                        CfgTerm::Branch { .. } | CfgTerm::ReturnVal => unreachable!(),
                    };

                    quote! {
                        #(#take_toks)*
                        #exec_toks
                        #tail_toks
                    }
                }
            };

            ordered_arms.push((cur_st, arm_body));
        }

        if plan.has_normal_return {
            for idx in 0..post_states.len() {
                let from_st = post_states[idx];
                let to_st = if idx + 1 < post_states.len() {
                    post_states[idx + 1]
                } else {
                    s_done
                };
                let d = decoys[(rng.next_u64() as usize) % decoys.len()];
                let trans = emit_opaque_transition(to_st, d, &mut rng);
                shuffled_arms.push((from_st, trans));
            }
            let done_fallback = emit_step_transition(decoys[0], &mut rng);
            ordered_arms.push((
                s_done,
                quote! {
                    if let ::core::option::Option::Some(__kw_v) = __kw_ret_slot.take() {
                        ::core::hint::black_box(__kw_s0 ^ __kw_s1 ^ __kw_rt);
                        break '__kw_disp __kw_v;
                    } else {
                        #done_fallback
                    }
                },
            ));
        }
    } else {
        let first_body_state = rng.next_unique_state(&mut used_states);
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
            let d = decoys[(rng.next_u64() as usize) % decoys.len()];
            let trans = emit_opaque_transition(to_st, d, &mut rng);
            shuffled_arms.push((from_st, trans));
        }
        ordered_arms.push((
            first_body_state,
            quote! {
                let __kw_val = #orig_block;
                #[allow(unreachable_code)]
                {
                    ::core::hint::black_box(__kw_s0 ^ __kw_s1 ^ __kw_rt);
                    break '__kw_disp __kw_val;
                }
            },
        ));
    }

    shuffled_arms.extend(emit_decoy_arms(&decoys, &mut rng));

    let dispatch = match level {
        ObfLevel::Standard => {
            emit_flat_match_dispatch(ordered_arms, shuffled_arms, decoys[0], &mut rng)
        }
        ObfLevel::Heavy => {
            let mut btags = [0u64; 4];
            let mut used_b: Vec<u64> = Vec::with_capacity(4);
            for slot in &mut btags {
                *slot = rng.next_unique_state(&mut used_b);
            }
            emit_nested_heavy_dispatch(
                ordered_arms,
                shuffled_arms,
                decoys[0],
                outer_mul,
                outer_xor,
                btags,
                &mut rng,
            )
        }
    };

    let init_target_toks = emit_split_u64(s_init, &mut rng);
    let init_s0_toks = emit_split_u64(init_s0_seed, &mut rng);
    let init_s1_toks = emit_split_u64(init_s1_seed, &mut rng);

    let expanded = quote! {
        #(#attrs)*
        #[allow(unused_mut)]
        #vis #sig {
            #(#hoisted_item_toks)*
            #helper_fns
            let __kw_marker: u8 = 0;
            #[allow(unused_mut)]
            let mut __kw_rt: u64 = ::core::hint::black_box(
                ((&__kw_marker as *const u8) as usize as u64).rotate_left(#ent_rot)
                    ^ (#ent_salt as u64)
            );
            #input_mix_toks
            __kw_rt = ::core::hint::black_box(__kw_rt);
            let (__kw_i0, __kw_i1) = __kw_step(
                #init_target_toks,
                #init_s0_toks,
                #init_s1_toks,
                __kw_rt,
                #init_step_salt as u64
            );
            let mut __kw_s0: u64 = __kw_i0;
            let mut __kw_s1: u64 = __kw_i1;
            #(#slot_decls)*

            '__kw_disp: loop {
                let (__kw_cur, __kw_s1_rec) = __kw_decode(__kw_s0, __kw_s1);
                __kw_s1 = __kw_s1_rec;
                #dispatch
            }
        }
    };

    TokenStream::from(expanded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfg_flattening_activates_for_unsafe_control_flow_and_borrows() {
        let f: ItemFn = syn::parse_quote! {
            fn pipeline(x: u32, y: u32) -> u32 {
                let a = x.wrapping_add(1);
                let mut b = a.wrapping_mul(y);
                b = b.wrapping_add(7);
                b ^ a
            }
        };
        let plan = try_plan_cfg(&f).expect("multi-statement pipeline must flatten");
        assert!(plan.nodes.len() >= 4);

        let unsafe_fn: ItemFn = syn::parse_quote! {
            unsafe fn u(p: *const u32) -> u32 {
                let v = *p;
                let w = v.wrapping_add(1);
                w ^ 0x55
            }
        };
        assert!(try_plan_cfg(&unsafe_fn).is_some());

        let unsafe_block_fn: ItemFn = syn::parse_quote! {
            fn ub(p: *const u32) -> u32 {
                unsafe {
                    let v = *p;
                    let w = v.wrapping_mul(3);
                    w.wrapping_add(7)
                }
            }
        };
        assert!(try_plan_cfg(&unsafe_block_fn).is_some());

        let if_while_fn: ItemFn = syn::parse_quote! {
            fn loops(n: u64) -> u64 {
                let mut acc = 0u64;
                let mut i = 0u64;
                while i < n {
                    if (i & 1) == 0 {
                        acc = acc.wrapping_add(i);
                    } else {
                        acc ^= i.wrapping_mul(3);
                    }
                    i += 1;
                }
                acc
            }
        };
        let lp = try_plan_cfg(&if_while_fn).expect("if/while must decompose into CFG");
        assert!(lp.nodes.len() >= 7);

        let shadow_fn: ItemFn = syn::parse_quote! {
            fn shad(x: u32) -> u32 {
                let x = x + 1;
                let x = x + 2;
                x
            }
        };
        assert!(try_plan_cfg(&shadow_fn).is_some());

        let borrow_fn: ItemFn = syn::parse_quote! {
            fn with_borrow(seed: u32) -> u32 {
                let buf = vec![seed, seed + 1, seed + 2];
                let slice = &buf[0..2];
                let s = slice[0] + slice[1];
                let extra = buf.len() as u32;
                s + extra
            }
        };
        assert!(try_plan_cfg(&borrow_fn).is_some());
    }

    #[test]
    fn cfg_flattening_falls_back_cleanly_for_async_impl_trait_and_elided_refs() {
        let async_fn: ItemFn = syn::parse_quote! {
            async fn a(x: u32) -> u32 {
                let y = x + 1;
                y + 2
            }
        };
        assert!(try_plan_cfg(&async_fn).is_none());

        let impl_trait_fn: ItemFn = syn::parse_quote! {
            fn it(n: u32) -> impl Iterator<Item = u32> {
                let end = n + 1;
                0..end
            }
        };
        assert!(try_plan_cfg(&impl_trait_fn).is_none());

        let elided_ref_fn: ItemFn = syn::parse_quote! {
            fn get_s(&self) -> &str {
                let t = self.s.trim();
                t
            }
        };
        assert!(try_plan_cfg(&elided_ref_fn).is_none());
    }

    #[test]
    fn two_lane_quadratic_state_cipher_roundtrips() {
        let mut rng = MacroRng::for_callsite("lane_test", b"seed", 1, 1);
        let lc = LaneCipher::random(&mut rng);
        let mut s0 = rng.next_u64();
        let mut s1 = rng.next_u64();
        let rt = 0xDEAD_BEEF_1234_5678u64;

        for _ in 0..64 {
            let target = rng.next_u64();
            let salt = rng.next_u64();
            let (ns0, ns1) = lc.step(target, s0, s1, rt, salt);
            let (dec_target, dec_s1) = lc.decode(ns0, ns1);
            assert_eq!(dec_target, target);
            s0 = ns0;
            s1 = dec_s1;
        }
    }
}
