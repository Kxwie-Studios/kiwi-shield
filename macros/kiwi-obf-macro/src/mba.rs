use crate::rng::MacroRng;
use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::quote;
use std::collections::HashMap;
use syn::{BinOp, Block, Expr, FnArg, Ident, Lit, Pat, Signature, Stmt, Type};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum IntTy {
    U8,
    U16,
    U32,
    U64,
    U128,
    Usize,
    I8,
    I16,
    I32,
    I64,
    I128,
    Isize,
}

impl IntTy {
    fn from_name(s: &str) -> Option<Self> {
        match s {
            "u8" => Some(Self::U8),
            "u16" => Some(Self::U16),
            "u32" => Some(Self::U32),
            "u64" => Some(Self::U64),
            "u128" => Some(Self::U128),
            "usize" => Some(Self::Usize),
            "i8" => Some(Self::I8),
            "i16" => Some(Self::I16),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            "i128" => Some(Self::I128),
            "isize" => Some(Self::Isize),
            _ => None,
        }
    }

    fn from_type(ty: &Type) -> Option<Self> {
        match ty {
            Type::Path(tp) if tp.qself.is_none() => {
                let last = tp.path.segments.last()?;
                if !last.arguments.is_empty() {
                    return None;
                }
                Self::from_name(&last.ident.to_string())
            }
            Type::Paren(p) => Self::from_type(&p.elem),
            Type::Group(g) => Self::from_type(&g.elem),
            _ => None,
        }
    }

    fn ident(self) -> Ident {
        let name = match self {
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::U128 => "u128",
            Self::Usize => "usize",
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::I128 => "i128",
            Self::Isize => "isize",
        };
        Ident::new(name, Span::call_site())
    }

    fn bit_width(self) -> Option<u32> {
        match self {
            Self::U8 | Self::I8 => Some(8),
            Self::U16 | Self::I16 => Some(16),
            Self::U32 | Self::I32 => Some(32),
            Self::U64 | Self::I64 => Some(64),
            Self::U128 | Self::I128 => Some(128),
            Self::Usize | Self::Isize => None,
        }
    }

    fn lit_tokens(self, raw: u128) -> TokenStream2 {
        let ty = self.ident();
        match self {
            Self::U8 => {
                let v = raw as u8;
                quote! { (#v as #ty) }
            }
            Self::U16 => {
                let v = raw as u16;
                quote! { (#v as #ty) }
            }
            Self::U32 => {
                let v = raw as u32;
                quote! { (#v as #ty) }
            }
            Self::U64 => {
                let v = raw as u64;
                quote! { (#v as #ty) }
            }
            Self::U128 => {
                quote! { (#raw as #ty) }
            }
            Self::Usize => {
                let v = raw as u32;
                quote! { (#v as #ty) }
            }
            Self::I8 => {
                let v = raw as u8;
                quote! { (#v as #ty) }
            }
            Self::I16 => {
                let v = raw as u16;
                quote! { (#v as #ty) }
            }
            Self::I32 => {
                let v = raw as u32;
                quote! { (#v as #ty) }
            }
            Self::I64 => {
                let v = raw as u64;
                quote! { (#v as #ty) }
            }
            Self::I128 => {
                quote! { (#raw as #ty) }
            }
            Self::Isize => {
                let v = raw as u32;
                quote! { (#v as #ty) }
            }
        }
    }
}

fn mod_inv_u128(a: u128) -> u128 {
    let mut inv = 1u128;
    for _ in 0..7 {
        inv = inv.wrapping_mul(2u128.wrapping_sub(a.wrapping_mul(inv)));
    }
    inv
}

fn odd_pair_for_ty(ty: IntTy, rng: &mut MacroRng) -> Option<(TokenStream2, TokenStream2)> {
    let bits = ty.bit_width()?;
    let hi = rng.next_u64() as u128;
    let lo = rng.next_u64() as u128;
    let mut m = ((hi << 64) | lo) | 1u128;
    let mask = if bits == 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    };
    m &= mask;
    if m == 1 || m == mask {
        m = 3;
    }
    let inv = mod_inv_u128(m) & mask;
    Some((ty.lit_tokens(m), ty.lit_tokens(inv)))
}

#[derive(Clone, Copy)]
enum MbaOp {
    Add,
    Sub,
    Mul,
    Xor,
    And,
    Or,
}

fn emit_mem_bounce_tokens(
    ty: IntTy,
    val_ident: Ident,
    idx_expr: TokenStream2,
    slot_salt: u64,
    mem_mask: u64,
    mem_mask_hi: u64,
) -> TokenStream2 {
    let ty_ident = ty.ident();
    match ty {
        IntTy::U128 | IntTy::I128 => quote! {
            let __kw_slot0: usize = (((#idx_expr) ^ #slot_salt) & 3u64) as usize;
            let __kw_slot1: usize = (__kw_slot0 + 1usize) & 3usize;
            let __kw_raw128: u128 = #val_ident as u128;
            __kw_mptr[__kw_slot0].store(
                (__kw_raw128 as u64) ^ #mem_mask,
                ::core::sync::atomic::Ordering::Relaxed,
            );
            __kw_mptr[__kw_slot1].store(
                ((__kw_raw128 >> 64) as u64) ^ #mem_mask_hi,
                ::core::sync::atomic::Ordering::Relaxed,
            );
            let __kw_lo64: u64 = __kw_mptr[__kw_slot0].load(::core::sync::atomic::Ordering::Relaxed) ^ #mem_mask;
            let __kw_hi64: u64 = __kw_mptr[__kw_slot1].load(::core::sync::atomic::Ordering::Relaxed) ^ #mem_mask_hi;
            let #val_ident: #ty_ident = (((__kw_hi64 as u128) << 64) | (__kw_lo64 as u128)) as #ty_ident;
        },
        _ => quote! {
            let __kw_slot: usize = (((#idx_expr) ^ #slot_salt) & 3u64) as usize;
            __kw_mptr[__kw_slot].store(
                (#val_ident as u64) ^ #mem_mask,
                ::core::sync::atomic::Ordering::Relaxed,
            );
            let #val_ident: #ty_ident = (__kw_mptr[__kw_slot].load(::core::sync::atomic::Ordering::Relaxed) ^ #mem_mask) as #ty_ident;
        },
    }
}

fn parse_blindable_lit(expr: &Expr, ty: IntTy) -> Option<u128> {
    let bits = ty.bit_width()?;
    if bits < 16 {
        return None;
    }
    let li = match expr {
        Expr::Lit(el) => match &el.lit {
            Lit::Int(li) => li,
            _ => return None,
        },
        Expr::Paren(p) => return parse_blindable_lit(&p.expr, ty),
        Expr::Group(g) => return parse_blindable_lit(&g.expr, ty),
        _ => return None,
    };
    if !li.suffix().is_empty() && IntTy::from_name(li.suffix()) != Some(ty) {
        return None;
    }
    let val = li.base10_parse::<u128>().ok()?;
    if val < 0x100 {
        return None;
    }
    let max_val = match ty {
        IntTy::U16 => u16::MAX as u128,
        IntTy::U32 => u32::MAX as u128,
        IntTy::U64 => u64::MAX as u128,
        IntTy::U128 => u128::MAX,
        IntTy::I16 => i16::MAX as u128,
        IntTy::I32 => i32::MAX as u128,
        IntTy::I64 => i64::MAX as u128,
        IntTy::I128 => i128::MAX as u128,
        _ => return None,
    };
    if val > max_val {
        return None;
    }
    Some(val)
}

fn build_blinded_int_lit(ty: IntTy, val: u128, rng: &mut MacroRng) -> Expr {
    let bits = ty.bit_width().expect("fixed-width int type");
    let mask = if bits == 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    };
    let mask_a = ((((rng.next_u64() as u128) << 64) | (rng.next_u64() as u128)) | 1) & mask;
    let mask_b = ((((rng.next_u64() as u128) << 64) | (rng.next_u64() as u128)) | 1) & mask;
    let mut mul_m = ((((rng.next_u64() as u128) << 64) | (rng.next_u64() as u128)) | 1) & mask;
    if mul_m == 1 || mul_m == mask {
        mul_m = 3;
    }
    let inv_m = mod_inv_u128(mul_m) & mask;
    let enc = ((val ^ mask_a).wrapping_mul(mul_m).wrapping_add(mask_b)) & mask;

    let ty_ident = ty.ident();
    let enc_lit = ty.lit_tokens(enc);
    let mask_b_lit = ty.lit_tokens(mask_b);
    let inv_m_lit = ty.lit_tokens(inv_m);
    let mask_a_lit = ty.lit_tokens(mask_a);
    let wrapped = quote! {
        {
            let __kw_ce: #ty_ident = ::core::hint::black_box(#enc_lit);
            let __kw_cb: #ty_ident = ::core::hint::black_box(#mask_b_lit);
            let __kw_ci: #ty_ident = ::core::hint::black_box(#inv_m_lit);
            let __kw_ca: #ty_ident = ::core::hint::black_box(#mask_a_lit);
            ::core::hint::black_box(__kw_ce.wrapping_sub(__kw_cb).wrapping_mul(__kw_ci) ^ __kw_ca)
        }
    };
    syn::parse2(wrapped).expect("valid blinded literal expression")
}

fn strip_parens(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

fn blind_operand_if_lit(expr: &Expr, ty: IntTy, rng: &mut MacroRng) -> Expr {
    if let Some(val) = parse_blindable_lit(expr, ty) {
        build_blinded_int_lit(ty, val, rng)
    } else {
        strip_parens(expr).clone()
    }
}

fn build_mba_expr(op: MbaOp, ty: IntTy, lhs: &Expr, rhs: &Expr, rng: &mut MacroRng) -> Expr {
    let lhs_eff = blind_operand_if_lit(lhs, ty, rng);
    let rhs_eff = blind_operand_if_lit(rhs, ty, rng);
    let lhs = &lhs_eff;
    let rhs = &rhs_eff;
    let ty_ident = ty.ident();
    let k_raw = ((rng.next_u64() as u128) << 64) | (rng.next_u64() as u128);
    let k2_raw = ((rng.next_u64() as u128) << 64) | (rng.next_u64() as u128);
    let k_lit = ty.lit_tokens(k_raw);
    let k2_lit = ty.lit_tokens(k2_raw);
    let variant = (rng.next_u64() % 4) as u8;
    let d0 = rng.next_u64();
    let d1 = rng.next_u64();
    let d2 = rng.next_u64();
    let d3 = rng.next_u64();
    let in_salt = rng.next_odd_u64();
    let in_mask = rng.next_odd_u64();
    let in_mask_hi = rng.next_odd_u64();
    let out_salt = rng.next_odd_u64();
    let out_mask = rng.next_odd_u64();
    let out_mask_hi = rng.next_odd_u64();
    let l_ident = Ident::new("__kw_l", Span::call_site());
    let out_ident = Ident::new("__kw_out", Span::call_site());
    let in_bounce = emit_mem_bounce_tokens(
        ty,
        l_ident,
        quote! { __kw_r as u64 },
        in_salt,
        in_mask,
        in_mask_hi,
    );
    let out_bounce = emit_mem_bounce_tokens(
        ty,
        out_ident,
        quote! { (__kw_l as u64) ^ (__kw_r as u64) },
        out_salt,
        out_mask,
        out_mask_hi,
    );

    let core_body: TokenStream2 = match op {
        MbaOp::Add => match variant {
            0 => quote! {
                {
                    let __kw_k: #ty_ident = ::core::hint::black_box(#k_lit);
                    let __kw_b0: #ty_ident = ::core::hint::black_box(__kw_l ^ __kw_k);
                    let __kw_b1: #ty_ident = ::core::hint::black_box((__kw_l & __kw_k).wrapping_shl(1));
                    let __kw_t: #ty_ident = ::core::hint::black_box(__kw_b0.wrapping_add(__kw_b1));
                    let __kw_o: #ty_ident = ::core::hint::black_box(__kw_t | __kw_r);
                    let __kw_a: #ty_ident = ::core::hint::black_box(__kw_t & __kw_r);
                    ::core::hint::black_box(__kw_o.wrapping_add(__kw_a).wrapping_sub(__kw_k))
                }
            },
            1 => quote! {
                {
                    let __kw_k: #ty_ident = ::core::hint::black_box(#k_lit);
                    let __kw_x: #ty_ident = ::core::hint::black_box(__kw_l ^ __kw_r);
                    let __kw_a: #ty_ident = ::core::hint::black_box(__kw_l & __kw_r);
                    let __kw_o: #ty_ident = ::core::hint::black_box(__kw_l | __kw_r);
                    let __kw_nz: #ty_ident = ::core::hint::black_box(__kw_x & __kw_a)
                        .wrapping_mul(::core::hint::black_box(__kw_l ^ __kw_k));
                    ::core::hint::black_box(
                        __kw_o.wrapping_shl(1)
                            .wrapping_sub(__kw_x)
                            .wrapping_add(__kw_nz)
                    )
                }
            },
            2 => quote! {
                {
                    let __kw_z: #ty_ident = ::core::hint::black_box(#k_lit);
                    let __kw_t0: #ty_ident = ::core::hint::black_box(__kw_l ^ __kw_z);
                    let __kw_t1: #ty_ident = ::core::hint::black_box(__kw_r | __kw_z);
                    let __kw_t2: #ty_ident = ::core::hint::black_box(__kw_l & __kw_z);
                    let __kw_t3: #ty_ident = ::core::hint::black_box(__kw_r & !__kw_z);
                    let __kw_p: #ty_ident = ::core::hint::black_box(__kw_t0.wrapping_add(__kw_t2.wrapping_shl(1)));
                    let __kw_q: #ty_ident = ::core::hint::black_box(__kw_t1.wrapping_sub(__kw_z).wrapping_add(__kw_r & __kw_z));
                    let __kw_nz: #ty_ident = ::core::hint::black_box((__kw_t3 & __kw_z).wrapping_mul(__kw_p ^ __kw_z));
                    ::core::hint::black_box(__kw_p.wrapping_add(__kw_q).wrapping_sub(__kw_z).wrapping_add(__kw_nz))
                }
            },
            _ => {
                if let Some((m_lit, inv_lit)) = odd_pair_for_ty(ty, rng) {
                    quote! {
                        {
                            let __kw_m: #ty_ident = ::core::hint::black_box(#m_lit);
                            let __kw_inv: #ty_ident = ::core::hint::black_box(#inv_lit);
                            let __kw_ml: #ty_ident = ::core::hint::black_box(__kw_l.wrapping_mul(__kw_m));
                            let __kw_mr: #ty_ident = ::core::hint::black_box(__kw_r.wrapping_mul(__kw_m));
                            let __kw_x: #ty_ident = ::core::hint::black_box(__kw_ml ^ __kw_mr);
                            let __kw_a: #ty_ident = ::core::hint::black_box((__kw_ml & __kw_mr).wrapping_shl(1));
                            let __kw_s: #ty_ident = ::core::hint::black_box(__kw_x.wrapping_add(__kw_a));
                            ::core::hint::black_box(__kw_s.wrapping_mul(__kw_inv))
                        }
                    }
                } else {
                    quote! {
                        {
                            let __kw_k: #ty_ident = ::core::hint::black_box(#k_lit);
                            let __kw_b0: #ty_ident = ::core::hint::black_box(__kw_l ^ __kw_k);
                            let __kw_b1: #ty_ident = ::core::hint::black_box((__kw_l & __kw_k).wrapping_shl(1));
                            let __kw_t: #ty_ident = ::core::hint::black_box(__kw_b0.wrapping_add(__kw_b1));
                            let __kw_o: #ty_ident = ::core::hint::black_box(__kw_t | __kw_r);
                            let __kw_a: #ty_ident = ::core::hint::black_box(__kw_t & __kw_r);
                            ::core::hint::black_box(__kw_o.wrapping_add(__kw_a).wrapping_sub(__kw_k))
                        }
                    }
                }
            }
        },
        MbaOp::Sub => match variant {
            0 => quote! {
                {
                    let __kw_k: #ty_ident = ::core::hint::black_box(#k_lit);
                    let __kw_x: #ty_ident = ::core::hint::black_box(__kw_l ^ __kw_r);
                    let __kw_a: #ty_ident = ::core::hint::black_box(__kw_l & __kw_r);
                    let __kw_b: #ty_ident = ::core::hint::black_box((!__kw_l) & __kw_r);
                    let __kw_nz: #ty_ident = ::core::hint::black_box(__kw_x & __kw_a)
                        .wrapping_mul(::core::hint::black_box(__kw_r ^ __kw_k));
                    ::core::hint::black_box(__kw_x.wrapping_sub(__kw_b.wrapping_shl(1)).wrapping_add(__kw_nz))
                }
            },
            1 => quote! {
                {
                    let __kw_k: #ty_ident = ::core::hint::black_box(#k_lit);
                    let __kw_a0: #ty_ident = ::core::hint::black_box(__kw_l ^ __kw_k);
                    let __kw_a1: #ty_ident = ::core::hint::black_box((__kw_l & __kw_k).wrapping_shl(1));
                    let __kw_a: #ty_ident = ::core::hint::black_box(__kw_a0.wrapping_add(__kw_a1));
                    let __kw_b0: #ty_ident = ::core::hint::black_box(__kw_r | __kw_k);
                    let __kw_b1: #ty_ident = ::core::hint::black_box(__kw_r & __kw_k);
                    let __kw_b: #ty_ident = ::core::hint::black_box(__kw_b0.wrapping_add(__kw_b1));
                    ::core::hint::black_box(__kw_a.wrapping_sub(__kw_b))
                }
            },
            2 => quote! {
                {
                    let __kw_t0: #ty_ident = ::core::hint::black_box(__kw_l & !__kw_r);
                    let __kw_t1: #ty_ident = ::core::hint::black_box((!__kw_l) & __kw_r);
                    let __kw_nz: #ty_ident = ::core::hint::black_box(__kw_t0 & __kw_t1)
                        .wrapping_mul(::core::hint::black_box(#k_lit));
                    ::core::hint::black_box(__kw_t0.wrapping_sub(__kw_t1).wrapping_add(__kw_nz))
                }
            },
            _ => {
                if let Some((m_lit, inv_lit)) = odd_pair_for_ty(ty, rng) {
                    quote! {
                        {
                            let __kw_m: #ty_ident = ::core::hint::black_box(#m_lit);
                            let __kw_inv: #ty_ident = ::core::hint::black_box(#inv_lit);
                            let __kw_ml: #ty_ident = ::core::hint::black_box(__kw_l.wrapping_mul(__kw_m));
                            let __kw_mr: #ty_ident = ::core::hint::black_box(__kw_r.wrapping_mul(__kw_m));
                            let __kw_x: #ty_ident = ::core::hint::black_box(__kw_ml ^ __kw_mr);
                            let __kw_b: #ty_ident = ::core::hint::black_box(((!__kw_ml) & __kw_mr).wrapping_shl(1));
                            let __kw_d: #ty_ident = ::core::hint::black_box(__kw_x.wrapping_sub(__kw_b));
                            ::core::hint::black_box(__kw_d.wrapping_mul(__kw_inv))
                        }
                    }
                } else {
                    quote! {
                        {
                            let __kw_t0: #ty_ident = ::core::hint::black_box(__kw_l & !__kw_r);
                            let __kw_t1: #ty_ident = ::core::hint::black_box((!__kw_l) & __kw_r);
                            ::core::hint::black_box(__kw_t0.wrapping_sub(__kw_t1))
                        }
                    }
                }
            }
        },
        MbaOp::Mul => quote! {
            {
                let __kw_k1: #ty_ident = ::core::hint::black_box(#k_lit);
                let __kw_k2: #ty_ident = ::core::hint::black_box(#k2_lit);
                let __kw_lp: #ty_ident = ::core::hint::black_box(__kw_l.wrapping_add(__kw_k1));
                let __kw_rp: #ty_ident = ::core::hint::black_box(__kw_r.wrapping_add(__kw_k2));
                let __kw_p: #ty_ident = ::core::hint::black_box(__kw_lp.wrapping_mul(__kw_rp));
                let __kw_c1: #ty_ident = ::core::hint::black_box(__kw_k2.wrapping_mul(__kw_l));
                let __kw_c2: #ty_ident = ::core::hint::black_box(__kw_k1.wrapping_mul(__kw_r));
                let __kw_c3: #ty_ident = ::core::hint::black_box(__kw_k1.wrapping_mul(__kw_k2));
                ::core::hint::black_box(__kw_p.wrapping_sub(__kw_c1).wrapping_sub(__kw_c2).wrapping_sub(__kw_c3))
            }
        },
        MbaOp::Xor => match variant {
            0 => quote! {
                {
                    let __kw_k: #ty_ident = ::core::hint::black_box(#k_lit);
                    let __kw_o: #ty_ident = ::core::hint::black_box(__kw_l | __kw_r);
                    let __kw_a: #ty_ident = ::core::hint::black_box(__kw_l & __kw_r);
                    let __kw_t0: #ty_ident = ::core::hint::black_box(__kw_l & !__kw_r);
                    let __kw_t1: #ty_ident = ::core::hint::black_box((!__kw_l) & __kw_r);
                    let __kw_nz: #ty_ident = ::core::hint::black_box(__kw_t0 & __kw_t1)
                        .wrapping_mul(::core::hint::black_box(__kw_l ^ __kw_k));
                    ::core::hint::black_box(__kw_o.wrapping_sub(__kw_a) ^ __kw_nz)
                }
            },
            1 => quote! {
                {
                    let __kw_k: #ty_ident = ::core::hint::black_box(#k_lit);
                    let __kw_a: #ty_ident = ::core::hint::black_box(__kw_l ^ __kw_k);
                    let __kw_b: #ty_ident = ::core::hint::black_box(__kw_r ^ __kw_k);
                    let __kw_s: #ty_ident = ::core::hint::black_box(__kw_a.wrapping_add(__kw_b));
                    let __kw_c: #ty_ident = ::core::hint::black_box((__kw_a & __kw_b).wrapping_shl(1));
                    ::core::hint::black_box(__kw_s.wrapping_sub(__kw_c))
                }
            },
            2 => quote! {
                {
                    let __kw_k: #ty_ident = ::core::hint::black_box(#k_lit);
                    let __kw_a: #ty_ident = ::core::hint::black_box(__kw_l ^ __kw_k);
                    let __kw_b: #ty_ident = ::core::hint::black_box(__kw_r ^ __kw_k);
                    let __kw_o: #ty_ident = ::core::hint::black_box(__kw_a | __kw_b);
                    let __kw_d: #ty_ident = ::core::hint::black_box(__kw_a & __kw_b);
                    ::core::hint::black_box(__kw_o.wrapping_sub(__kw_d))
                }
            },
            _ => quote! {
                {
                    let __kw_t0: #ty_ident = ::core::hint::black_box(__kw_l & !__kw_r);
                    let __kw_t1: #ty_ident = ::core::hint::black_box((!__kw_l) & __kw_r);
                    ::core::hint::black_box(__kw_t0.wrapping_add(__kw_t1))
                }
            },
        },
        MbaOp::And => match variant {
            0 => quote! {
                {
                    let __kw_k: #ty_ident = ::core::hint::black_box(#k_lit);
                    let __kw_s: #ty_ident = ::core::hint::black_box(__kw_l.wrapping_add(__kw_r));
                    let __kw_o: #ty_ident = ::core::hint::black_box(__kw_l | __kw_r);
                    let __kw_x: #ty_ident = ::core::hint::black_box(__kw_l ^ __kw_r);
                    let __kw_a: #ty_ident = ::core::hint::black_box(__kw_l & __kw_r);
                    let __kw_nz: #ty_ident = ::core::hint::black_box(__kw_x & __kw_a)
                        .wrapping_mul(::core::hint::black_box(__kw_r ^ __kw_k));
                    ::core::hint::black_box(__kw_s.wrapping_sub(__kw_o).wrapping_add(__kw_nz))
                }
            },
            1 => quote! {
                {
                    let __kw_k: #ty_ident = ::core::hint::black_box(#k_lit);
                    let __kw_nl: #ty_ident = ::core::hint::black_box(!__kw_l);
                    let __kw_o: #ty_ident = ::core::hint::black_box(__kw_nl | __kw_r);
                    let __kw_nz: #ty_ident = ::core::hint::black_box((__kw_l & !__kw_r) & (__kw_nl & __kw_r))
                        .wrapping_mul(::core::hint::black_box(__kw_l ^ __kw_k));
                    ::core::hint::black_box(__kw_o.wrapping_sub(__kw_nl).wrapping_add(__kw_nz))
                }
            },
            _ => quote! {
                {
                    let __kw_o: #ty_ident = ::core::hint::black_box(__kw_l | __kw_r);
                    let __kw_x: #ty_ident = ::core::hint::black_box(__kw_l ^ __kw_r);
                    ::core::hint::black_box(__kw_o.wrapping_sub(__kw_x))
                }
            },
        },
        MbaOp::Or => match variant {
            0 => quote! {
                {
                    let __kw_k: #ty_ident = ::core::hint::black_box(#k_lit);
                    let __kw_s: #ty_ident = ::core::hint::black_box(__kw_l.wrapping_add(__kw_r));
                    let __kw_a: #ty_ident = ::core::hint::black_box(__kw_l & __kw_r);
                    let __kw_x: #ty_ident = ::core::hint::black_box(__kw_l ^ __kw_r);
                    let __kw_nz: #ty_ident = ::core::hint::black_box(__kw_x & __kw_a)
                        .wrapping_mul(::core::hint::black_box(__kw_l ^ __kw_k));
                    ::core::hint::black_box(__kw_s.wrapping_sub(__kw_a).wrapping_add(__kw_nz))
                }
            },
            1 => quote! {
                {
                    let __kw_k: #ty_ident = ::core::hint::black_box(#k_lit);
                    let __kw_d: #ty_ident = ::core::hint::black_box(__kw_l & !__kw_r);
                    let __kw_nz: #ty_ident = ::core::hint::black_box(__kw_d & ((!__kw_l) & __kw_r))
                        .wrapping_mul(::core::hint::black_box(__kw_r ^ __kw_k));
                    ::core::hint::black_box(__kw_d.wrapping_add(__kw_r).wrapping_add(__kw_nz))
                }
            },
            _ => quote! {
                {
                    let __kw_nl: #ty_ident = ::core::hint::black_box(!__kw_l);
                    let __kw_nr: #ty_ident = ::core::hint::black_box(!__kw_r);
                    let __kw_s: #ty_ident = ::core::hint::black_box(__kw_nl.wrapping_add(__kw_nr));
                    let __kw_o: #ty_ident = ::core::hint::black_box(__kw_nl | __kw_nr);
                    ::core::hint::black_box(!__kw_s.wrapping_sub(__kw_o))
                }
            },
        },
    };

    let wrapped = quote! {
        {
            let __kw_mem: [::core::sync::atomic::AtomicU64; 4] = [
                ::core::sync::atomic::AtomicU64::new(#d0),
                ::core::sync::atomic::AtomicU64::new(#d1),
                ::core::sync::atomic::AtomicU64::new(#d2),
                ::core::sync::atomic::AtomicU64::new(#d3),
            ];
            let __kw_mptr = ::core::hint::black_box(&__kw_mem);
            let __kw_l_in: #ty_ident = ::core::hint::black_box(#lhs);
            let __kw_r_in: #ty_ident = ::core::hint::black_box(#rhs);
            let __kw_l: #ty_ident = __kw_l_in;
            let __kw_r: #ty_ident = __kw_r_in;
            #in_bounce
            let __kw_out: #ty_ident = #core_body;
            #out_bounce
            ::core::hint::black_box(__kw_out)
        }
    };

    syn::parse2(wrapped).expect("valid generated MBA expression")
}

struct TypeEnv {
    scopes: Vec<HashMap<String, Option<IntTy>>>,
}

impl TypeEnv {
    fn new() -> Self {
        Self {
            scopes: vec![HashMap::new()],
        }
    }

    fn push(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop(&mut self) {
        self.scopes.pop();
    }

    fn bind(&mut self, name: String, ty: Option<IntTy>) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name, ty);
        }
    }

    fn lookup(&self, name: &str) -> Option<IntTy> {
        for scope in self.scopes.iter().rev() {
            if let Some(v) = scope.get(name) {
                return *v;
            }
        }
        None
    }

    fn bind_pat_unknown(&mut self, pat: &Pat) {
        match pat {
            Pat::Ident(pi) => {
                let n = pi.ident.to_string();
                if n != "_" {
                    self.bind(n, None);
                }
                if let Some((_, sub)) = &pi.subpat {
                    self.bind_pat_unknown(sub);
                }
            }
            Pat::Type(pt) => {
                let known = IntTy::from_type(&pt.ty);
                if let Pat::Ident(pi) = &*pt.pat {
                    if pi.by_ref.is_none() && pi.subpat.is_none() {
                        self.bind(pi.ident.to_string(), known);
                        return;
                    }
                }
                self.bind_pat_unknown(&pt.pat);
            }
            Pat::Tuple(pt) => {
                for p in &pt.elems {
                    self.bind_pat_unknown(p);
                }
            }
            Pat::TupleStruct(pts) => {
                for p in &pts.elems {
                    self.bind_pat_unknown(p);
                }
            }
            Pat::Struct(ps) => {
                for f in &ps.fields {
                    self.bind_pat_unknown(&f.pat);
                }
            }
            Pat::Slice(ps) => {
                for p in &ps.elems {
                    self.bind_pat_unknown(p);
                }
            }
            Pat::Reference(pr) => self.bind_pat_unknown(&pr.pat),
            Pat::Paren(pp) => self.bind_pat_unknown(&pp.pat),
            Pat::Or(po) => {
                for p in &po.cases {
                    self.bind_pat_unknown(p);
                }
            }
            _ => {}
        }
    }
}

fn is_unsuffixed_int_lit(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(el) => match &el.lit {
            Lit::Int(li) => li.suffix().is_empty(),
            _ => false,
        },
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => is_unsuffixed_int_lit(&u.expr),
        Expr::Paren(p) => is_unsuffixed_int_lit(&p.expr),
        Expr::Group(g) => is_unsuffixed_int_lit(&g.expr),
        _ => false,
    }
}

fn infer_expr_int_ty(expr: &Expr, env: &TypeEnv) -> Option<IntTy> {
    match expr {
        Expr::Lit(el) => match &el.lit {
            Lit::Int(li) => IntTy::from_name(li.suffix()),
            _ => None,
        },
        Expr::Path(ep) => {
            if ep.qself.is_none() && ep.path.leading_colon.is_none() && ep.path.segments.len() == 1
            {
                env.lookup(&ep.path.segments[0].ident.to_string())
            } else {
                None
            }
        }
        Expr::Cast(c) => IntTy::from_type(&c.ty),
        Expr::Paren(p) => infer_expr_int_ty(&p.expr, env),
        Expr::Group(g) => infer_expr_int_ty(&g.expr, env),
        Expr::Unary(u) => match u.op {
            syn::UnOp::Not(_) | syn::UnOp::Neg(_) => infer_expr_int_ty(&u.expr, env),
            _ => None,
        },
        Expr::Binary(b) => match b.op {
            BinOp::Add(_)
            | BinOp::Sub(_)
            | BinOp::Mul(_)
            | BinOp::Div(_)
            | BinOp::Rem(_)
            | BinOp::BitXor(_)
            | BinOp::BitAnd(_)
            | BinOp::BitOr(_) => {
                let lt = infer_expr_int_ty(&b.left, env);
                let rt = infer_expr_int_ty(&b.right, env);
                match (lt, rt) {
                    (Some(a), Some(c)) if a == c => Some(a),
                    (Some(a), None) if is_unsuffixed_int_lit(&b.right) => Some(a),
                    (None, Some(c)) if is_unsuffixed_int_lit(&b.left) => Some(c),
                    _ => None,
                }
            }
            BinOp::Shl(_) | BinOp::Shr(_) => infer_expr_int_ty(&b.left, env),
            _ => None,
        },
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            match m.as_str() {
                "wrapping_add" | "wrapping_sub" | "wrapping_mul" | "wrapping_div"
                | "wrapping_rem" | "wrapping_neg" | "wrapping_shl" | "wrapping_shr"
                | "saturating_add" | "saturating_sub" | "saturating_mul" | "rotate_left"
                | "rotate_right" | "swap_bytes" | "reverse_bits" | "abs" | "pow" => {
                    infer_expr_int_ty(&mc.receiver, env)
                }
                "count_ones" | "count_zeros" | "leading_zeros" | "trailing_zeros" => {
                    infer_expr_int_ty(&mc.receiver, env).map(|_| IntTy::U32)
                }
                _ => None,
            }
        }
        Expr::Block(eb) => {
            if let Some(Stmt::Expr(tail, None)) = eb.block.stmts.last() {
                infer_expr_int_ty(tail, env)
            } else {
                None
            }
        }
        Expr::Macro(em) => {
            let name = em
                .mac
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default();
            match name.as_str() {
                "obf_u32" => Some(IntTy::U32),
                "obf_u64" | "mod_hash" | "api_hash" => Some(IntTy::U64),
                _ => None,
            }
        }
        _ => None,
    }
}

fn match_operand_pair(lhs: &Expr, rhs: &Expr, env: &TypeEnv) -> Option<IntTy> {
    let lt = infer_expr_int_ty(lhs, env);
    let rt = infer_expr_int_ty(rhs, env);
    match (lt, rt) {
        (Some(a), Some(b)) if a == b => Some(a),
        (Some(a), None) if is_unsuffixed_int_lit(rhs) => Some(a),
        (None, Some(b)) if is_unsuffixed_int_lit(lhs) => Some(b),
        _ => None,
    }
}

fn rewrite_expr(expr: &mut Expr, env: &mut TypeEnv, rng: &mut MacroRng, emit_mba: bool) {
    match expr {
        Expr::Binary(b) => {
            let pair_ty = match_operand_pair(&b.left, &b.right, env);
            rewrite_expr(&mut b.left, env, rng, emit_mba);
            rewrite_expr(&mut b.right, env, rng, emit_mba);
            if !emit_mba {
                if let Some(ty) = pair_ty {
                    if !matches!(
                        b.op,
                        BinOp::Shl(_) | BinOp::Shr(_) | BinOp::ShlAssign(_) | BinOp::ShrAssign(_)
                    ) {
                        if let Some(val) = parse_blindable_lit(&b.left, ty) {
                            *b.left = build_blinded_int_lit(ty, val, rng);
                        }
                        if let Some(val) = parse_blindable_lit(&b.right, ty) {
                            *b.right = build_blinded_int_lit(ty, val, rng);
                        }
                    } else if let Some(val) = parse_blindable_lit(&b.left, ty) {
                        *b.left = build_blinded_int_lit(ty, val, rng);
                    }
                }
                return;
            }
            let mba_op = match b.op {
                BinOp::Add(_) => Some(MbaOp::Add),
                BinOp::Sub(_) => Some(MbaOp::Sub),
                BinOp::BitXor(_) => Some(MbaOp::Xor),
                BinOp::BitAnd(_) => Some(MbaOp::And),
                BinOp::BitOr(_) => Some(MbaOp::Or),
                BinOp::AddAssign(_)
                | BinOp::SubAssign(_)
                | BinOp::BitXorAssign(_)
                | BinOp::BitAndAssign(_)
                | BinOp::BitOrAssign(_) => {
                    if let Expr::Path(ep) = &*b.left {
                        if ep.qself.is_none()
                            && ep.path.leading_colon.is_none()
                            && ep.path.segments.len() == 1
                        {
                            if let Some(ty) =
                                pair_ty.or_else(|| match_operand_pair(&b.left, &b.right, env))
                            {
                                let op = match b.op {
                                    BinOp::AddAssign(_) => MbaOp::Add,
                                    BinOp::SubAssign(_) => MbaOp::Sub,
                                    BinOp::BitXorAssign(_) => MbaOp::Xor,
                                    BinOp::BitAndAssign(_) => MbaOp::And,
                                    _ => MbaOp::Or,
                                };
                                let rhs_new = build_mba_expr(op, ty, &b.left, &b.right, rng);
                                let lhs_clone = b.left.clone();
                                *expr = syn::parse2(quote! { #lhs_clone = #rhs_new })
                                    .expect("valid assign");
                            }
                        }
                    }
                    return;
                }
                _ => None,
            };
            if let Some(op) = mba_op {
                if let Some(ty) = pair_ty.or_else(|| match_operand_pair(&b.left, &b.right, env)) {
                    *expr = build_mba_expr(op, ty, &b.left, &b.right, rng);
                }
            } else if let Some(ty) = pair_ty {
                if !matches!(
                    b.op,
                    BinOp::Shl(_) | BinOp::Shr(_) | BinOp::ShlAssign(_) | BinOp::ShrAssign(_)
                ) {
                    if let Some(val) = parse_blindable_lit(&b.left, ty) {
                        *b.left = build_blinded_int_lit(ty, val, rng);
                    }
                    if let Some(val) = parse_blindable_lit(&b.right, ty) {
                        *b.right = build_blinded_int_lit(ty, val, rng);
                    }
                } else if let Some(val) = parse_blindable_lit(&b.left, ty) {
                    *b.left = build_blinded_int_lit(ty, val, rng);
                }
            }
        }
        Expr::MethodCall(mc) => {
            let pair_ty = if mc.args.len() == 1 {
                match_operand_pair(&mc.receiver, &mc.args[0], env)
            } else {
                None
            };
            rewrite_expr(&mut mc.receiver, env, rng, emit_mba);
            for arg in &mut mc.args {
                rewrite_expr(arg, env, rng, emit_mba);
            }
            if mc.args.len() == 1 {
                let m = mc.method.to_string();
                let op = match m.as_str() {
                    "wrapping_add" => Some(MbaOp::Add),
                    "wrapping_sub" => Some(MbaOp::Sub),
                    "wrapping_mul" => Some(MbaOp::Mul),
                    _ => None,
                };
                if let Some(ty) =
                    pair_ty.or_else(|| match_operand_pair(&mc.receiver, &mc.args[0], env))
                {
                    if emit_mba {
                        if let Some(op) = op {
                            *expr = build_mba_expr(op, ty, &mc.receiver, &mc.args[0], rng);
                        } else if matches!(
                            m.as_str(),
                            "saturating_add"
                                | "saturating_sub"
                                | "saturating_mul"
                                | "wrapping_div"
                                | "wrapping_rem"
                        ) {
                            if let Some(val) = parse_blindable_lit(&mc.args[0], ty) {
                                mc.args[0] = build_blinded_int_lit(ty, val, rng);
                            }
                        }
                    } else if op.is_some()
                        || matches!(
                            m.as_str(),
                            "saturating_add"
                                | "saturating_sub"
                                | "saturating_mul"
                                | "wrapping_div"
                                | "wrapping_rem"
                        )
                    {
                        if let Some(val) = parse_blindable_lit(&mc.args[0], ty) {
                            mc.args[0] = build_blinded_int_lit(ty, val, rng);
                        }
                    }
                }
            }
        }
        Expr::Block(eb) => {
            rewrite_block_inner(&mut eb.block, env, rng, emit_mba);
        }
        Expr::Unsafe(eu) => {
            rewrite_block_inner(&mut eu.block, env, rng, emit_mba);
        }
        Expr::If(ei) => {
            rewrite_expr(&mut ei.cond, env, rng, emit_mba);
            env.push();
            if let Expr::Let(el) = &*ei.cond {
                env.bind_pat_unknown(&el.pat);
            }
            rewrite_block_inner(&mut ei.then_branch, env, rng, emit_mba);
            env.pop();
            if let Some((_, eb)) = &mut ei.else_branch {
                rewrite_expr(eb, env, rng, emit_mba);
            }
        }
        Expr::While(ew) => {
            rewrite_expr(&mut ew.cond, env, rng, emit_mba);
            env.push();
            if let Expr::Let(el) = &*ew.cond {
                env.bind_pat_unknown(&el.pat);
            }
            rewrite_block_inner(&mut ew.body, env, rng, emit_mba);
            env.pop();
        }
        Expr::Loop(el) => {
            rewrite_block_inner(&mut el.body, env, rng, emit_mba);
        }
        Expr::ForLoop(ef) => {
            rewrite_expr(&mut ef.expr, env, rng, emit_mba);
            env.push();
            env.bind_pat_unknown(&ef.pat);
            rewrite_block_inner(&mut ef.body, env, rng, emit_mba);
            env.pop();
        }
        Expr::Match(em) => {
            rewrite_expr(&mut em.expr, env, rng, emit_mba);
            for arm in &mut em.arms {
                env.push();
                env.bind_pat_unknown(&arm.pat);
                if let Some((_, g)) = &mut arm.guard {
                    rewrite_expr(g, env, rng, emit_mba);
                }
                rewrite_expr(&mut arm.body, env, rng, emit_mba);
                env.pop();
            }
        }
        Expr::Assign(ea) => {
            rewrite_expr(&mut ea.left, env, rng, emit_mba);
            rewrite_expr(&mut ea.right, env, rng, emit_mba);
        }
        Expr::Call(ec) => {
            rewrite_expr(&mut ec.func, env, rng, emit_mba);
            for arg in &mut ec.args {
                rewrite_expr(arg, env, rng, emit_mba);
            }
        }
        Expr::Cast(ec) => rewrite_expr(&mut ec.expr, env, rng, emit_mba),
        Expr::Paren(ep) => rewrite_expr(&mut ep.expr, env, rng, emit_mba),
        Expr::Group(eg) => rewrite_expr(&mut eg.expr, env, rng, emit_mba),
        Expr::Unary(eu) => rewrite_expr(&mut eu.expr, env, rng, emit_mba),
        Expr::Try(et) => rewrite_expr(&mut et.expr, env, rng, emit_mba),
        Expr::Reference(er) => rewrite_expr(&mut er.expr, env, rng, emit_mba),
        Expr::Field(ef) => rewrite_expr(&mut ef.base, env, rng, emit_mba),
        Expr::Index(ei) => {
            rewrite_expr(&mut ei.expr, env, rng, emit_mba);
            rewrite_expr(&mut ei.index, env, rng, emit_mba);
        }
        Expr::Array(ea) => {
            for e in &mut ea.elems {
                rewrite_expr(e, env, rng, emit_mba);
            }
        }
        Expr::Tuple(et) => {
            for e in &mut et.elems {
                rewrite_expr(e, env, rng, emit_mba);
            }
        }
        Expr::Repeat(er) => {
            rewrite_expr(&mut er.expr, env, rng, emit_mba);
        }
        Expr::Return(er) => {
            if let Some(e) = &mut er.expr {
                rewrite_expr(e, env, rng, emit_mba);
            }
        }
        Expr::Break(eb) => {
            if let Some(e) = &mut eb.expr {
                rewrite_expr(e, env, rng, emit_mba);
            }
        }
        Expr::Struct(es) => {
            for f in &mut es.fields {
                rewrite_expr(&mut f.expr, env, rng, emit_mba);
            }
            if let Some(r) = &mut es.rest {
                rewrite_expr(r, env, rng, emit_mba);
            }
        }
        Expr::Range(er) => {
            if let Some(s) = &mut er.start {
                rewrite_expr(s, env, rng, emit_mba);
            }
            if let Some(e) = &mut er.end {
                rewrite_expr(e, env, rng, emit_mba);
            }
        }
        Expr::Let(el) => rewrite_expr(&mut el.expr, env, rng, emit_mba),
        Expr::Lit(el) => {
            if let Lit::Int(li) = &el.lit {
                if let Some(ty) = IntTy::from_name(li.suffix()) {
                    if let Some(val) = parse_blindable_lit(expr, ty) {
                        *expr = build_blinded_int_lit(ty, val, rng);
                    }
                }
            }
        }
        Expr::Closure(_)
        | Expr::Const(_)
        | Expr::Async(_)
        | Expr::Await(_)
        | Expr::Continue(_)
        | Expr::Infer(_)
        | Expr::Macro(_)
        | Expr::Path(_)
        | Expr::TryBlock(_)
        | Expr::Verbatim(_)
        | Expr::Yield(_) => {}
        _ => {}
    }
}

fn rewrite_block_inner(block: &mut Block, env: &mut TypeEnv, rng: &mut MacroRng, emit_mba: bool) {
    env.push();
    for stmt in &mut block.stmts {
        match stmt {
            Stmt::Local(local) => {
                let annot_ty = match &local.pat {
                    Pat::Type(pt) => IntTy::from_type(&pt.ty),
                    _ => None,
                };
                let mut inferred: Option<IntTy> = None;
                if let Some(init) = &mut local.init {
                    inferred = infer_expr_int_ty(&init.expr, env).or(annot_ty);
                    if let Some(ty) = annot_ty {
                        if let Some(val) = parse_blindable_lit(&init.expr, ty) {
                            *init.expr = build_blinded_int_lit(ty, val, rng);
                        } else {
                            rewrite_expr(&mut init.expr, env, rng, emit_mba);
                        }
                    } else {
                        rewrite_expr(&mut init.expr, env, rng, emit_mba);
                    }
                    if let Some((_, div)) = &mut init.diverge {
                        rewrite_expr(div, env, rng, emit_mba);
                    }
                }
                match &local.pat {
                    Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => {
                        let name = pi.ident.to_string();
                        if name != "_" {
                            env.bind(name, inferred);
                        }
                    }
                    Pat::Type(pt) => {
                        let annot = IntTy::from_type(&pt.ty).or(inferred);
                        if let Pat::Ident(pi) = &*pt.pat {
                            if pi.by_ref.is_none() && pi.subpat.is_none() {
                                let name = pi.ident.to_string();
                                if name != "_" {
                                    env.bind(name, annot);
                                }
                                continue;
                            }
                        }
                        env.bind_pat_unknown(&local.pat);
                    }
                    _ => env.bind_pat_unknown(&local.pat),
                }
            }
            Stmt::Expr(e, _) => rewrite_expr(e, env, rng, emit_mba),
            Stmt::Item(_) | Stmt::Macro(_) => {}
        }
    }
    env.pop();
}

pub fn rewrite_block_mba(sig: &Signature, block: &mut Block, rng: &mut MacroRng) {
    let mut env = TypeEnv::new();
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg {
            if let Pat::Ident(pi) = &*pt.pat {
                if pi.by_ref.is_none() && pi.subpat.is_none() {
                    env.bind(pi.ident.to_string(), IntTy::from_type(&pt.ty));
                }
            }
        }
    }
    rewrite_block_inner(block, &mut env, rng, true);
}

pub fn rewrite_block_literals_only(sig: &Signature, block: &mut Block, rng: &mut MacroRng) {
    let mut env = TypeEnv::new();
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg {
            if let Pat::Ident(pi) = &*pt.pat {
                if pi.by_ref.is_none() && pi.subpat.is_none() {
                    env.bind(pi.ident.to_string(), IntTy::from_type(&pt.ty));
                }
            }
        }
    }
    rewrite_block_inner(block, &mut env, rng, false);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mod_inv_u128_exact_across_widths() {
        for bits in [8u32, 16, 32, 64, 128] {
            let mask = if bits == 128 {
                u128::MAX
            } else {
                (1u128 << bits) - 1
            };
            for sample in [3u128, 7, 13, 0x9E37_79B9_7F4A_7C15, 0xDEAD_BEEF_CAFE_BABF] {
                let m = (sample | 1) & mask;
                let inv = mod_inv_u128(m) & mask;
                assert_eq!((m.wrapping_mul(inv)) & mask, 1);
            }
        }
    }

    #[test]
    fn mba_rewriter_transforms_typed_ops_and_skips_generic() {
        let mut f: syn::ItemFn = syn::parse_quote! {
            fn calc(a: u64, b: u64) -> u64 {
                let x = a + b;
                let y = x ^ 0x55AA;
                let z = (y & a) | (b - 1);
                z
            }
        };
        let before = quote::ToTokens::to_token_stream(&f.block).to_string();
        let mut rng = MacroRng::for_callsite("mba_test", b"calc", 1, 1);
        rewrite_block_mba(&f.sig, &mut f.block, &mut rng);
        let after = quote::ToTokens::to_token_stream(&f.block).to_string();
        assert_ne!(before, after);
        assert!(after.contains("__kw_l"));
        assert!(after.contains("AtomicU64"));
        assert!(after.contains("Relaxed"));

        let mut g: syn::ItemFn = syn::parse_quote! {
            fn gen_add<T: core::ops::Add<Output = T>>(a: T, b: T) -> T {
                a + b
            }
        };
        let g_before = quote::ToTokens::to_token_stream(&g.block).to_string();
        rewrite_block_mba(&g.sig, &mut g.block, &mut rng);
        let g_after = quote::ToTokens::to_token_stream(&g.block).to_string();
        assert_eq!(g_before, g_after);
    }
}
