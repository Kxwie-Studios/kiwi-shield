use kiwi_obf_macro::{
    api_hash, kiwi_obf, mod_hash, obf_bytes, obf_cstr, obf_opaque_false, obf_opaque_true, obf_u32,
    obf_u64, obf_wstr,
};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, RawWaker, RawWakerVTable, Waker};

#[kiwi_obf]
fn consume_and_format(name: String, multiplier: u32) -> String {
    if multiplier == 0 {
        return String::from("zero");
    }
    format!("{name}:{multiplier}")
}

#[kiwi_obf]
unsafe fn read_ptr_val(ptr: *const u32) -> u32 {
    *ptr
}

#[kiwi_obf]
fn generic_sum<T: core::ops::Add<Output = T>>(a: T, b: T) -> T {
    a + b
}

#[kiwi_obf]
fn multi_stmt_ordered_pipeline(seed: u32, trace: &mut Vec<u32>) -> u32 {
    trace.push(1);
    let a = seed.wrapping_add(10);
    trace.push(2);
    let mut b = a.wrapping_mul(3);
    trace.push(3);
    b = b.wrapping_add(7);
    if b == 37 {
        trace.push(99);
        return 777;
    }
    trace.push(4);
    let c = b ^ 0x5A;
    trace.push(5);
    c.wrapping_add(a)
}

#[kiwi_obf(heavy)]
fn heavy_multi_stmt_pipeline(x: u64, y: u64) -> u64 {
    let a = x.wrapping_mul(13);
    let mut b = a ^ y.rotate_left(7);
    b = b.wrapping_add(0x1234);
    let c = b.wrapping_sub(x);
    c ^ a
}

#[kiwi_obf]
fn parse_and_sum_try_op(lhs: &str, rhs: &str) -> Result<u32, core::num::ParseIntError> {
    let a: u32 = lhs.parse()?;
    let b: u32 = rhs.parse()?;
    let total = a.wrapping_add(b);
    Ok(total)
}

#[kiwi_obf]
fn option_try_op(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    let x = a?;
    let y = b?;
    Some(x.wrapping_mul(y))
}

#[kiwi_obf]
fn unit_multi_stmt(out: &mut Vec<&'static str>) {
    let first = "alpha";
    out.push(first);
    let second = "beta";
    out.push(second);
    out.push("gamma");
}

#[kiwi_obf]
fn always_returns_semi(x: u32) -> u32 {
    let y = x.wrapping_add(5);
    if y > 10 {
        return y.wrapping_mul(2);
    }
    return y.wrapping_add(1);
}

struct Holder {
    label: String,
    items: Vec<u32>,
}

impl Holder {
    #[kiwi_obf]
    fn label_ref(&self) -> &str {
        if self.label.is_empty() {
            return "<empty>";
        }
        self.label.as_str()
    }

    #[kiwi_obf]
    fn label_mut(&mut self) -> &mut str {
        self.label.as_mut_str()
    }

    #[kiwi_obf(heavy)]
    fn borrowed_iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.items.iter().copied().map(|v| v.wrapping_add(1))
    }

    #[kiwi_obf]
    fn multi_stmt_with_self(&self, bonus: u32) -> u32 {
        let base = self.items.len() as u32;
        let scaled = base.wrapping_mul(10);
        scaled.wrapping_add(bonus)
    }
}

#[kiwi_obf]
fn make_range_iter(n: u32) -> impl Iterator<Item = u32> {
    (0..n).map(|i| i * 2)
}

#[kiwi_obf]
async fn async_double(v: u32) -> u32 {
    async fn inner(x: u32) -> u32 {
        x.wrapping_add(4)
    }
    let step1 = inner(v).await;
    step1.wrapping_mul(2)
}

fn block_on_ready<F: Future>(mut fut: F) -> F::Output {
    unsafe fn noop_clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTABLE)
    }
    unsafe fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(noop_clone, noop, noop, noop);
    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = unsafe { Pin::new_unchecked(&mut fut) };
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("future was not immediately ready"),
    }
}

fn ref_fnv1a_64_exact(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn ref_fnv1a_64_ascii_lower(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for mut b in s.bytes() {
        if b.is_ascii_uppercase() {
            b += 32;
        }
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[test]
fn kiwi_obf_handles_owned_values_and_early_returns() {
    assert_eq!(consume_and_format(String::from("shield"), 3), "shield:3");
    assert_eq!(consume_and_format(String::from("shield"), 0), "zero");
}

#[test]
fn kiwi_obf_handles_unsafe_and_generic_functions() {
    let val = 42u32;
    assert_eq!(unsafe { read_ptr_val(&val) }, 42);
    assert_eq!(generic_sum(19u64, 23u64), 42u64);
}

#[test]
fn kiwi_obf_statement_flattening_preserves_exact_order_and_early_return() {
    let mut trace_normal = Vec::new();
    let res_normal = multi_stmt_ordered_pipeline(5, &mut trace_normal);
    assert_eq!(trace_normal, vec![1, 2, 3, 4, 5]);

    assert_eq!(res_normal, ((52u32 ^ 0x5A) + 15));

    let mut trace_early = Vec::new();

    let res_early = multi_stmt_ordered_pipeline(0, &mut trace_early);
    assert_eq!(trace_early, vec![1, 2, 3, 99]);
    assert_eq!(res_early, 777);

    let mut unit_trace = Vec::new();
    unit_multi_stmt(&mut unit_trace);
    assert_eq!(unit_trace, vec!["alpha", "beta", "gamma"]);

    assert_eq!(always_returns_semi(2), 8);
    assert_eq!(always_returns_semi(8), 26);
}

#[test]
fn kiwi_obf_heavy_mode_and_try_operator() {
    let x = 0x1122_3344_u64;
    let y = 0x5566_7788_u64;
    let expected = {
        let a = x.wrapping_mul(13);
        let b = (a ^ y.rotate_left(7)).wrapping_add(0x1234);
        b.wrapping_sub(x) ^ a
    };
    assert_eq!(heavy_multi_stmt_pipeline(x, y), expected);

    assert_eq!(parse_and_sum_try_op("19", "23").unwrap(), 42);
    assert!(parse_and_sum_try_op("nope", "23").is_err());
    assert!(parse_and_sum_try_op("19", "bad").is_err());

    assert_eq!(option_try_op(Some(6), Some(7)), Some(42));
    assert_eq!(option_try_op(None, Some(7)), None);
    assert_eq!(option_try_op(Some(6), None), None);
}

#[test]
fn kiwi_obf_supports_elided_lifetimes_impl_trait_and_async() {
    let mut h = Holder {
        label: String::from("kiwi-shield"),
        items: vec![10, 20, 30],
    };
    assert_eq!(h.label_ref(), "kiwi-shield");
    h.label_mut().make_ascii_uppercase();
    assert_eq!(h.label_ref(), "KIWI-SHIELD");
    assert_eq!(h.multi_stmt_with_self(5), 35);

    let borrowed: Vec<u32> = h.borrowed_iter().collect();
    assert_eq!(borrowed, vec![11, 21, 31]);

    let range_vals: Vec<u32> = make_range_iter(5).collect();
    assert_eq!(range_vals, vec![0, 2, 4, 6, 8]);

    let empty_h = Holder {
        label: String::new(),
        items: Vec::new(),
    };
    assert_eq!(empty_h.label_ref(), "<empty>");

    assert_eq!(block_on_ready(async_double(17)), 42);
}

#[test]
fn obf_bytes_supports_array_and_byte_string_literals() {
    let from_bstr = obf_bytes!(b"hello");
    assert_eq!(from_bstr, *b"hello");

    let from_arr = obf_bytes!([1, 2, 3]);
    assert_eq!(from_arr, [1u8, 2, 3]);

    let from_hex = obf_bytes!([0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(from_hex, [0xde, 0xad, 0xbe, 0xef]);

    let from_repeat = obf_bytes!([0x7Au8; 6]);
    assert_eq!(from_repeat, [0x7Au8; 6]);

    let empty_arr = obf_bytes!([]);
    assert_eq!(empty_arr, [0u8; 0]);

    let empty_bstr = obf_bytes!(b"");
    assert_eq!(empty_bstr, [0u8; 0]);
}

#[test]
fn obf_wstr_produces_exact_utf16_nul_terminated() {
    let w = obf_wstr!("ntdll.dll");
    let expected: Vec<u16> = "ntdll.dll".encode_utf16().chain(Some(0u16)).collect();
    assert_eq!(w.as_slice(), expected.as_slice());
    assert_eq!(*w.last().unwrap(), 0u16);

    let empty = obf_wstr!("");
    assert_eq!(empty, [0u16]);

    let unicode = obf_wstr!("Kiwi\u{1F95D}");
    let expected_u: Vec<u16> = "Kiwi\u{1F95D}".encode_utf16().chain(Some(0u16)).collect();
    assert_eq!(unicode.as_slice(), expected_u.as_slice());
}

#[test]
fn obf_cstr_produces_exact_utf8_nul_terminated() {
    let c = obf_cstr!("NtQueryInformationProcess");
    assert_eq!(c.as_slice(), b"NtQueryInformationProcess\0");
    assert_eq!(*c.last().unwrap(), 0u8);

    let empty = obf_cstr!("");
    assert_eq!(empty, [0u8]);
}

#[test]
fn obf_u32_and_obf_u64_reconstruct_all_boundary_values() {
    assert_eq!(obf_u32!(0x7FFE02D4), 0x7FFE_02D4_u32);
    assert_eq!(obf_u32!(0), 0u32);
    assert_eq!(obf_u32!(1), 1u32);
    assert_eq!(obf_u32!(u32::MIN), u32::MIN);
    assert_eq!(obf_u32!(u32::MAX), u32::MAX);
    assert_eq!(obf_u32!(0x1E), 0x1Eu32);

    assert_eq!(obf_u64!(0xDEADBEEF_CAFEBABE), 0xDEAD_BEEF_CAFE_BABE_u64);
    assert_eq!(obf_u64!(0), 0u64);
    assert_eq!(obf_u64!(1), 1u64);
    assert_eq!(obf_u64!(u64::MIN), u64::MIN);
    assert_eq!(obf_u64!(u64::MAX), u64::MAX);
}

#[test]
fn obf_opaque_predicates_always_evaluate_correctly() {
    macro_rules! check_batch {
        () => {{
            assert!(obf_opaque_true!());
            assert!(obf_opaque_true!());
            assert!(obf_opaque_true!());
            assert!(obf_opaque_true!());
            assert!(!obf_opaque_false!());
            assert!(!obf_opaque_false!());
            assert!(!obf_opaque_false!());
            assert!(!obf_opaque_false!());
        }};
    }
    check_batch!();
    check_batch!();
    check_batch!();
    check_batch!();
}

#[test]
#[allow(deprecated)]
fn mod_hash_and_api_hash_fnv1a_parity() {
    const NTDLL_LOWER: u64 = mod_hash!("ntdll.dll");
    const NTDLL_UPPER: u64 = mod_hash!("NTDLL.DLL");
    const NTDLL_MIXED: u64 = mod_hash!("NtDlL.dLl");
    assert_eq!(NTDLL_LOWER, NTDLL_UPPER);
    assert_eq!(NTDLL_LOWER, NTDLL_MIXED);
    assert_eq!(NTDLL_LOWER, ref_fnv1a_64_ascii_lower("ntdll.dll"));

    const API_EXACT: u64 = api_hash!("NtQueryInformationProcess");
    const API_LOWER: u64 = api_hash!("ntqueryinformationprocess");
    assert_ne!(API_EXACT, API_LOWER);
    assert_eq!(API_EXACT, ref_fnv1a_64_exact("NtQueryInformationProcess"));
    assert_eq!(API_LOWER, ref_fnv1a_64_exact("ntqueryinformationprocess"));
}

#[kiwi_obf]
fn borrowed_iter_copied_compiles_cleanly(items: Vec<u32>) -> u32 {
    let copied = items.iter().copied();
    copied.sum()
}

#[kiwi_obf(strict)]
fn strict_flattened_with_use_item(a: u32, b: u32) -> u32 {
    use core::num::Wrapping;
    let x = Wrapping(a) + Wrapping(b);
    let y = x.0.rotate_left(3);
    y ^ 0x55AA
}

#[test]
fn kiwi_obf_handles_borrowing_copied_and_strict_with_items() {
    assert_eq!(borrowed_iter_copied_compiles_cleanly(vec![10, 20, 12]), 42);
    assert_eq!(
        strict_flattened_with_use_item(5, 7),
        (12u32.rotate_left(3)) ^ 0x55AA
    );
}

#[kiwi_obf(strict)]
unsafe fn strict_unsafe_fn_cfg(ptr: *const u64, count: usize) -> u64 {
    let mut acc = obf_u64!(0x1337_CAFE_0001_0002);
    let mut i = 0usize;
    while i < count {
        let val = *ptr.add(i);
        if (i & 1) == 0 {
            acc = acc.wrapping_add(val);
        } else {
            acc ^= val.rotate_left(7);
        }
        i += 1;
    }
    acc
}

#[kiwi_obf(strict)]
fn strict_unsafe_block_and_borrows(data: &[u32]) -> u32 {
    let mut buf = data.to_vec();
    let ptr = buf.as_ptr();
    let first = unsafe {
        let head = *ptr;
        let doubled = head.wrapping_mul(2);
        doubled.wrapping_add(1)
    };
    let slice = &buf[1..];
    let tail_sum: u32 = slice.iter().copied().sum();
    buf.push(first);
    first.wrapping_add(tail_sum).wrapping_add(buf.len() as u32)
}

#[kiwi_obf(heavy, strict)]
fn strict_heavy_nested_loop_and_branches(limit: u64) -> u64 {
    let mut acc = 0u64;
    let mut i = 0u64;
    loop {
        if i >= limit {
            break;
        }
        i += 1;
        if i == 3 {
            continue;
        }
        if (i & 1) == 0 {
            acc = acc.wrapping_add(i * 5);
        } else {
            acc ^= i.wrapping_add(11);
        }
    }
    acc
}

#[kiwi_obf(strict, mba)]
fn strict_mba_all_ops(a: u64, b: u64, c: i32, d: i32) -> (u64, i32) {
    let s1 = a.wrapping_add(b);
    let s2 = s1.wrapping_sub(b ^ 0x55AA_33CC_u64);
    let s3 = (s2 & a) | (b ^ 0x1234_u64);
    let s4 = s3.wrapping_mul(a | 1);
    let mut r = s4;
    r ^= a;
    let x1 = c.wrapping_add(d);
    let x2 = x1.wrapping_sub(d);
    let x3 = (x2 ^ c) | (x1 & d);
    let x4 = x3.wrapping_mul(c | 1);
    (r, x4)
}

#[test]
fn v2_strict_cfg_unsafe_loops_borrows_and_mba() {
    let arr = [10u64, 20, 30, 40];
    let mut exp_u = 0x1337_CAFE_0001_0002u64;
    for (i, &v) in arr.iter().enumerate() {
        if (i & 1) == 0 {
            exp_u = exp_u.wrapping_add(v);
        } else {
            exp_u ^= v.rotate_left(7);
        }
    }
    assert_eq!(
        unsafe { strict_unsafe_fn_cfg(arr.as_ptr(), arr.len()) },
        exp_u
    );

    let data = [5u32, 10, 20];
    assert_eq!(strict_unsafe_block_and_borrows(&data), (5 * 2 + 1) + 30 + 4);

    let mut exp_loop = 0u64;
    for i in 1..=8u64 {
        if i == 3 {
            continue;
        }
        if (i & 1) == 0 {
            exp_loop = exp_loop.wrapping_add(i * 5);
        } else {
            exp_loop ^= i.wrapping_add(11);
        }
    }
    assert_eq!(strict_heavy_nested_loop_and_branches(8), exp_loop);

    for (a, b, c, d) in [
        (0u64, 0u64, 0i32, 0i32),
        (u64::MAX, 1u64, i32::MIN, -1i32),
        (0xDEAD_BEEF_CAFE_BABE, 0x1234_5678_9ABC_DEF0, i32::MAX, 42),
        (0x8000_0000_0000_0001, 0x7FFF_FFFF_FFFF_FFFF, -12345, 67890),
    ] {
        let s1 = a.wrapping_add(b);
        let s2 = s1.wrapping_sub(b ^ 0x55AA_33CC_u64);
        let s3 = (s2 & a) | (b ^ 0x1234_u64);
        let s4 = s3.wrapping_mul(a | 1);
        let r = s4 ^ a;
        let x1 = c.wrapping_add(d);
        let x2 = x1.wrapping_sub(d);
        let x3 = (x2 ^ c) | (x1 & d);
        let x4 = x3.wrapping_mul(c | 1);
        assert_eq!(strict_mba_all_ops(a, b, c, d), (r, x4));
    }
}
