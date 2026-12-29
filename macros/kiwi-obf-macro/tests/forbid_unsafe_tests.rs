#![forbid(unsafe_code)]

use kiwi_obf_macro::{
    api_hash, kiwi_obf, mod_hash, obf_bytes, obf_cstr, obf_opaque_false, obf_opaque_true, obf_u32,
    obf_u64, obf_wstr,
};

#[kiwi_obf]
fn safe_flattened(a: u32, b: u32) -> u32 {
    let x = a.wrapping_add(b);
    let mut y = x.wrapping_mul(5);
    y ^= 0x1337;
    y.wrapping_sub(a)
}

#[kiwi_obf(heavy)]
fn safe_heavy_single(x: u64) -> u64 {
    x.rotate_left(13) ^ 0xA5A5_5A5A_1234_5678
}

#[kiwi_obf]
fn safe_elided_lifetime(s: &str) -> &str {
    s.trim()
}

#[kiwi_obf]
fn safe_impl_trait(n: u32) -> impl Iterator<Item = u32> {
    1..=n
}

#[test]
fn forbid_unsafe_code_compatibility() {
    assert_eq!(
        safe_flattened(7, 11),
        ((18u32 * 5) ^ 0x1337).wrapping_sub(7)
    );
    assert_eq!(
        safe_heavy_single(0x1122_3344_5566_7788),
        0x1122_3344_5566_7788_u64.rotate_left(13) ^ 0xA5A5_5A5A_1234_5678
    );
    assert_eq!(safe_elided_lifetime("  kiwi  "), "kiwi");
    assert_eq!(safe_impl_trait(4).collect::<Vec<_>>(), vec![1, 2, 3, 4]);

    assert_eq!(obf_bytes!(b"safe"), *b"safe");
    assert_eq!(obf_bytes!([9, 8, 7]), [9u8, 8, 7]);
    assert_eq!(obf_cstr!("safe"), *b"safe\0");
    assert_eq!(obf_wstr!("ab"), [b'a' as u16, b'b' as u16, 0]);
    assert_eq!(obf_u32!(0x1F), 0x1F);
    assert_eq!(obf_u64!(0x0010_0010), 0x0010_0010);
    assert!(obf_opaque_true!());
    assert!(!obf_opaque_false!());
    #[allow(deprecated)]
    {
        assert_eq!(mod_hash!("Kernel32.dll"), mod_hash!("kernel32.dll"));
        assert_ne!(api_hash!("GetTickCount"), api_hash!("gettickcount"));
    }
}
