use kiwi_obf_macro::kiwi_obf;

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
