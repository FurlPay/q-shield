// Intentionally vulnerable test fixture for Q-SHIELD pattern rules.
// Lexical sample only; this file is not part of any crate build.

static mut COUNTER: u32 = 0;

pub fn reinterpret(raw: &[u8]) -> u64 {
    let value = unsafe { std::mem::transmute::<[u8; 8], u64>(*array_ref!(raw, 0, 8)) };
    value
}

pub fn rebuild(ptr: *const u8, len: usize) -> &'static [u8] {
    let slice = std::slice::from_raw_parts(ptr, len);
    slice
}

pub fn unchecked(raw: Option<u64>) -> u64 {
    let parsed = raw.unwrap();
    let masked = parsed.expect("always present");
    masked
}

pub fn cast(input: usize) -> *mut u8 {
    input as *mut u8
}

pub fn next() -> u32 {
    unsafe {
        COUNTER += 1;
        COUNTER
    }
}
