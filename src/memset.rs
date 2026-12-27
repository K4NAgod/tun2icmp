//! A replacement for the `memset` that zig links into static binaries.
//!
//! It fills a few bytes per nanosecond, and `gotatun-noise` clears a buffer for
//! every packet it encrypts, so it took as much time as the encryption. The string
//! instruction is an order of magnitude faster on any CPU of the last decade.

use std::arch::asm;
use std::ffi::{c_int, c_void};

/// # Safety
///
/// As for the C function: `dest` must be valid for writing `n` bytes.
#[unsafe(no_mangle)]
unsafe extern "C" fn memset(dest: *mut c_void, byte: c_int, n: usize) -> *mut c_void {
    // SAFETY: the instruction writes exactly the n bytes the caller vouches for, and
    // the ABI guarantees that the direction flag is clear.
    unsafe {
        asm!(
            "rep stosb",
            inout("rcx") n => _,
            inout("rdi") dest => _,
            in("al") byte as u8,
            options(nostack, preserves_flags)
        );
    }
    dest
}
