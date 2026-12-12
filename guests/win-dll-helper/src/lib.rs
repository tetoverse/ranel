#![no_std]

use core::ffi::c_void;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, Ordering};

#[no_mangle]
pub static _fltused: i32 = 0;

#[no_mangle]
pub extern "C" fn __CxxFrameHandler3() -> i32 {
    0
}

#[no_mangle]
pub unsafe extern "C" fn memset(dst: *mut c_void, val: i32, count: usize) -> *mut c_void {
    let dst_u8 = dst as *mut u8;
    let mut i = 0;
    while i < count {
        unsafe { core::ptr::write_volatile(dst_u8.add(i), val as u8) };
        i += 1;
    }
    dst
}

#[no_mangle]
pub unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, count: usize) -> *mut c_void {
    let dst_u8 = dst as *mut u8;
    let src_u8 = src as *const u8;
    let mut i = 0;
    while i < count {
        let b = unsafe { core::ptr::read_volatile(src_u8.add(i)) };
        unsafe { core::ptr::write_volatile(dst_u8.add(i), b) };
        i += 1;
    }
    dst
}

#[no_mangle]
pub unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, count: usize) -> i32 {
    let a_u8 = a as *const u8;
    let b_u8 = b as *const u8;
    let mut i = 0;
    while i < count {
        let av = unsafe { core::ptr::read_volatile(a_u8.add(i)) };
        let bv = unsafe { core::ptr::read_volatile(b_u8.add(i)) };
        if av != bv {
            return (av as i32) - (bv as i32);
        }
        i += 1;
    }
    0
}

#[link(name = "kernel32")]
extern "system" {
    fn IsDebuggerPresent() -> u32;
}

static ATTACHED: AtomicU32 = AtomicU32::new(0);

#[no_mangle]
pub extern "system" fn DllMain(_hinst: *mut c_void, reason: u32, _reserved: *mut c_void) -> u32 {
    if reason == 1 {
        ATTACHED.store(1, Ordering::SeqCst);
    }
    1
}

#[no_mangle]
pub extern "system" fn helper_add(a: i32, b: i32) -> i32 {
    a + b + 100
}

#[no_mangle]
pub extern "system" fn helper_was_attached() -> u32 {
    ATTACHED.load(Ordering::SeqCst)
}

#[no_mangle]
pub extern "system" fn helper_probe_debug() -> u32 {
    unsafe { IsDebuggerPresent() }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}
