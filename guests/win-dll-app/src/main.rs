#![no_std]
#![no_main]

use core::ffi::c_void;
use core::panic::PanicInfo;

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
    fn GetStdHandle(nStdHandle: u32) -> *mut c_void;
    fn WriteFile(
        hFile: *mut c_void,
        lpBuffer: *const u8,
        nNumberOfBytesToWrite: u32,
        lpNumberOfBytesWritten: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> i32;
    fn LoadLibraryA(lpLibFileName: *const u8) -> *mut c_void;
    fn GetProcAddress(hModule: *mut c_void, lpProcName: *const u8) -> *mut c_void;
    fn RtlLookupFunctionEntry(
        ControlPc: u64,
        ImageBase: *mut u64,
        HistoryTable: *mut c_void,
    ) -> *const c_void;
    fn ExitProcess(uExitCode: u32) -> !;
}

#[link(name = "ranel_guest_dll_helper.dll")]
extern "system" {
    fn helper_add(a: i32, b: i32) -> i32;
}

fn write_stdout(s: &[u8]) {
    unsafe {
        let h = GetStdHandle((-11i32) as u32);
        let mut written = 0u32;
        WriteFile(h, s.as_ptr(), s.len() as u32, &mut written, core::ptr::null_mut());
    }
}

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    write_stdout(b"[win-dll-app] testing static PE32+ DLL import...\n");
    let static_sum = unsafe { helper_add(20, 22) };
    if static_sum != 142 {
        write_stdout(b"[win-dll-app] FAIL: static helper_add != 142\n");
        unsafe { ExitProcess(1) };
    }

    write_stdout(b"[win-dll-app] testing runtime LoadLibraryA + GetProcAddress...\n");
    let hmod = unsafe { LoadLibraryA(b"helper2.dll\0".as_ptr()) };
    if hmod.is_null() {
        write_stdout(b"[win-dll-app] FAIL: LoadLibraryA(helper2.dll) returned NULL\n");
        unsafe { ExitProcess(2) };
    }

    let p_attached = unsafe { GetProcAddress(hmod, b"helper_was_attached\0".as_ptr()) };
    let p_add = unsafe { GetProcAddress(hmod, b"helper_add\0".as_ptr()) };
    let p_dbg = unsafe { GetProcAddress(hmod, b"helper_probe_debug\0".as_ptr()) };
    if p_attached.is_null() || p_add.is_null() || p_dbg.is_null() {
        write_stdout(b"[win-dll-app] FAIL: GetProcAddress returned NULL\n");
        unsafe { ExitProcess(3) };
    }

    let fn_attached: extern "system" fn() -> u32 = unsafe { core::mem::transmute(p_attached) };
    let fn_add: extern "system" fn(i32, i32) -> i32 = unsafe { core::mem::transmute(p_add) };
    let fn_dbg: extern "system" fn() -> u32 = unsafe { core::mem::transmute(p_dbg) };

    if fn_attached() != 1 {
        write_stdout(b"[win-dll-app] FAIL: DllMain(DLL_PROCESS_ATTACH) did not run\n");
        unsafe { ExitProcess(4) };
    }
    if fn_add(40, 59) != 199 {
        write_stdout(b"[win-dll-app] FAIL: dynamic helper_add != 199\n");
        unsafe { ExitProcess(5) };
    }
    let _dbg = fn_dbg();

    let mut img_base = 0u64;
    let rf = unsafe {
        RtlLookupFunctionEntry(
            mainCRTStartup as *const c_void as u64,
            &mut img_base,
            core::ptr::null_mut(),
        )
    };
    if rf.is_null() || img_base == 0 {
        write_stdout(b"[win-dll-app] FAIL: RtlLookupFunctionEntry returned NULL\n");
        unsafe { ExitProcess(6) };
    }

    write_stdout(b"[win-dll-app] ALL CHECKS PASSED\n");
    unsafe { ExitProcess(0) };
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}
