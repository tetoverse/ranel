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

const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const CREATE_ALWAYS: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_READWRITE: u32 = 0x04;
const INVALID_HANDLE_VALUE: isize = -1;

#[link(name = "kernel32")]
extern "system" {
    fn GetStdHandle(n_std_handle: u32) -> isize;
    fn WriteFile(
        h_file: isize,
        lp_buffer: *const u8,
        n_number_of_bytes_to_write: u32,
        lp_number_of_bytes_written: *mut u32,
        lp_overlapped: *mut u8,
    ) -> i32;
    fn ReadFile(
        h_file: isize,
        lp_buffer: *mut u8,
        n_number_of_bytes_to_read: u32,
        lp_number_of_bytes_read: *mut u32,
        lp_overlapped: *mut u8,
    ) -> i32;
    fn CreateFileA(
        lp_file_name: *const u8,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *mut u8,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: isize,
    ) -> isize;
    fn CloseHandle(h_object: isize) -> i32;
    fn DeleteFileA(lp_file_name: *const u8) -> i32;
    fn VirtualAlloc(
        lp_address: *mut u8,
        dw_size: usize,
        fl_allocation_type: u32,
        fl_protect: u32,
    ) -> *mut u8;
    fn VirtualFree(lp_address: *mut u8, dw_size: usize, dw_free_type: u32) -> i32;
    fn GetProcessHeap() -> isize;
    fn HeapAlloc(h_heap: isize, dw_flags: u32, dw_bytes: usize) -> *mut u8;
    fn HeapFree(h_heap: isize, dw_flags: u32, lp_mem: *mut u8) -> i32;
    fn GetCommandLineA() -> *const u8;
    fn GetCurrentProcessId() -> u32;
    fn ExitProcess(u_exit_code: u32) -> !;
}

unsafe fn write_stdout(s: &[u8]) {
    let stdout = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    let mut written: u32 = 0;
    unsafe {
        WriteFile(
            stdout,
            s.as_ptr(),
            s.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        );
    }
}

unsafe fn write_cstr_stdout(ptr: *const u8) {
    let mut len = 0usize;
    while unsafe { core::ptr::read_volatile(ptr.add(len)) } != 0 && len < 512 {
        len += 1;
    }
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    unsafe { write_stdout(slice) };
}

#[no_mangle]
pub extern "system" fn mainCRTStartup() -> ! {
    unsafe {
        write_stdout(b"Hello from a Windows PE32+ .exe inside ranel!\n");

        // 1. VirtualAlloc / VirtualFree
        let mem = VirtualAlloc(
            core::ptr::null_mut(),
            4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if mem.is_null() {
            ExitProcess(1);
        }
        core::ptr::write_volatile(mem, 0x5A);
        if core::ptr::read_volatile(mem) != 0x5A {
            ExitProcess(2);
        }
        VirtualFree(mem, 0, MEM_RELEASE);
        write_stdout(b"win32 VirtualAlloc: ok\n");

        // 2. GetProcessHeap / HeapAlloc / HeapFree
        let heap = GetProcessHeap();
        let hmem = HeapAlloc(heap, 0, 128);
        if hmem.is_null() {
            ExitProcess(3);
        }
        core::ptr::write_volatile(hmem.add(16), 0x77);
        if core::ptr::read_volatile(hmem.add(16)) != 0x77 {
            ExitProcess(4);
        }
        HeapFree(heap, 0, hmem);
        write_stdout(b"win32 HeapAlloc: ok\n");

        // 3. GetCommandLineA + GetCurrentProcessId
        if GetCurrentProcessId() != 1 {
            ExitProcess(5);
        }
        write_stdout(b"win32 cmdline: ");
        write_cstr_stdout(GetCommandLineA());
        write_stdout(b"\n");

        // 4. CreateFileA / WriteFile / ReadFile / CloseHandle / DeleteFileA
        let path = b"/tmp/win_test.txt\0";
        let fh = CreateFileA(
            path.as_ptr(),
            GENERIC_WRITE,
            0,
            core::ptr::null_mut(),
            CREATE_ALWAYS,
            0x80,
            0,
        );
        if fh == INVALID_HANDLE_VALUE {
            ExitProcess(6);
        }
        let payload = b"win32-tmpfs-ok";
        let mut written: u32 = 0;
        if WriteFile(
            fh,
            payload.as_ptr(),
            payload.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        ) == 0
            || written != payload.len() as u32
        {
            ExitProcess(7);
        }
        CloseHandle(fh);

        let rfh = CreateFileA(
            path.as_ptr(),
            GENERIC_READ,
            0,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            0x80,
            0,
        );
        if rfh == INVALID_HANDLE_VALUE {
            ExitProcess(8);
        }
        let mut rbuf = [0u8; 32];
        let mut read_bytes: u32 = 0;
        if ReadFile(
            rfh,
            rbuf.as_mut_ptr(),
            rbuf.len() as u32,
            &mut read_bytes,
            core::ptr::null_mut(),
        ) == 0
            || read_bytes != payload.len() as u32
        {
            ExitProcess(9);
        }
        CloseHandle(rfh);

        let mut i = 0usize;
        while i < payload.len() {
            if core::ptr::read_volatile(rbuf.as_ptr().add(i)) != payload[i] {
                ExitProcess(10);
            }
            i += 1;
        }
        if DeleteFileA(path.as_ptr()) == 0 {
            ExitProcess(11);
        }
        write_stdout(b"win32 file io: ok\n");

        ExitProcess(0);
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { ExitProcess(99) }
}
