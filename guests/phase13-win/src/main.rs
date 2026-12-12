#![no_std]
#![no_main]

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
    fn CreateThread(
        lpThreadAttributes: *mut c_void,
        dwStackSize: usize,
        lpStartAddress: unsafe extern "system" fn(*mut c_void) -> u32,
        lpParameter: *mut c_void,
        dwCreationFlags: u32,
        lpThreadId: *mut u32,
    ) -> usize;
    fn WaitForSingleObject(hHandle: usize, dwMilliseconds: u32) -> u32;
    fn WaitForMultipleObjects(
        nCount: u32,
        lpHandles: *const usize,
        bWaitAll: i32,
        dwMilliseconds: u32,
    ) -> u32;
    fn CreateEventA(
        lpEventAttributes: *mut c_void,
        bManualReset: i32,
        bInitialState: i32,
        lpName: *const u8,
    ) -> usize;
    fn SetEvent(hEvent: usize) -> i32;
    fn CreateMutexA(
        lpMutexAttributes: *mut c_void,
        bInitialOwner: i32,
        lpName: *const u8,
    ) -> usize;
    fn ReleaseMutex(hMutex: usize) -> i32;
    fn Sleep(dwMilliseconds: u32);
    fn ExitProcess(uExitCode: u32) -> !;
}

static SHARED_SUM: AtomicU32 = AtomicU32::new(0);
static START_EVENT: AtomicU32 = AtomicU32::new(0);
static WORK_MUTEX: AtomicU32 = AtomicU32::new(0);

fn write_stdout(s: &[u8]) {
    unsafe {
        let h = GetStdHandle((-11i32) as u32);
        let mut written = 0u32;
        WriteFile(h, s.as_ptr(), s.len() as u32, &mut written, core::ptr::null_mut());
    }
}

unsafe extern "system" fn worker_proc(param: *mut c_void) -> u32 {
    let val = param as usize as u32;
    let ev = START_EVENT.load(Ordering::SeqCst) as usize;
    let mtx = WORK_MUTEX.load(Ordering::SeqCst) as usize;
    WaitForSingleObject(ev, u32::MAX);
    Sleep(2);
    WaitForSingleObject(mtx, u32::MAX);
    SHARED_SUM.fetch_add(val, Ordering::SeqCst);
    ReleaseMutex(mtx);
    0
}

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    unsafe {
        let ev = CreateEventA(core::ptr::null_mut(), 1, 0, core::ptr::null());
        let mtx = CreateMutexA(core::ptr::null_mut(), 0, core::ptr::null());
        START_EVENT.store(ev as u32, Ordering::SeqCst);
        WORK_MUTEX.store(mtx as u32, Ordering::SeqCst);

        let mut threads = [0usize; 3];
        for i in 0..3usize {
            let mut tid = 0u32;
            threads[i] = CreateThread(
                core::ptr::null_mut(),
                0,
                worker_proc,
                ((i + 1) * 10) as *mut c_void,
                0,
                &mut tid,
            );
            if threads[i] == 0 {
                write_stdout(b"[phase13-win] FAIL: CreateThread returned 0\n");
                ExitProcess(1);
            }
        }

        SetEvent(ev);
        WaitForMultipleObjects(3, threads.as_ptr(), 1, u32::MAX);
        if SHARED_SUM.load(Ordering::SeqCst) != 60 {
            write_stdout(b"[phase13-win] FAIL: SHARED_SUM != 60\n");
            ExitProcess(2);
        }
        write_stdout(b"[phase13-win] Win32 CreateThread + Event + Mutex + WaitForMultipleObjects: ALL CHECKS PASSED\n");
        ExitProcess(0);
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}
