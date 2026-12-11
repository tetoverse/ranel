#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

unsafe fn sys_write(fd: u64, buf: *const u8, len: usize) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            in("rax") 1u64,
            in("rdi") fd,
            in("rsi") buf,
            in("rdx") len as u64,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

unsafe fn sys_brk(addr: u64) -> u64 {
    let ret: u64;
    unsafe {
        asm!(
            "syscall",
            in("rax") 12u64,
            in("rdi") addr,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

unsafe fn sys_exit(code: u64) -> ! {
    unsafe {
        asm!(
            "syscall",
            in("rax") 60u64,
            in("rdi") code,
            options(noreturn),
        );
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let msg = b"Allocating memory via brk until RAM limit...\n";
    unsafe {
        sys_write(1, msg.as_ptr(), msg.len());
        let mut cur = sys_brk(0);
        for _ in 0..256 {
            let next = cur + 65536;
            let res = sys_brk(next);
            if res < next {
                sys_exit(1);
            }
            let ptr = cur as *mut u8;
            for offset in (0..65536).step_by(4096) {
                core::ptr::write_volatile(ptr.add(offset), 0xAA);
            }
            cur = res;
        }
        sys_exit(0);
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { sys_exit(1) }
}
