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
    let msg = b"Starting infinite loop inside ranel sandbox...\n";
    unsafe {
        sys_write(1, msg.as_ptr(), msg.len());
    }
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { sys_exit(1) }
}
