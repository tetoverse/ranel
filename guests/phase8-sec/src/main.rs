use std::arch::asm;

unsafe fn syscall3(n: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            in("rax") n,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

unsafe fn syscall6(n: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            in("rax") n,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            in("r9") a6,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("efault");

    match mode {
        "efault" => {
            use std::os::unix::io::AsRawFd;
            std::fs::write("/tmp/efault.txt", b"hello-efault").unwrap();
            let f = std::fs::File::open("/tmp/efault.txt").unwrap();
            let w = unsafe { syscall3(1, 1, 0x5000, 16) };
            assert_eq!(w, -14);
            let r = unsafe { syscall3(0, f.as_raw_fd() as u64, 0x5000, 16) };
            assert_eq!(r, -14);
            println!("efault: ok");
        }
        "no-rwx" => {
            let ret = unsafe { syscall6(9, 0, 4096, 7, 0x22, u64::MAX, 0) };
            assert_eq!(ret, -13);
            println!("no-rwx: ok");
        }
        "readonly" => {
            let res = std::fs::write("/tmp/blocked.txt", b"no");
            assert!(res.is_err());
            println!("readonly: ok");
        }
        "stack-overflow" => {
            let guard_ptr = 0x6FFB_FFF0usize as *const u64;
            let _val = unsafe { core::ptr::read_volatile(guard_ptr) };
        }
        other => {
            eprintln!("unknown mode: {}", other);
            std::process::exit(2);
        }
    }
}
