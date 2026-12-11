use std::arch::{asm, global_asm};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicI32, Ordering};

static SIG_SEEN: AtomicI32 = AtomicI32::new(0);

global_asm!(
    r#"
.global ranel_sigreturn_trampoline
ranel_sigreturn_trampoline:
    mov rax, 15
    syscall
"#
);

extern "C" {
    fn ranel_sigreturn_trampoline();
}

extern "C" fn handle_usr1(sig: i32) {
    SIG_SEEN.store(sig, Ordering::SeqCst);
}

#[repr(C)]
struct KernelSigAction {
    sa_handler: u64,
    sa_flags: u64,
    sa_restorer: u64,
    sa_mask: u64,
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C, packed)]
struct EpollEvent {
    events: u32,
    data: u64,
}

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
    // 1. Directories, read_dir (getdents64), chdir/getcwd, rename, rmdir
    fs::create_dir_all("/tmp/work/sub").unwrap();
    fs::write("/tmp/work/a.txt", b"hello-phase6-mmap").unwrap();
    fs::write("/tmp/work/c.txt", b"extra").unwrap();

    let mut names: Vec<String> = fs::read_dir("/tmp/work")
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, vec!["a.txt", "c.txt", "sub"]);

    std::env::set_current_dir("/tmp/work").unwrap();
    assert_eq!(
        std::env::current_dir().unwrap().to_str().unwrap(),
        "/tmp/work"
    );
    fs::rename("a.txt", "b.txt").unwrap();
    fs::remove_dir("sub").unwrap();
    println!("dirs: ok");

    // 2. ftruncate + pread64/pwrite64
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .open("c.txt")
        .unwrap();
    f.set_len(10).unwrap();
    f.write_at(b"XYZ", 4).unwrap();
    let mut rbuf = [0u8; 3];
    f.read_at(&mut rbuf, 4).unwrap();
    assert_eq!(&rbuf, b"XYZ");
    println!("file_ops: ok");

    // 3. File-backed mmap
    let mf = fs::File::open("/tmp/work/b.txt").unwrap();
    let addr = unsafe { syscall6(9, 0, 4096, 1, 2, mf.as_raw_fd() as u64, 0) };
    assert!(addr > 0);
    let mapped = unsafe { core::slice::from_raw_parts(addr as *const u8, 17) };
    assert_eq!(mapped, b"hello-phase6-mmap");
    assert_eq!(unsafe { syscall3(11, addr as u64, 4096, 0) }, 0);
    println!("file_mmap: ok");

    // 4. pipe2 + dup2
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { syscall3(293, fds.as_mut_ptr() as u64, 0, 0) }, 0);
    let msg = b"pipe-ok";
    assert_eq!(
        unsafe { syscall3(1, fds[1] as u64, msg.as_ptr() as u64, msg.len() as u64) },
        7
    );
    assert_eq!(unsafe { syscall3(33, fds[0] as u64, 10, 0) }, 10);
    let mut pbuf = [0u8; 16];
    let n = unsafe { syscall3(0, 10, pbuf.as_mut_ptr() as u64, pbuf.len() as u64) };
    assert_eq!(n, 7);
    assert_eq!(&pbuf[..7], b"pipe-ok");
    println!("pipe_dup2: ok");

    // 5. eventfd2 + poll + epoll
    let efd = unsafe { syscall3(290, 0, 0, 0) };
    assert!(efd >= 3);
    let epfd = unsafe { syscall3(291, 0, 0, 0) };
    assert!(epfd >= 3);
    let mut ev = EpollEvent {
        events: 1,
        data: 0x1234,
    };
    assert_eq!(
        unsafe {
            syscall6(
                233,
                epfd as u64,
                1,
                efd as u64,
                (&mut ev as *mut EpollEvent) as u64,
                0,
                0,
            )
        },
        0
    );
    let val = 7u64.to_le_bytes();
    assert_eq!(
        unsafe { syscall3(1, efd as u64, val.as_ptr() as u64, 8) },
        8
    );

    let mut pfd = PollFd {
        fd: efd as i32,
        events: 1,
        revents: 0,
    };
    assert_eq!(unsafe { syscall3(7, (&mut pfd as *mut PollFd) as u64, 1, 0) }, 1);
    assert_eq!(pfd.revents & 1, 1);

    let mut out_ev = EpollEvent { events: 0, data: 0 };
    let ready = unsafe {
        syscall6(
            232,
            epfd as u64,
            (&mut out_ev as *mut EpollEvent) as u64,
            1,
            0,
            0,
            0,
        )
    };
    assert_eq!(ready, 1);
    let got_data = unsafe { core::ptr::addr_of!(out_ev.data).read_unaligned() };
    assert_eq!(got_data, 0x1234);

    let mut ebuf = [0u8; 8];
    assert_eq!(
        unsafe { syscall3(0, efd as u64, ebuf.as_mut_ptr() as u64, 8) },
        8
    );
    assert_eq!(u64::from_le_bytes(ebuf), 7);
    println!("eventfd_poll_epoll: ok");

    // 6. Real Ring 3 signal delivery (rt_sigaction + kill + rt_sigreturn)
    let act = KernelSigAction {
        sa_handler: handle_usr1 as *const () as u64,
        sa_flags: 0x0400_0000, // SA_RESTORER
        sa_restorer: ranel_sigreturn_trampoline as *const () as u64,
        sa_mask: 0,
    };
    assert_eq!(
        unsafe { syscall6(13, 10, (&act as *const KernelSigAction) as u64, 0, 8, 0, 0) },
        0
    );
    assert_eq!(unsafe { syscall3(62, 1, 10, 0) }, 0);
    assert_eq!(SIG_SEEN.load(Ordering::SeqCst), 10);
    println!("signal_usr1: ok");
}
