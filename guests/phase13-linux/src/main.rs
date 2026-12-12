use std::arch::asm;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_CLOSE: u64 = 3;
const SYS_MMAP: u64 = 9;
const SYS_SENDMSG: u64 = 46;
const SYS_RECVMSG: u64 = 47;
const SYS_SOCKETPAIR: u64 = 53;
const SYS_FORK: u64 = 57;
const SYS_EXIT: u64 = 60;
const SYS_WAIT4: u64 = 61;
const SYS_FTRUNCATE: u64 = 77;
const SYS_TIMERFD_CREATE: u64 = 283;
const SYS_TIMERFD_SETTIME: u64 = 286;
const SYS_MEMFD_CREATE: u64 = 319;

#[inline]
unsafe fn sc3(n: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let r: i64;
    asm!("syscall", in("rax") n, in("rdi") a1, in("rsi") a2, in("rdx") a3,
        lateout("rcx") _, lateout("r11") _, lateout("rax") r);
    r
}

#[inline]
unsafe fn sc4(n: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    let r: i64;
    asm!("syscall", in("rax") n, in("rdi") a1, in("rsi") a2, in("rdx") a3, in("r10") a4,
        lateout("rcx") _, lateout("r11") _, lateout("rax") r);
    r
}

#[inline]
unsafe fn sc6(n: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> i64 {
    let r: i64;
    asm!("syscall", in("rax") n, in("rdi") a1, in("rsi") a2, in("rdx") a3, in("r10") a4, in("r8") a5, in("r9") a6,
        lateout("rcx") _, lateout("r11") _, lateout("rax") r);
    r
}

fn test_std_threads_and_condvar() {
    let pair = Arc::new((Mutex::new((0u64, 0usize)), Condvar::new()));
    let mut handles = Vec::new();
    for tid in 0..4u64 {
        let p = Arc::clone(&pair);
        handles.push(thread::spawn(move || {
            let (lock, cvar) = &*p;
            let mut guard = lock.lock().unwrap();
            guard.0 += (tid + 1) * 10;
            guard.1 += 1;
            if guard.1 == 4 {
                cvar.notify_all();
            }
        }));
    }
    let (lock, cvar) = &*pair;
    let mut guard = lock.lock().unwrap();
    while guard.1 < 4 {
        guard = cvar.wait(guard).unwrap();
    }
    assert_eq!(guard.0, 100);
    drop(guard);
    for h in handles {
        h.join().unwrap();
    }
    println!("[phase13-linux] std::thread + Mutex + Condvar: OK");
}

fn test_cow_fork_and_wait4() {
    let mut cow_val = 123u64;
    let pid = unsafe { sc3(SYS_FORK, 0, 0, 0) };
    assert!(pid >= 0, "fork failed: {}", pid);
    if pid == 0 {
        cow_val = 999;
        assert_eq!(cow_val, 999);
        unsafe {
            sc3(SYS_EXIT, 42, 0, 0);
        }
        unreachable!();
    }
    let mut status: i32 = 0;
    let waited = unsafe { sc4(SYS_WAIT4, pid as u64, &mut status as *mut i32 as u64, 0, 0) };
    assert_eq!(waited, pid);
    assert_eq!((status >> 8) & 0xFF, 42);
    assert_eq!(cow_val, 123);
    println!("[phase13-linux] CoW fork + wait4: OK");
}

#[repr(C)]
struct IoVec {
    base: u64,
    len: u64,
}

#[repr(C)]
struct MsgHdr {
    msg_name: u64,
    msg_namelen: u32,
    _pad0: u32,
    msg_iov: u64,
    msg_iovlen: u64,
    msg_control: u64,
    msg_controllen: u64,
    msg_flags: u32,
    _pad1: u32,
}

#[repr(C)]
struct CMsgHdr {
    cmsg_len: u64,
    cmsg_level: i32,
    cmsg_type: i32,
}

fn test_af_unix_scm_rights_and_memfd_shared() {
    let mfd = unsafe { sc3(SYS_MEMFD_CREATE, b"shm\0".as_ptr() as u64, 0, 0) };
    assert!(mfd >= 0);
    unsafe {
        assert_eq!(sc3(SYS_FTRUNCATE, mfd as u64, 4096, 0), 0);
        assert_eq!(sc3(SYS_WRITE, mfd as u64, b"memfd-ipc-ok".as_ptr() as u64, 12), 12);
    }
    let mapped = unsafe { sc6(SYS_MMAP, 0, 4096, 3, 1 /* MAP_SHARED */, mfd as u64, 0) };
    assert!(mapped > 0);
    unsafe {
        let s = std::slice::from_raw_parts(mapped as *const u8, 12);
        assert_eq!(s, b"memfd-ipc-ok");
    }

    let mut sv = [0i32; 2];
    assert_eq!(
        unsafe { sc4(SYS_SOCKETPAIR, 1, 1, 0, sv.as_mut_ptr() as u64) },
        0
    );

    let mut send_buf = *b"fd!";
    let send_iov = IoVec {
        base: send_buf.as_mut_ptr() as u64,
        len: 3,
    };
    let mut cmsg_buf = [0u8; 24];
    unsafe {
        let hdr = CMsgHdr {
            cmsg_len: 20,
            cmsg_level: 1,
            cmsg_type: 1,
        };
        std::ptr::write(cmsg_buf.as_mut_ptr() as *mut CMsgHdr, hdr);
        std::ptr::write(cmsg_buf.as_mut_ptr().add(16) as *mut i32, mfd as i32);
    }
    let smsg = MsgHdr {
        msg_name: 0,
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &send_iov as *const IoVec as u64,
        msg_iovlen: 1,
        msg_control: cmsg_buf.as_mut_ptr() as u64,
        msg_controllen: 24,
        msg_flags: 0,
        _pad1: 0,
    };
    assert_eq!(
        unsafe { sc3(SYS_SENDMSG, sv[0] as u64, &smsg as *const MsgHdr as u64, 0) },
        3
    );

    let mut recv_buf = [0u8; 8];
    let mut recv_iov = IoVec {
        base: recv_buf.as_mut_ptr() as u64,
        len: 8,
    };
    let mut rcmsg_buf = [0u8; 24];
    let mut rmsg = MsgHdr {
        msg_name: 0,
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut recv_iov as *mut IoVec as u64,
        msg_iovlen: 1,
        msg_control: rcmsg_buf.as_mut_ptr() as u64,
        msg_controllen: 24,
        msg_flags: 0,
        _pad1: 0,
    };
    assert_eq!(
        unsafe { sc3(SYS_RECVMSG, sv[1] as u64, &mut rmsg as *mut MsgHdr as u64, 0) },
        3
    );
    assert_eq!(&recv_buf[..3], b"fd!");
    let passed_fd = unsafe { std::ptr::read(rcmsg_buf.as_ptr().add(16) as *const i32) };
    assert!(passed_fd >= 3 && passed_fd != mfd as i32);

    unsafe {
        sc3(SYS_CLOSE, passed_fd as u64, 0, 0);
        sc3(SYS_CLOSE, sv[0] as u64, 0, 0);
        sc3(SYS_CLOSE, sv[1] as u64, 0, 0);
        sc3(SYS_CLOSE, mfd as u64, 0, 0);
    }
    println!("[phase13-linux] AF_UNIX SCM_RIGHTS + memfd MAP_SHARED: OK");
}

fn test_timerfd() {
    #[repr(C)]
    struct TS {
        sec: i64,
        nsec: i64,
    }
    #[repr(C)]
    struct ITS {
        iv: TS,
        val: TS,
    }
    let tfd = unsafe { sc3(SYS_TIMERFD_CREATE, 1, 0, 0) };
    assert!(tfd >= 0);
    let spec = ITS {
        iv: TS { sec: 0, nsec: 0 },
        val: TS {
            sec: 0,
            nsec: 5_000_000,
        },
    };
    unsafe {
        assert_eq!(
            sc4(SYS_TIMERFD_SETTIME, tfd as u64, 0, &spec as *const ITS as u64, 0),
            0
        );
        let mut exp: u64 = 0;
        assert_eq!(sc3(SYS_READ, tfd as u64, &mut exp as *mut u64 as u64, 8), 8);
        assert!(exp >= 1);
        sc3(SYS_CLOSE, tfd as u64, 0, 0);
    }
    println!("[phase13-linux] timerfd: OK");
}

fn main() {
    test_std_threads_and_condvar();
    test_cow_fork_and_wait4();
    test_af_unix_scm_rights_and_memfd_shared();
    test_timerfd();
    println!("[phase13-linux] ALL CHECKS PASSED");
}
