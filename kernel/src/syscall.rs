use alloc::vec;
use core::arch::global_asm;
use core::sync::atomic::{AtomicU32, Ordering};
use x86_64::registers::model_specific::{Efer, EferFlags, LStar, Msr, SFMask, Star};
use x86_64::registers::rflags::RFlags;
use x86_64::VirtAddr;

use crate::gdt;
use crate::serial_println;
use crate::usercopy::{copy_from_user, copy_to_user, read_user_cstr, read_user_val, write_user_val};

pub const USER_ADDR_MIN: u64 = 0x1000;
pub const USER_ADDR_MAX: u64 = 0x0000_0080_0000_0000;

const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_OPEN: u64 = 2;
const SYS_CLOSE: u64 = 3;
const SYS_STAT: u64 = 4;
const SYS_FSTAT: u64 = 5;
const SYS_LSTAT: u64 = 6;
const SYS_POLL: u64 = 7;
const SYS_LSEEK: u64 = 8;
const SYS_MMAP: u64 = 9;
const SYS_MPROTECT: u64 = 10;
const SYS_MUNMAP: u64 = 11;
const SYS_BRK: u64 = 12;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_RT_SIGRETURN: u64 = 15;
const SYS_IOCTL: u64 = 16;
const SYS_PREAD64: u64 = 17;
const SYS_PWRITE64: u64 = 18;
const SYS_READV: u64 = 19;
const SYS_WRITEV: u64 = 20;
const SYS_ACCESS: u64 = 21;
const SYS_PIPE: u64 = 22;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_SHMGET: u64 = 29;
const SYS_SHMAT: u64 = 30;
const SYS_SHMCTL: u64 = 31;
const SYS_DUP: u64 = 32;
const SYS_DUP2: u64 = 33;
const SYS_NANOSLEEP: u64 = 35;
const SYS_GETPID: u64 = 39;
const SYS_SENDFILE: u64 = 40;
const SYS_SOCKET: u64 = 41;
const SYS_CONNECT: u64 = 42;
const SYS_ACCEPT: u64 = 43;
const SYS_SENDTO: u64 = 44;
const SYS_RECVFROM: u64 = 45;
const SYS_SENDMSG: u64 = 46;
const SYS_RECVMSG: u64 = 47;
const SYS_SHUTDOWN: u64 = 48;
const SYS_BIND: u64 = 49;
const SYS_LISTEN: u64 = 50;
const SYS_GETSOCKNAME: u64 = 51;
const SYS_GETPEERNAME: u64 = 52;
const SYS_SOCKETPAIR: u64 = 53;
const SYS_CLONE: u64 = 56;
const SYS_FORK: u64 = 57;
const SYS_VFORK: u64 = 58;
const SYS_EXECVE: u64 = 59;
const SYS_EXIT: u64 = 60;
const SYS_WAIT4: u64 = 61;
const SYS_KILL: u64 = 62;
const SYS_UNAME: u64 = 63;
const SYS_SHMDT: u64 = 67;
const SYS_FCNTL: u64 = 72;
const SYS_FTRUNCATE: u64 = 77;
const SYS_GETCWD: u64 = 79;
const SYS_CHDIR: u64 = 80;
const SYS_FCHDIR: u64 = 81;
const SYS_RENAME: u64 = 82;
const SYS_MKDIR: u64 = 83;
const SYS_RMDIR: u64 = 84;
const SYS_UNLINK: u64 = 87;
const SYS_READLINK: u64 = 89;
const SYS_UMASK: u64 = 95;
const SYS_GETTIMEOFDAY: u64 = 96;
const SYS_GETRLIMIT: u64 = 97;
const SYS_GETUID: u64 = 102;
const SYS_GETGID: u64 = 104;
const SYS_GETEUID: u64 = 107;
const SYS_GETEGID: u64 = 108;
const SYS_SETPGID: u64 = 109;
const SYS_GETPPID: u64 = 110;
const SYS_GETPGRP: u64 = 111;
const SYS_SETSID: u64 = 112;
const SYS_GETPGID: u64 = 121;
const SYS_GETSID: u64 = 124;
const SYS_SIGALTSTACK: u64 = 131;
const SYS_STATFS: u64 = 137;
const SYS_FSTATFS: u64 = 138;
const SYS_ARCH_PRCTL: u64 = 158;
const SYS_GETTID: u64 = 186;
const SYS_TIME: u64 = 201;
const SYS_FUTEX: u64 = 202;
const SYS_SCHED_GETAFFINITY: u64 = 204;
const SYS_GETDENTS64: u64 = 217;
const SYS_SET_TID_ADDRESS: u64 = 218;
const SYS_CLOCK_GETTIME: u64 = 228;
const SYS_CLOCK_NANOSLEEP: u64 = 230;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_EPOLL_WAIT: u64 = 232;
const SYS_EPOLL_CTL: u64 = 233;
const SYS_TGKILL: u64 = 234;
const SYS_WAITID: u64 = 247;
const SYS_OPENAT: u64 = 257;
const SYS_MKDIRAT: u64 = 258;
const SYS_NEWFSTATAT: u64 = 262;
const SYS_UNLINKAT: u64 = 263;
const SYS_RENAMEAT: u64 = 264;
const SYS_READLINKAT: u64 = 267;
const SYS_FACCESSAT: u64 = 269;
const SYS_PPOLL: u64 = 271;
const SYS_SET_ROBUST_LIST: u64 = 273;
const SYS_GET_ROBUST_LIST: u64 = 274;
const SYS_EPOLL_PWAIT: u64 = 281;
const SYS_TIMERFD_CREATE: u64 = 283;
const SYS_EVENTFD: u64 = 284;
const SYS_TIMERFD_SETTIME: u64 = 286;
const SYS_TIMERFD_GETTIME: u64 = 287;
const SYS_ACCEPT4: u64 = 288;
const SYS_SIGNALFD4: u64 = 289;
const SYS_EVENTFD2: u64 = 290;
const SYS_EPOLL_CREATE1: u64 = 291;
const SYS_DUP3: u64 = 292;
const SYS_PIPE2: u64 = 293;
const SYS_PRLIMIT64: u64 = 302;
const SYS_RENAMEAT2: u64 = 316;
const SYS_GETRANDOM: u64 = 318;
const SYS_MEMFD_CREATE: u64 = 319;
const SYS_EXECVEAT: u64 = 322;
const SYS_STATX: u64 = 332;
const SYS_CLONE3: u64 = 435;

const ARCH_SET_FS: u64 = 0x1002;
const ARCH_GET_FS: u64 = 0x1003;
const AT_EMPTY_PATH: u64 = 0x1000;
const AT_FDCWD: i32 = -100;

const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;

const ESRCH: i64 = -3;
const EACCES: i64 = -13;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const ENOSYS: i64 = -38;
const ERANGE: i64 = -34;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SyscallFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub rax: u64,
    pub rcx: u64,
    pub r11: u64,
    pub rsp: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IoVec {
    base: u64,
    len: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TimeSpec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TimeVal {
    tv_sec: i64,
    tv_usec: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RLimit64 {
    rlim_cur: u64,
    rlim_max: u64,
}

static PROCESS_UMASK: AtomicU32 = AtomicU32::new(0o022);

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct EpollEvent {
    events: u32,
    data: u64,
}

#[no_mangle]
static mut KERNEL_SYSCALL_RSP: u64 = 0;

#[no_mangle]
static mut SAVED_USER_RSP: u64 = 0;

global_asm!(
    r#"
.global syscall_entry
syscall_entry:
    mov [rip + SAVED_USER_RSP], rsp
    mov rsp, [rip + KERNEL_SYSCALL_RSP]

    push qword ptr [rip + SAVED_USER_RSP]
    push r11
    push rcx
    push rax
    push rbx
    push rbp
    push rdi
    push rsi
    push rdx
    push r8
    push r9
    push r10
    push r12
    push r13
    push r14
    push r15

    mov rdi, rsp
    call syscall_dispatch

    pop r15
    pop r14
    pop r13
    pop r12
    pop r10
    pop r9
    pop r8
    pop rdx
    pop rsi
    pop rdi
    pop rbp
    pop rbx
    pop rax
    pop rcx
    pop r11
    pop rsp
    sysretq
"#
);

unsafe extern "C" {
    fn syscall_entry();
}

pub fn set_kernel_syscall_rsp(top: u64) {
    unsafe {
        KERNEL_SYSCALL_RSP = top & !0xFu64;
    }
}

pub fn init() {
    unsafe {
        KERNEL_SYSCALL_RSP = gdt::ring0_stack_top() & !0xFu64;
        Efer::update(|flags| *flags |= EferFlags::SYSTEM_CALL_EXTENSIONS);
    }

    let (kcode, kdata) = gdt::kernel_selectors();
    let (ucode, udata) = gdt::user_selectors();
    Star::write(ucode, udata, kcode, kdata).expect("invalid STAR segment selectors");
    LStar::write(VirtAddr::from_ptr(syscall_entry as *const ()));
    SFMask::write(RFlags::INTERRUPT_FLAG | RFlags::ALIGNMENT_CHECK);
}

fn write_stat_buf(dst_ptr: u64, mode: u32, size: u64) -> i64 {
    let mut buf = [0u8; 144];
    buf[0..8].copy_from_slice(&1u64.to_le_bytes());
    buf[8..16].copy_from_slice(&1u64.to_le_bytes());
    buf[16..24].copy_from_slice(&1u64.to_le_bytes());
    buf[24..28].copy_from_slice(&mode.to_le_bytes());
    buf[48..56].copy_from_slice(&(size as i64).to_le_bytes());
    buf[56..64].copy_from_slice(&4096i64.to_le_bytes());
    let blocks = ((size + 511) / 512) as i64;
    buf[64..72].copy_from_slice(&blocks.to_le_bytes());
    match copy_to_user(dst_ptr, &buf) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn write_statfs_buf(dst_ptr: u64) -> i64 {
    let mut buf = [0u8; 120];
    buf[0..8].copy_from_slice(&0x0102_1994i64.to_le_bytes()); // TMPFS_MAGIC
    buf[8..16].copy_from_slice(&4096i64.to_le_bytes());
    buf[16..24].copy_from_slice(&4096i64.to_le_bytes());
    buf[24..32].copy_from_slice(&2048i64.to_le_bytes());
    buf[32..40].copy_from_slice(&2048i64.to_le_bytes());
    buf[64..72].copy_from_slice(&255i64.to_le_bytes());
    buf[72..80].copy_from_slice(&4096i64.to_le_bytes());
    match copy_to_user(dst_ptr, &buf) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn write_utsname_field(buf: &mut [u8], field_idx: usize, val: &[u8]) {
    let start = field_idx * 65;
    let copy_len = val.len().min(64);
    buf[start..start + copy_len].copy_from_slice(&val[..copy_len]);
}

fn handle_poll(fds_ptr: u64, nfds: u64) -> i64 {
    if nfds == 0 {
        return 0;
    }
    if nfds > 1024 {
        return EINVAL;
    }
    let mut ready_count = 0i64;
    for i in 0..nfds {
        let entry_ptr = fds_ptr + i * 8;
        let mut pfd = match read_user_val::<PollFd>(entry_ptr) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let revents = if pfd.fd < 0 {
            0u16
        } else if let Some(mask) = crate::vfs::fd_readiness(pfd.fd as u64) {
            (mask & ((pfd.events as u32) | crate::vfs::POLLERR | crate::vfs::POLLHUP)) as u16
        } else {
            0x0020u16 // POLLNVAL
        };
        pfd.revents = revents as i16;
        if let Err(e) = write_user_val(entry_ptr, &pfd) {
            return e;
        }
        if revents != 0 {
            ready_count += 1;
        }
    }
    ready_count
}

fn handle_epoll_wait(epfd: u64, events_ptr: u64, maxevents: u64) -> i64 {
    if maxevents == 0 || maxevents > 1024 {
        return EINVAL;
    }
    let ready = match crate::vfs::epoll_wait(epfd, maxevents as usize) {
        Ok(list) => list,
        Err(e) => return e,
    };
    for (i, (ev, data)) in ready.iter().enumerate() {
        let out = EpollEvent {
            events: *ev,
            data: *data,
        };
        if let Err(e) = write_user_val(events_ptr + (i as u64) * 12, &out) {
            return e;
        }
    }
    ready.len() as i64
}

fn handle_access(dirfd: i32, path_ptr: u64, mode: u64) -> i64 {
    let path = match read_user_cstr(path_ptr, 512) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = crate::vfs::stat_path_at(dirfd, &path) {
        return e;
    }
    if (mode & 2) != 0 && !crate::hardening::allows_fs_write() {
        return EACCES;
    }
    0
}

fn handle_sendfile(out_fd: u64, in_fd: u64, offset_ptr: u64, count: u64) -> i64 {
    if count == 0 {
        return 0;
    }
    let mut off = if offset_ptr != 0 {
        match read_user_val::<i64>(offset_ptr) {
            Ok(v) if v >= 0 => Some(v as usize),
            Ok(_) => return EINVAL,
            Err(e) => return e,
        }
    } else {
        None
    };

    let mut remaining = count.min(1024 * 1024) as usize;
    let mut total: i64 = 0;
    let mut kbuf = [0u8; 4096];

    while remaining > 0 {
        let chunk = remaining.min(kbuf.len());
        let n = match off {
            Some(pos) => crate::vfs::pread(in_fd, pos, &mut kbuf[..chunk]),
            None => crate::vfs::read(in_fd, &mut kbuf[..chunk]),
        };
        if n < 0 {
            return if total > 0 { total } else { n };
        }
        if n == 0 {
            break;
        }
        let w = crate::vfs::write(out_fd, &kbuf[..n as usize]);
        if w < 0 {
            return if total > 0 { total } else { w };
        }
        if let Some(ref mut pos) = off {
            *pos += w as usize;
        }
        total += w;
        remaining -= w as usize;
        if (w as usize) < (n as usize) {
            break;
        }
    }

    if let (Some(pos), true) = (off, offset_ptr != 0) {
        if let Err(e) = write_user_val(offset_ptr, &(pos as i64)) {
            return e;
        }
    }
    total
}

fn handle_ioctl(fd: u64, req: u64, argp: u64) -> i64 {
    if crate::vfs::is_framebuffer_fd(fd) {
        let Some(fb) = crate::fb::info() else {
            return EINVAL;
        };
        match req {
            0x4600 => {
                // FBIOGET_VSCREENINFO (160 bytes)
                let mut vinfo = [0u8; 160];
                vinfo[0..4].copy_from_slice(&fb.width.to_le_bytes());
                vinfo[4..8].copy_from_slice(&fb.height.to_le_bytes());
                vinfo[8..12].copy_from_slice(&fb.width.to_le_bytes());
                vinfo[12..16].copy_from_slice(&fb.height.to_le_bytes());
                vinfo[24..28].copy_from_slice(&(fb.bpp * 8).to_le_bytes());
                let (r_off, g_off, b_off) = if fb.is_bgr { (16u32, 8u32, 0u32) } else { (0u32, 8u32, 16u32) };
                vinfo[32..36].copy_from_slice(&r_off.to_le_bytes());
                vinfo[36..40].copy_from_slice(&8u32.to_le_bytes());
                vinfo[44..48].copy_from_slice(&g_off.to_le_bytes());
                vinfo[48..52].copy_from_slice(&8u32.to_le_bytes());
                vinfo[56..60].copy_from_slice(&b_off.to_le_bytes());
                vinfo[60..64].copy_from_slice(&8u32.to_le_bytes());
                match copy_to_user(argp, &vinfo) {
                    Ok(()) => 0,
                    Err(e) => e,
                }
            }
            0x4601 => 0, // FBIOPUT_VSCREENINFO
            0x4602 => {
                // FBIOGET_FSCREENINFO (68 bytes)
                let mut finfo = [0u8; 68];
                let id = b"ranel-fb";
                finfo[0..id.len()].copy_from_slice(id);
                finfo[16..24].copy_from_slice(&fb.phys_addr.to_le_bytes());
                finfo[24..28].copy_from_slice(&(fb.byte_len as u32).to_le_bytes());
                finfo[28..32].copy_from_slice(&0u32.to_le_bytes()); // FB_TYPE_PACKED_PIXELS
                finfo[36..40].copy_from_slice(&2u32.to_le_bytes()); // FB_VISUAL_TRUECOLOR
                finfo[48..52].copy_from_slice(&(fb.stride * fb.bpp).to_le_bytes());
                match copy_to_user(argp, &finfo) {
                    Ok(()) => 0,
                    Err(e) => e,
                }
            }
            _ => ENOTTY,
        }
    } else if crate::vfs::is_input_fd(fd) {
        0
    } else {
        ENOTTY
    }
}

fn write_rlimit(resource: u64, dst_ptr: u64) -> i64 {
    if dst_ptr == 0 {
        return EINVAL;
    }
    let (cur, max) = match resource {
        3 => (256 * 1024, 256 * 1024),   // RLIMIT_STACK
        7 => (1024, 1024),               // RLIMIT_NOFILE
        _ => (16 * 1024 * 1024, 16 * 1024 * 1024),
    };
    let lim = RLimit64 {
        rlim_cur: cur,
        rlim_max: max,
    };
    match write_user_val(dst_ptr, &lim) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

#[no_mangle]
extern "C" fn syscall_dispatch(frame: &mut SyscallFrame) {
    let num = frame.rax;
    if num >= crate::win32::WIN32_SYSCALL_BASE {
        frame.rax = crate::win32::dispatch(frame) as u64;
        return;
    }

    crate::audit::record_syscall(num);

    let arg1 = frame.rdi;
    let arg2 = frame.rsi;
    let arg3 = frame.rdx;
    let arg4 = frame.r10;
    let arg5 = frame.r8;
    let arg6 = frame.r9;

    if num == SYS_RT_SIGRETURN {
        crate::signal::sys_rt_sigreturn(frame);
        return;
    }
    if num == SYS_KILL {
        let pid = arg1 as i64;
        if pid != 1 && pid != 0 && pid != -1 {
            frame.rax = ESRCH as u64;
            return;
        }
        let ret = crate::signal::deliver_signal(frame, arg2);
        if ret != 0 {
            frame.rax = ret as u64;
        }
        return;
    }
    if num == SYS_TGKILL {
        let tgid = arg1 as i64;
        if tgid != 1 {
            frame.rax = ESRCH as u64;
            return;
        }
        let ret = crate::signal::deliver_signal(frame, arg3);
        if ret != 0 {
            frame.rax = ret as u64;
        }
        return;
    }

const IO_STACK_BUF_SIZE: usize = 4096;

#[inline]
fn with_io_buf<F: FnOnce(&mut [u8]) -> i64>(len: usize, f: F) -> i64 {
    if len <= IO_STACK_BUF_SIZE {
        let mut stack = [0u8; IO_STACK_BUF_SIZE];
        f(&mut stack[..len])
    } else {
        let mut heap = vec![0u8; len];
        f(&mut heap)
    }
}

fn read_into_user<F: FnOnce(&mut [u8]) -> i64>(user_ptr: u64, len: usize, reader: F) -> i64 {
    if len == 0 {
        return 0;
    }
    with_io_buf(len, |kbuf| {
        let n = reader(kbuf);
        if n > 0 {
            match copy_to_user(user_ptr, &kbuf[..n as usize]) {
                Ok(()) => n,
                Err(e) => e,
            }
        } else {
            n
        }
    })
}

fn write_from_user<F: FnOnce(&[u8]) -> i64>(user_ptr: u64, len: usize, writer: F) -> i64 {
    if len == 0 {
        return 0;
    }
    with_io_buf(len, |kbuf| match copy_from_user(kbuf, user_ptr) {
        Ok(()) => writer(kbuf),
        Err(e) => e,
    })
}

    let ret: i64 = match num {
        SYS_READ => read_into_user(arg2, arg3.min(65536) as usize, |kbuf| {
            crate::vfs::read(arg1, kbuf)
        }),
        SYS_WRITE => write_from_user(arg2, arg3.min(65536) as usize, |kbuf| {
            crate::vfs::write(arg1, kbuf)
        }),
        SYS_OPEN => match read_user_cstr(arg1, 512) {
            Ok(path) => crate::vfs::open_at(AT_FDCWD, &path, arg2),
            Err(e) => e,
        },
        SYS_CLOSE => crate::vfs::close(arg1),
        SYS_STAT | SYS_LSTAT => match read_user_cstr(arg1, 512) {
            Ok(path) => match crate::vfs::stat_path_at(AT_FDCWD, &path) {
                Ok((mode, size)) => write_stat_buf(arg2, mode, size),
                Err(e) => e,
            },
            Err(e) => e,
        },
        SYS_FSTAT => match crate::vfs::stat_fd(arg1) {
            Ok((mode, size)) => write_stat_buf(arg2, mode, size),
            Err(e) => e,
        },
        SYS_POLL | SYS_PPOLL => handle_poll(arg1, arg2),
        SYS_LSEEK => crate::vfs::lseek(arg1, arg2 as i64, arg3),
        SYS_MMAP => crate::sandbox::sys_mmap(arg1, arg2, arg3, arg4, arg5, arg6),
        SYS_MPROTECT => crate::sandbox::sys_mprotect(arg1, arg2, arg3),
        SYS_MUNMAP => crate::sandbox::sys_munmap(arg1, arg2),
        SYS_BRK => crate::sandbox::sys_brk(arg1),
        SYS_RT_SIGACTION => crate::signal::sys_rt_sigaction(arg1, arg2, arg3),
        SYS_RT_SIGPROCMASK => crate::signal::sys_rt_sigprocmask(arg1, arg2, arg3),
        SYS_SIGALTSTACK => 0,
        SYS_IOCTL => handle_ioctl(arg1, arg2, arg3),
        SYS_PREAD64 => read_into_user(arg2, arg3.min(65536) as usize, |kbuf| {
            crate::vfs::pread(arg1, arg4 as usize, kbuf)
        }),
        SYS_PWRITE64 => write_from_user(arg2, arg3.min(65536) as usize, |kbuf| {
            crate::vfs::pwrite(arg1, arg4 as usize, kbuf)
        }),
        SYS_READV => {
            if arg3 > 1024 {
                EINVAL
            } else {
                let mut total: i64 = 0;
                let mut err: Option<i64> = None;
                for i in 0..arg3 {
                    let iov = match read_user_val::<IoVec>(arg2 + i * 16) {
                        Ok(v) => v,
                        Err(e) => {
                            err = Some(e);
                            break;
                        }
                    };
                    if iov.len == 0 {
                        continue;
                    }
                    let capped = iov.len.min(65536) as usize;
                    let n = read_into_user(iov.base, capped, |kbuf| crate::vfs::read(arg1, kbuf));
                    if n < 0 {
                        err = Some(n);
                        break;
                    }
                    total += n;
                    if (n as usize) < capped {
                        break;
                    }
                }
                if total > 0 {
                    total
                } else {
                    err.unwrap_or(0)
                }
            }
        }
        SYS_WRITEV => {
            if arg3 > 1024 {
                EINVAL
            } else {
                let mut total: i64 = 0;
                let mut err: Option<i64> = None;
                for i in 0..arg3 {
                    let iov = match read_user_val::<IoVec>(arg2 + i * 16) {
                        Ok(v) => v,
                        Err(e) => {
                            err = Some(e);
                            break;
                        }
                    };
                    if iov.len == 0 {
                        continue;
                    }
                    let capped = iov.len.min(65536) as usize;
                    let n = write_from_user(iov.base, capped, |kbuf| crate::vfs::write(arg1, kbuf));
                    if n < 0 {
                        err = Some(n);
                        break;
                    }
                    total += n;
                }
                if total > 0 {
                    total
                } else {
                    err.unwrap_or(0)
                }
            }
        }
        SYS_ACCESS => handle_access(AT_FDCWD, arg1, arg2),
        SYS_PIPE => match crate::vfs::pipe2(0) {
            Ok((r_fd, w_fd)) => {
                let pair = [r_fd as i32, w_fd as i32];
                match write_user_val(arg1, &pair) {
                    Ok(()) => 0,
                    Err(e) => e,
                }
            }
            Err(e) => e,
        },
        SYS_PIPE2 => match crate::vfs::pipe2(arg2) {
            Ok((r_fd, w_fd)) => {
                let pair = [r_fd as i32, w_fd as i32];
                match write_user_val(arg1, &pair) {
                    Ok(()) => 0,
                    Err(e) => e,
                }
            }
            Err(e) => e,
        },
        SYS_DUP => crate::vfs::dup(arg1),
        SYS_DUP2 => crate::vfs::dup2(arg1, arg2, false),
        SYS_DUP3 => {
            let r = crate::vfs::dup2(arg1, arg2, true);
            if r >= 0 && (arg3 & 0o2000000) != 0 {
                crate::vfs::set_cloexec(r as u64, true);
            }
            r
        }
        SYS_GETPID => crate::sched::current_pid() as i64,
        SYS_GETTID => crate::sched::current_tid() as i64,
        SYS_GETPPID => crate::sched::current_ppid() as i64,
        SYS_GETPGRP => crate::sched::current_pgid() as i64,
        SYS_GETPGID => crate::sched::get_pgid(arg1),
        SYS_SETPGID => crate::sched::set_pgid(arg1, arg2),
        SYS_SETSID => crate::sched::setsid(),
        SYS_GETSID => crate::sched::getsid(arg1),
        SYS_SET_TID_ADDRESS => {
            crate::sched::set_clear_child_tid(arg1);
            crate::sched::current_tid() as i64
        }
        SYS_SCHED_YIELD => {
            crate::sched::yield_now();
            0
        }
        SYS_NANOSLEEP => handle_nanosleep(arg1),
        SYS_CLOCK_NANOSLEEP => handle_nanosleep(arg3),
        SYS_FUTEX => handle_futex(arg1, arg2, arg3, arg4, arg5, arg6),
        SYS_SET_ROBUST_LIST | SYS_GET_ROBUST_LIST => 0,
        SYS_CLONE => handle_clone(frame, arg1, arg2, arg3, arg4, arg5),
        SYS_FORK | SYS_VFORK => handle_clone(frame, 0, 0, 0, 0, 0),
        SYS_CLONE3 => handle_clone3(frame, arg1, arg2),
        SYS_WAIT4 => handle_wait4(arg1 as i64, arg2, arg3),
        SYS_WAITID => {
            let pid_target = if arg1 == 0 { -1 } else { arg2 as i64 };
            match crate::sched::wait4(pid_target, (arg4 & 1) != 0) {
                Ok(Some((pid, code))) => {
                    if arg3 != 0 {
                        let _ = write_user_val(arg3 + 16, &(pid as i32));
                        let _ = write_user_val(arg3 + 20, &code);
                    }
                    0
                }
                Ok(None) => 0,
                Err(e) => e,
            }
        }
        SYS_EXECVE => {
            let r = handle_execve(frame, arg1, arg2, arg3);
            if r == 0 {
                return;
            }
            r
        }
        SYS_EXECVEAT => {
            let r = handle_execve(frame, arg2, arg3, arg4);
            if r == 0 {
                return;
            }
            r
        }
        SYS_SENDFILE => handle_sendfile(arg1, arg2, arg3, arg4),
        SYS_UNAME => {
            let mut buf = [0u8; 390];
            write_utsname_field(&mut buf, 0, b"Linux");
            write_utsname_field(&mut buf, 1, b"ranel");
            write_utsname_field(&mut buf, 2, b"6.6.0-ranel");
            write_utsname_field(&mut buf, 3, b"#1 SMP Ranel Sandbox");
            write_utsname_field(&mut buf, 4, b"x86_64");
            match copy_to_user(arg1, &buf) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        SYS_FCNTL => match arg2 {
            F_DUPFD => crate::vfs::dup_min(arg1, arg3),
            F_DUPFD_CLOEXEC => {
                let r = crate::vfs::dup_min(arg1, arg3);
                if r >= 0 {
                    crate::vfs::set_cloexec(r as u64, true);
                }
                r
            }
            F_GETFD => crate::vfs::get_cloexec(arg1),
            F_SETFD => {
                crate::vfs::set_cloexec(arg1, (arg3 & 1) != 0);
                0
            }
            F_GETFL | F_SETFL => 0,
            _ => 0,
        },
        SYS_FTRUNCATE => crate::vfs::ftruncate(arg1, arg2),
        SYS_GETCWD => {
            let cwd = crate::vfs::getcwd();
            let need = cwd.len() + 1;
            if (arg2 as usize) < need {
                ERANGE
            } else {
                let mut buf = vec![0u8; need];
                buf[..cwd.len()].copy_from_slice(cwd.as_bytes());
                match copy_to_user(arg1, &buf) {
                    Ok(()) => need as i64,
                    Err(e) => e,
                }
            }
        }
        SYS_CHDIR => match read_user_cstr(arg1, 512) {
            Ok(path) => crate::vfs::chdir(&path),
            Err(e) => e,
        },
        SYS_FCHDIR => crate::vfs::fchdir(arg1),
        SYS_RENAME => match (read_user_cstr(arg1, 512), read_user_cstr(arg2, 512)) {
            (Ok(old_p), Ok(new_p)) => crate::vfs::rename_at(AT_FDCWD, &old_p, AT_FDCWD, &new_p),
            (Err(e), _) | (_, Err(e)) => e,
        },
        SYS_MKDIR => match read_user_cstr(arg1, 512) {
            Ok(path) => crate::vfs::mkdir_at(AT_FDCWD, &path),
            Err(e) => e,
        },
        SYS_RMDIR => match read_user_cstr(arg1, 512) {
            Ok(path) => crate::vfs::rmdir_at(AT_FDCWD, &path),
            Err(e) => e,
        },
        SYS_UNLINK => match read_user_cstr(arg1, 512) {
            Ok(path) => crate::vfs::unlink_at(AT_FDCWD, &path, 0),
            Err(e) => e,
        },
        SYS_READLINK => match read_user_cstr(arg1, 512) {
            Ok(path) if path == "/proc/self/exe" => {
                let val = b"/ranel-guest";
                let n = (arg3 as usize).min(val.len());
                match copy_to_user(arg2, &val[..n]) {
                    Ok(()) => n as i64,
                    Err(e) => e,
                }
            }
            Ok(_) => EINVAL,
            Err(e) => e,
        },
        SYS_GETUID | SYS_GETGID | SYS_GETEUID | SYS_GETEGID => 0,
        SYS_UMASK => PROCESS_UMASK.swap((arg1 as u32) & 0o777, Ordering::Relaxed) as i64,
        SYS_GETTIMEOFDAY => {
            if arg1 != 0 {
                let us = crate::sandbox::clock_us();
                let tv = TimeVal {
                    tv_sec: (us / 1_000_000) as i64,
                    tv_usec: (us % 1_000_000) as i64,
                };
                match write_user_val(arg1, &tv) {
                    Ok(()) => 0,
                    Err(e) => e,
                }
            } else {
                0
            }
        }
        SYS_GETRLIMIT => write_rlimit(arg1, arg2),
        SYS_STATFS => match read_user_cstr(arg1, 512) {
            Ok(_) => write_statfs_buf(arg2),
            Err(e) => e,
        },
        SYS_FSTATFS => write_statfs_buf(arg2),
        SYS_ARCH_PRCTL => match arg1 {
            ARCH_SET_FS => {
                if arg2 >= USER_ADDR_MAX {
                    EINVAL
                } else {
                    crate::sched::set_current_fs_base(arg2);
                    0
                }
            }
            ARCH_GET_FS => {
                let val = unsafe { Msr::new(0xC000_0100).read() };
                match write_user_val(arg2, &val) {
                    Ok(()) => 0,
                    Err(e) => e,
                }
            }
            _ => EINVAL,
        },
        SYS_SCHED_GETAFFINITY => {
            if arg2 < 8 {
                EINVAL
            } else {
                let cpus = crate::smp::online_cpus().clamp(1, 64);
                let mask = if cpus == 64 { u64::MAX } else { (1u64 << cpus) - 1 };
                match write_user_val(arg3, &mask) {
                    Ok(()) => 8,
                    Err(e) => e,
                }
            }
        }
        SYS_TIME => {
            let sec = (crate::sandbox::clock_ms() / 1000) as i64;
            if arg1 != 0 {
                match write_user_val(arg1, &sec) {
                    Ok(()) => sec,
                    Err(e) => e,
                }
            } else {
                sec
            }
        }
        SYS_GETDENTS64 => {
            let len = arg3.min(65536) as usize;
            let mut kbuf = vec![0u8; len];
            let n = crate::vfs::getdents64(arg1, &mut kbuf);
            if n > 0 {
                match copy_to_user(arg2, &kbuf[..n as usize]) {
                    Ok(()) => n,
                    Err(e) => e,
                }
            } else {
                n
            }
        }
        SYS_CLOCK_GETTIME => {
            let us = crate::sandbox::clock_us();
            let ts = TimeSpec {
                tv_sec: (us / 1_000_000) as i64,
                tv_nsec: ((us % 1_000_000) * 1_000) as i64,
            };
            match write_user_val(arg2, &ts) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        SYS_EPOLL_CREATE1 => crate::vfs::epoll_create1(),
        SYS_EPOLL_CTL => {
            if arg2 == crate::vfs::EPOLL_CTL_DEL {
                crate::vfs::epoll_ctl(arg1, arg2, arg3, 0, 0)
            } else {
                match read_user_val::<EpollEvent>(arg4) {
                    Ok(ev) => crate::vfs::epoll_ctl(arg1, arg2, arg3, ev.events, ev.data),
                    Err(e) => e,
                }
            }
        }
        SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => handle_epoll_wait(arg1, arg2, arg3),
        SYS_EVENTFD => crate::vfs::eventfd2(arg1, 0),
        SYS_EVENTFD2 => crate::vfs::eventfd2(arg1, arg2),
        SYS_OPENAT => match read_user_cstr(arg2, 512) {
            Ok(path) => crate::vfs::open_at(arg1 as i32, &path, arg3),
            Err(e) => e,
        },
        SYS_MKDIRAT => match read_user_cstr(arg2, 512) {
            Ok(path) => crate::vfs::mkdir_at(arg1 as i32, &path),
            Err(e) => e,
        },
        SYS_NEWFSTATAT => match read_user_cstr(arg2, 512) {
            Ok(path) => {
                if path.is_empty() && (arg4 & AT_EMPTY_PATH) != 0 {
                    match crate::vfs::stat_fd(arg1) {
                        Ok((mode, size)) => write_stat_buf(arg3, mode, size),
                        Err(e) => e,
                    }
                } else {
                    match crate::vfs::stat_path_at(arg1 as i32, &path) {
                        Ok((mode, size)) => write_stat_buf(arg3, mode, size),
                        Err(e) => e,
                    }
                }
            }
            Err(e) => e,
        },
        SYS_UNLINKAT => match read_user_cstr(arg2, 512) {
            Ok(path) => crate::vfs::unlink_at(arg1 as i32, &path, arg3),
            Err(e) => e,
        },
        SYS_RENAMEAT | SYS_RENAMEAT2 => match (read_user_cstr(arg2, 512), read_user_cstr(arg4, 512))
        {
            (Ok(old_p), Ok(new_p)) => {
                crate::vfs::rename_at(arg1 as i32, &old_p, arg3 as i32, &new_p)
            }
            (Err(e), _) | (_, Err(e)) => e,
        },
        SYS_READLINKAT => match read_user_cstr(arg2, 512) {
            Ok(path) if path == "/proc/self/exe" => {
                let val = b"/ranel-guest";
                let n = (arg4 as usize).min(val.len());
                match copy_to_user(arg3, &val[..n]) {
                    Ok(()) => n as i64,
                    Err(e) => e,
                }
            }
            Ok(_) => EINVAL,
            Err(e) => e,
        },
        SYS_FACCESSAT => handle_access(arg1 as i32, arg2, arg3),
        SYS_PRLIMIT64 => {
            if arg1 != 0 && arg1 != 1 {
                ESRCH
            } else if arg4 != 0 {
                write_rlimit(arg2, arg4)
            } else {
                0
            }
        }
        SYS_GETRANDOM => {
            let len = arg2.min(4096) as usize;
            let mut kbuf = vec![0u8; len];
            crate::sandbox::next_random_bytes(&mut kbuf);
            match copy_to_user(arg1, &kbuf) {
                Ok(()) => len as i64,
                Err(e) => e,
            }
        }
        SYS_STATX => ENOSYS,
        SYS_MEMFD_CREATE => crate::vfs::open_memfd(0),
        SYS_SHMGET => crate::ipc::create_shm(Some(arg1 as i32), (arg2 as usize).max(4096)) as i64,
        SYS_SHMAT => {
            let sz = crate::ipc::shm_size(arg1).max(4096) as u64;
            let prot = if (arg3 & 0x1000) != 0 { 1 } else { 3 }; // SHM_RDONLY
            crate::sandbox::map_shm_segment(arg1, arg2, sz, prot, arg2 != 0)
        }
        SYS_SHMDT => {
            if let Some(shm_id) = crate::ipc::remove_shm_attach(arg1) {
                let sz = crate::ipc::shm_size(shm_id).max(4096) as u64;
                crate::sandbox::sys_munmap(arg1, sz);
            }
            0
        }
        SYS_SHMCTL => 0,
        SYS_TIMERFD_CREATE => crate::vfs::open_timerfd((arg2 & 0o4000) != 0),
        SYS_TIMERFD_SETTIME => handle_timerfd_settime(arg1, arg3, arg4),
        SYS_TIMERFD_GETTIME => handle_timerfd_gettime(arg1, arg2),
        SYS_SIGNALFD4 => {
            let mask = read_user_val::<u64>(arg2).unwrap_or(0);
            crate::vfs::open_signalfd(mask, (arg4 & 0o4000) != 0)
        }
        SYS_SOCKET => handle_socket(arg1, arg2),
        SYS_SOCKETPAIR => handle_socketpair(arg1, arg2, arg4),
        SYS_BIND => handle_bind(arg1, arg2, arg3),
        SYS_LISTEN => handle_listen(arg1),
        SYS_CONNECT => handle_connect(arg1, arg2, arg3),
        SYS_ACCEPT => handle_accept(arg1, 0),
        SYS_ACCEPT4 => handle_accept(arg1, arg4),
        SYS_SENDTO => handle_sendto(arg1, arg2, arg3),
        SYS_RECVFROM => handle_recvfrom(arg1, arg2, arg3),
        SYS_SENDMSG => handle_sendmsg(arg1, arg2),
        SYS_RECVMSG => handle_recvmsg(arg1, arg2),
        SYS_SHUTDOWN | SYS_GETSOCKNAME | SYS_GETPEERNAME => 0,
        SYS_EXIT => crate::sched::exit_current_thread(arg1 as i32),
        SYS_EXIT_GROUP => crate::sched::exit_process_group(arg1 as i32),
        _ => {
            crate::audit::record_blocked();
            serial_println!("[ranel] blocked unsupported syscall {}", num);
            ENOSYS
        }
    };

    frame.rax = ret as u64;
}

fn handle_nanosleep(req_ptr: u64) -> i64 {
    if req_ptr == 0 {
        crate::sched::yield_now();
        return 0;
    }
    let Ok(ts) = read_user_val::<TimeSpec>(req_ptr) else {
        return -14; // EFAULT
    };
    if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return EINVAL;
    }
    let ms = (ts.tv_sec as u64)
        .saturating_mul(1000)
        .saturating_add((ts.tv_nsec as u64).div_ceil(1_000_000));
    if ms == 0 {
        crate::sched::yield_now();
    } else {
        crate::sched::sleep_ticks(ms);
    }
    0
}

fn handle_futex(uaddr: u64, op: u64, val: u64, timeout_ptr: u64, uaddr2: u64, val3: u64) -> i64 {
    const FUTEX_WAIT: u64 = 0;
    const FUTEX_WAKE: u64 = 1;
    const FUTEX_REQUEUE: u64 = 3;
    const FUTEX_CMP_REQUEUE: u64 = 4;
    const FUTEX_WAIT_BITSET: u64 = 9;
    const FUTEX_WAKE_BITSET: u64 = 10;
    const EAGAIN_FUTEX: i64 = -11;
    const ETIMEDOUT: i64 = -110;

    let cmd = op & 0x7F;
    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let Ok(cur) = read_user_val::<u32>(uaddr) else {
                return -14;
            };
            if cur != val as u32 {
                return EAGAIN_FUTEX;
            }
            let bitset = if cmd == FUTEX_WAIT_BITSET && val3 != 0 {
                val3 as u32
            } else {
                0xFFFF_FFFF
            };
            let timeout_ticks = if timeout_ptr != 0 {
                if let Ok(ts) = read_user_val::<TimeSpec>(timeout_ptr) {
                    if ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
                        Some(
                            (ts.tv_sec as u64)
                                .saturating_mul(1000)
                                .saturating_add((ts.tv_nsec as u64).div_ceil(1_000_000))
                                .max(1),
                        )
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if crate::sched::block_futex(uaddr, bitset, timeout_ticks) {
                0
            } else {
                ETIMEDOUT
            }
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let bitset = if cmd == FUTEX_WAKE_BITSET && val3 != 0 {
                val3 as u32
            } else {
                0xFFFF_FFFF
            };
            crate::sched::wake_futex(uaddr, (val as usize).max(1), bitset) as i64
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            if cmd == FUTEX_CMP_REQUEUE {
                let Ok(cur) = read_user_val::<u32>(uaddr) else {
                    return -14;
                };
                if cur != val3 as u32 {
                    return EAGAIN_FUTEX;
                }
            }
            crate::sched::requeue_futex(uaddr, val as usize, uaddr2, timeout_ptr as usize) as i64
        }
        _ => 0,
    }
}

fn handle_clone(
    frame: &SyscallFrame,
    flags: u64,
    newsp: u64,
    ptid: u64,
    ctid: u64,
    newtls: u64,
) -> i64 {
    const CLONE_VM: u64 = 0x0000_0100;
    const CLONE_THREAD: u64 = 0x0001_0000;
    const CLONE_SETTLS: u64 = 0x0008_0000;
    const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
    const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
    const CLONE_CHILD_SETTID: u64 = 0x0100_0000;

    let same_vm = (flags & CLONE_VM) != 0;
    let same_process = (flags & CLONE_THREAD) != 0 || same_vm;

    let cr3_phys = if same_vm {
        crate::sched::current_cr3()
    } else {
        match crate::sandbox::clone_current_address_space() {
            Ok(c) => c,
            Err(_) => return -12, // ENOMEM
        }
    };

    let (ucode, udata) = gdt::user_selectors();
    let child_rsp = if newsp != 0 { newsp } else { frame.rsp };
    let irq_frame = crate::sched::IrqFrame {
        r15: frame.r15,
        r14: frame.r14,
        r13: frame.r13,
        r12: frame.r12,
        r11: frame.r11,
        r10: frame.r10,
        r9: frame.r9,
        r8: frame.r8,
        rbp: frame.rbp,
        rbx: frame.rbx,
        rdi: frame.rdi,
        rsi: frame.rsi,
        rdx: frame.rdx,
        rcx: frame.rcx,
        rax: 0, // child returns 0
        rip: frame.rcx,
        cs: (ucode.0 | 3) as u64,
        rflags: (frame.r11 | 0x202) & !0x100,
        rsp: child_rsp,
        ss: (udata.0 | 3) as u64,
    };

    let fs_base = if (flags & CLONE_SETTLS) != 0 {
        newtls
    } else {
        unsafe { Msr::new(0xC000_0100).read() }
    };
    let gs_base = unsafe { Msr::new(0xC000_0101).read() };
    let clear_tid = if (flags & CLONE_CHILD_CLEARTID) != 0 {
        ctid
    } else {
        0
    };

    let (tid, pid) =
        crate::sched::spawn_user_task(same_process, cr3_phys, fs_base, gs_base, clear_tid, irq_frame);

    if !same_process {
        crate::vfs::fork_fds(crate::sched::current_pid(), pid);
    }

    if (flags & CLONE_PARENT_SETTID) != 0 && ptid != 0 {
        let _ = write_user_val(ptid, &(tid as u32));
    }
    if (flags & CLONE_CHILD_SETTID) != 0 && ctid != 0 && same_vm {
        let _ = write_user_val(ctid, &(tid as u32));
    }

    if same_process {
        tid as i64
    } else {
        pid as i64
    }
}

fn handle_clone3(frame: &SyscallFrame, args_ptr: u64, size: u64) -> i64 {
    if args_ptr == 0 || size < 64 {
        return EINVAL;
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CloneArgs {
        flags: u64,
        pidfd: u64,
        child_tid: u64,
        parent_tid: u64,
        exit_signal: u64,
        stack: u64,
        stack_size: u64,
        tls: u64,
    }
    let Ok(ca) = read_user_val::<CloneArgs>(args_ptr) else {
        return -14;
    };
    let newsp = if ca.stack != 0 {
        ca.stack.saturating_add(ca.stack_size)
    } else {
        0
    };
    handle_clone(frame, ca.flags, newsp, ca.parent_tid, ca.child_tid, ca.tls)
}

fn handle_wait4(target_pid: i64, status_ptr: u64, options: u64) -> i64 {
    let nohang = (options & 1) != 0;
    match crate::sched::wait4(target_pid, nohang) {
        Ok(Some((pid, code))) => {
            if status_ptr != 0 {
                let wstatus = (code & 0xFF) << 8;
                let _ = write_user_val(status_ptr, &wstatus);
            }
            pid as i64
        }
        Ok(None) => 0,
        Err(e) => e,
    }
}

fn read_user_cstr_array(ptr: u64) -> alloc::vec::Vec<alloc::string::String> {
    let mut out = alloc::vec::Vec::new();
    if ptr == 0 {
        return out;
    }
    for i in 0..64u64 {
        let Ok(item_ptr) = read_user_val::<u64>(ptr + i * 8) else {
            break;
        };
        if item_ptr == 0 {
            break;
        }
        if let Ok(s) = read_user_cstr(item_ptr, 512) {
            out.push(s);
        }
    }
    out
}

fn handle_execve(frame: &mut SyscallFrame, path_ptr: u64, argv_ptr: u64, envp_ptr: u64) -> i64 {
    let Ok(raw_path) = read_user_cstr(path_ptr, 512) else {
        return -14;
    };
    let mut argv = read_user_cstr_array(argv_ptr);
    let envp = read_user_cstr_array(envp_ptr);

    let mut file_bytes = if raw_path == "/proc/self/exe" {
        crate::sandbox::main_elf_bytes()
    } else {
        let cand = alloc::vec![raw_path.clone()];
        if let Some((_p, data)) = crate::vfs::read_file_bytes_ci(&cand) {
            data
        } else if raw_path.starts_with("/bin/") || raw_path.starts_with("/usr/bin/") {
            // BusyBox / self-applet exec fallback
            crate::sandbox::main_elf_bytes()
        } else {
            return -2; // ENOENT
        }
    };

    // #! Shebang resolution
    if file_bytes.starts_with(b"#!") {
        if let Some(nl) = file_bytes.iter().position(|&b| b == b'\n') {
            if let Ok(line) = core::str::from_utf8(&file_bytes[2..nl]) {
                let trimmed = line.trim();
                let mut parts = trimmed.splitn(2, |c: char| c.is_ascii_whitespace());
                if let Some(interp) = parts.next() {
                    let mut new_argv = alloc::vec![alloc::string::String::from(interp)];
                    if let Some(opt_arg) = parts.next() {
                        let oa = opt_arg.trim();
                        if !oa.is_empty() {
                            new_argv.push(alloc::string::String::from(oa));
                        }
                    }
                    new_argv.push(raw_path.clone());
                    if argv.len() > 1 {
                        new_argv.extend_from_slice(&argv[1..]);
                    }
                    argv = new_argv;
                    let cand = alloc::vec![alloc::string::String::from(interp)];
                    if let Some((_p, idata)) = crate::vfs::read_file_bytes_ci(&cand) {
                        file_bytes = idata;
                    } else {
                        file_bytes = crate::sandbox::main_elf_bytes();
                    }
                }
            }
        }
    }

    if file_bytes.is_empty() || !file_bytes.starts_with(b"\x7fELF") {
        return -8; // ENOEXEC
    }

    let Ok((_new_cr3, new_entry, new_rsp)) =
        crate::sandbox::exec_in_new_address_space(&file_bytes, &argv, &envp)
    else {
        return -8;
    };

    crate::vfs::close_cloexec_fds();
    frame.rcx = new_entry;
    frame.rsp = new_rsp;
    frame.r11 = 0x202;
    frame.rax = 0;
    frame.rdi = 0;
    frame.rsi = 0;
    frame.rdx = 0;
    0
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ITimerSpec {
    it_interval: TimeSpec,
    it_value: TimeSpec,
}

fn ts_to_ms(ts: TimeSpec) -> u64 {
    if ts.tv_sec <= 0 && ts.tv_nsec <= 0 {
        return 0;
    }
    (ts.tv_sec.max(0) as u64)
        .saturating_mul(1000)
        .saturating_add((ts.tv_nsec.max(0) as u64).div_ceil(1_000_000))
        .max(1)
}

fn handle_timerfd_settime(fd: u64, new_ptr: u64, old_ptr: u64) -> i64 {
    if old_ptr != 0 {
        let _ = handle_timerfd_gettime(fd, old_ptr);
    }
    let Ok(spec) = read_user_val::<ITimerSpec>(new_ptr) else {
        return -14;
    };
    crate::vfs::set_timerfd(fd, ts_to_ms(spec.it_interval), ts_to_ms(spec.it_value))
}

fn handle_timerfd_gettime(fd: u64, cur_ptr: u64) -> i64 {
    let Some((iv_ms, rem_ms)) = crate::vfs::get_timerfd(fd) else {
        return -9;
    };
    let spec = ITimerSpec {
        it_interval: TimeSpec {
            tv_sec: (iv_ms / 1000) as i64,
            tv_nsec: ((iv_ms % 1000) * 1_000_000) as i64,
        },
        it_value: TimeSpec {
            tv_sec: (rem_ms / 1000) as i64,
            tv_nsec: ((rem_ms % 1000) * 1_000_000) as i64,
        },
    };
    match write_user_val(cur_ptr, &spec) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn handle_socket(domain: u64, sock_type: u64) -> i64 {
    if domain != 1 {
        return -97; // EAFNOSUPPORT
    }
    let nonblock = (sock_type & 0o4000) != 0;
    let id = crate::ipc::create_unix_socket(sock_type as u32);
    crate::vfs::open_unix_socket(id, nonblock)
}

fn handle_socketpair(domain: u64, sock_type: u64, sv_ptr: u64) -> i64 {
    if domain != 1 {
        return -97;
    }
    let nonblock = (sock_type & 0o4000) != 0;
    let (s0, s1) = crate::ipc::create_unix_pair(sock_type as u32);
    let fd0 = crate::vfs::open_unix_socket(s0, nonblock);
    let fd1 = crate::vfs::open_unix_socket(s1, nonblock);
    if fd0 < 0 || fd1 < 0 {
        return -24;
    }
    let pair = [fd0 as i32, fd1 as i32];
    match write_user_val(sv_ptr, &pair) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn read_sockaddr_un(addr_ptr: u64, addr_len: u64) -> Result<alloc::string::String, i64> {
    if addr_ptr == 0 || addr_len < 3 {
        return Err(EINVAL);
    }
    let cap = (addr_len as usize).min(110);
    let mut raw = vec![0u8; cap];
    copy_from_user(&mut raw, addr_ptr)?;
    let path_bytes = &raw[2..];
    if path_bytes[0] == 0 {
        // Abstract namespace
        let end = path_bytes[1..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| p + 1)
            .unwrap_or(path_bytes.len());
        let name = alloc::string::String::from_utf8_lossy(&path_bytes[1..end]);
        Ok(alloc::format!("@{}", name))
    } else {
        let end = path_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(path_bytes.len());
        Ok(alloc::string::String::from(
            alloc::string::String::from_utf8_lossy(&path_bytes[..end]).as_ref(),
        ))
    }
}

fn handle_bind(fd: u64, addr_ptr: u64, addr_len: u64) -> i64 {
    let Some((sock_id, _)) = crate::vfs::unix_sock_id_for_fd(fd) else {
        return -88;
    };
    match read_sockaddr_un(addr_ptr, addr_len) {
        Ok(addr) => crate::ipc::unix_bind(sock_id, &addr),
        Err(e) => e,
    }
}

fn handle_listen(fd: u64) -> i64 {
    let Some((sock_id, _)) = crate::vfs::unix_sock_id_for_fd(fd) else {
        return -88;
    };
    crate::ipc::unix_listen(sock_id)
}

fn handle_connect(fd: u64, addr_ptr: u64, addr_len: u64) -> i64 {
    let Some((sock_id, _)) = crate::vfs::unix_sock_id_for_fd(fd) else {
        return -88;
    };
    match read_sockaddr_un(addr_ptr, addr_len) {
        Ok(addr) => crate::ipc::unix_connect(sock_id, &addr),
        Err(e) => e,
    }
}

fn handle_accept(fd: u64, flags: u64) -> i64 {
    let Some((sock_id, nonblock)) = crate::vfs::unix_sock_id_for_fd(fd) else {
        return -88;
    };
    let child_nonblock = (flags & 0o4000) != 0;
    loop {
        match crate::ipc::unix_try_accept(sock_id) {
            Ok(Some(new_sock_id)) => return crate::vfs::open_unix_socket(new_sock_id, child_nonblock),
            Ok(None) => {
                if nonblock {
                    return -11; // EAGAIN
                }
                crate::sched::yield_now();
            }
            Err(e) => return e,
        }
    }
}

fn handle_sendto(fd: u64, buf_ptr: u64, len: u64) -> i64 {
    let Some((sock_id, _)) = crate::vfs::unix_sock_id_for_fd(fd) else {
        return -88;
    };
    let capped = len.min(65536) as usize;
    if capped == 0 {
        return crate::ipc::unix_send(sock_id, &[], alloc::vec::Vec::new());
    }
    let mut buf = vec![0u8; capped];
    match copy_from_user(&mut buf, buf_ptr) {
        Ok(()) => crate::ipc::unix_send(sock_id, &buf, alloc::vec::Vec::new()),
        Err(e) => e,
    }
}

fn handle_recvfrom(fd: u64, buf_ptr: u64, len: u64) -> i64 {
    let Some((sock_id, nonblock)) = crate::vfs::unix_sock_id_for_fd(fd) else {
        return -88;
    };
    let capped = len.min(65536) as usize;
    loop {
        match crate::ipc::unix_try_recv(sock_id, capped) {
            Ok(Some(msg)) => {
                let n = msg.data.len().min(capped);
                if n > 0 {
                    if let Err(e) = copy_to_user(buf_ptr, &msg.data[..n]) {
                        return e;
                    }
                }
                return n as i64;
            }
            Ok(None) => {
                if nonblock {
                    return -11;
                }
                crate::sched::yield_now();
            }
            Err(e) => return e,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UserMsgHdr {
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
#[derive(Clone, Copy)]
struct UserCMsgHdr {
    cmsg_len: u64,
    cmsg_level: i32,
    cmsg_type: i32,
}

fn handle_sendmsg(fd: u64, msg_ptr: u64) -> i64 {
    let Some((sock_id, _)) = crate::vfs::unix_sock_id_for_fd(fd) else {
        return -88;
    };
    let Ok(hdr) = read_user_val::<UserMsgHdr>(msg_ptr) else {
        return -14;
    };
    let mut payload = alloc::vec::Vec::new();
    for i in 0..hdr.msg_iovlen.min(64) {
        let Ok(iov) = read_user_val::<IoVec>(hdr.msg_iov + i * 16) else {
            return -14;
        };
        let len = iov.len.min(65536) as usize;
        if len > 0 {
            let mut chunk = vec![0u8; len];
            if let Err(e) = copy_from_user(&mut chunk, iov.base) {
                return e;
            }
            payload.extend_from_slice(&chunk);
        }
    }

    let mut rights = alloc::vec::Vec::new();
    if hdr.msg_control != 0 && hdr.msg_controllen >= 16 {
        if let Ok(cm) = read_user_val::<UserCMsgHdr>(hdr.msg_control) {
            if cm.cmsg_level == 1 && cm.cmsg_type == 1 && cm.cmsg_len > 16 {
                let fd_count = ((cm.cmsg_len - 16) / 4).min(16);
                for j in 0..fd_count {
                    if let Ok(pass_fd) = read_user_val::<i32>(hdr.msg_control + 16 + j * 4) {
                        if let Some(hid) = crate::vfs::export_handle_for_fd(pass_fd as u64) {
                            rights.push(hid);
                        }
                    }
                }
            }
        }
    }

    crate::ipc::unix_send(sock_id, &payload, rights)
}

fn handle_recvmsg(fd: u64, msg_ptr: u64) -> i64 {
    let Some((sock_id, nonblock)) = crate::vfs::unix_sock_id_for_fd(fd) else {
        return -88;
    };
    let Ok(mut hdr) = read_user_val::<UserMsgHdr>(msg_ptr) else {
        return -14;
    };

    let mut total_cap = 0usize;
    let mut iovs = alloc::vec::Vec::new();
    for i in 0..hdr.msg_iovlen.min(64) {
        let Ok(iov) = read_user_val::<IoVec>(hdr.msg_iov + i * 16) else {
            return -14;
        };
        total_cap = total_cap.saturating_add(iov.len.min(65536) as usize);
        iovs.push(iov);
    }

    let msg = loop {
        match crate::ipc::unix_try_recv(sock_id, total_cap.max(1)) {
            Ok(Some(m)) => break m,
            Ok(None) => {
                if nonblock {
                    return -11;
                }
                crate::sched::yield_now();
            }
            Err(e) => return e,
        }
    };

    let mut copied = 0usize;
    for iov in &iovs {
        if copied >= msg.data.len() {
            break;
        }
        let chunk = (msg.data.len() - copied).min(iov.len as usize);
        if chunk > 0 {
            if let Err(e) = copy_to_user(iov.base, &msg.data[copied..copied + chunk]) {
                return e;
            }
            copied += chunk;
        }
    }

    if hdr.msg_control != 0 && hdr.msg_controllen >= 16 && !msg.rights_handles.is_empty() {
        let max_fds = ((hdr.msg_controllen - 16) / 4) as usize;
        let mut installed = 0usize;
        for &hid in msg.rights_handles.iter().take(max_fds) {
            let new_fd = crate::vfs::install_handle_as_fd(hid);
            if new_fd >= 0 {
                let _ = write_user_val(
                    hdr.msg_control + 16 + (installed as u64) * 4,
                    &(new_fd as i32),
                );
                installed += 1;
            }
        }
        if installed > 0 {
            let cm = UserCMsgHdr {
                cmsg_len: 16 + (installed as u64) * 4,
                cmsg_level: 1,
                cmsg_type: 1,
            };
            let _ = write_user_val(hdr.msg_control, &cm);
            hdr.msg_controllen = (cm.cmsg_len + 7) & !7;
        } else {
            hdr.msg_controllen = 0;
        }
    } else {
        hdr.msg_controllen = 0;
    }
    hdr.msg_flags = 0;
    let _ = write_user_val(msg_ptr, &hdr);

    copied as i64
}
