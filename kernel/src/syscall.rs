use alloc::vec;
use core::arch::global_asm;
use core::sync::atomic::{AtomicU32, Ordering};
use x86_64::registers::model_specific::{Efer, EferFlags, LStar, Msr, SFMask, Star};
use x86_64::registers::rflags::RFlags;
use x86_64::VirtAddr;

use crate::gdt;
use crate::qemu::QemuExitCode;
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
const SYS_DUP: u64 = 32;
const SYS_DUP2: u64 = 33;
const SYS_GETPID: u64 = 39;
const SYS_SENDFILE: u64 = 40;
const SYS_EXIT: u64 = 60;
const SYS_KILL: u64 = 62;
const SYS_UNAME: u64 = 63;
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
const SYS_GETPPID: u64 = 110;
const SYS_GETPGRP: u64 = 111;
const SYS_GETPGID: u64 = 121;
const SYS_GETSID: u64 = 124;
const SYS_SIGALTSTACK: u64 = 131;
const SYS_STATFS: u64 = 137;
const SYS_FSTATFS: u64 = 138;
const SYS_ARCH_PRCTL: u64 = 158;
const SYS_GETTID: u64 = 186;
const SYS_TIME: u64 = 201;
const SYS_SCHED_GETAFFINITY: u64 = 204;
const SYS_GETDENTS64: u64 = 217;
const SYS_SET_TID_ADDRESS: u64 = 218;
const SYS_CLOCK_GETTIME: u64 = 228;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_EPOLL_WAIT: u64 = 232;
const SYS_EPOLL_CTL: u64 = 233;
const SYS_TGKILL: u64 = 234;
const SYS_OPENAT: u64 = 257;
const SYS_MKDIRAT: u64 = 258;
const SYS_NEWFSTATAT: u64 = 262;
const SYS_UNLINKAT: u64 = 263;
const SYS_RENAMEAT: u64 = 264;
const SYS_READLINKAT: u64 = 267;
const SYS_FACCESSAT: u64 = 269;
const SYS_PPOLL: u64 = 271;
const SYS_EPOLL_PWAIT: u64 = 281;
const SYS_EVENTFD: u64 = 284;
const SYS_EVENTFD2: u64 = 290;
const SYS_EPOLL_CREATE1: u64 = 291;
const SYS_DUP3: u64 = 292;
const SYS_PIPE2: u64 = 293;
const SYS_PRLIMIT64: u64 = 302;
const SYS_RENAMEAT2: u64 = 316;
const SYS_GETRANDOM: u64 = 318;
const SYS_STATX: u64 = 332;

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

    let ret: i64 = match num {
        SYS_READ => {
            let len = arg3.min(65536) as usize;
            if len == 0 {
                0
            } else {
                let mut kbuf = vec![0u8; len];
                let n = crate::vfs::read(arg1, &mut kbuf);
                if n > 0 {
                    match copy_to_user(arg2, &kbuf[..n as usize]) {
                        Ok(()) => n,
                        Err(e) => e,
                    }
                } else {
                    n
                }
            }
        }
        SYS_WRITE => {
            let len = arg3.min(65536) as usize;
            if len == 0 {
                0
            } else {
                let mut kbuf = vec![0u8; len];
                match copy_from_user(&mut kbuf, arg2) {
                    Ok(()) => crate::vfs::write(arg1, &kbuf),
                    Err(e) => e,
                }
            }
        }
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
        SYS_PREAD64 => {
            let len = arg3.min(65536) as usize;
            if len == 0 {
                0
            } else {
                let mut kbuf = vec![0u8; len];
                let n = crate::vfs::pread(arg1, arg4 as usize, &mut kbuf);
                if n > 0 {
                    match copy_to_user(arg2, &kbuf[..n as usize]) {
                        Ok(()) => n,
                        Err(e) => e,
                    }
                } else {
                    n
                }
            }
        }
        SYS_PWRITE64 => {
            let len = arg3.min(65536) as usize;
            if len == 0 {
                0
            } else {
                let mut kbuf = vec![0u8; len];
                match copy_from_user(&mut kbuf, arg2) {
                    Ok(()) => crate::vfs::pwrite(arg1, arg4 as usize, &kbuf),
                    Err(e) => e,
                }
            }
        }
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
                    let mut kbuf = vec![0u8; capped];
                    let n = crate::vfs::read(arg1, &mut kbuf);
                    if n < 0 {
                        err = Some(n);
                        break;
                    }
                    if n > 0 {
                        if let Err(e) = copy_to_user(iov.base, &kbuf[..n as usize]) {
                            err = Some(e);
                            break;
                        }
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
                    let mut kbuf = vec![0u8; capped];
                    if let Err(e) = copy_from_user(&mut kbuf, iov.base) {
                        err = Some(e);
                        break;
                    }
                    let n = crate::vfs::write(arg1, &kbuf);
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
        SYS_PIPE | SYS_PIPE2 => match crate::vfs::pipe2() {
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
        SYS_DUP3 => crate::vfs::dup2(arg1, arg2, true),
        SYS_GETPID | SYS_GETTID | SYS_SET_TID_ADDRESS | SYS_GETPPID | SYS_GETPGRP
        | SYS_GETPGID | SYS_GETSID => 1,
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
            F_DUPFD | F_DUPFD_CLOEXEC => crate::vfs::dup_min(arg1, arg3),
            F_GETFD | F_SETFD | F_GETFL | F_SETFL => 0,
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
                    unsafe {
                        let mut fs_base = Msr::new(0xC000_0100);
                        fs_base.write(arg2);
                    }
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
        SYS_EXIT | SYS_EXIT_GROUP => {
            crate::vfs::emit_exports();
            serial_println!(
                "[ranel] guest exited with status {} (elapsed {} ms, ram {} KiB)",
                arg1,
                crate::timer::elapsed_ms(),
                crate::sandbox::guest_used_kib()
            );
            if arg1 == 0 {
                crate::audit::emit_and_exit("ok", 0, None, QemuExitCode::Success);
            } else {
                crate::audit::emit_and_exit(
                    "guest_error",
                    arg1 as u32,
                    None,
                    QemuExitCode::GuestFailed,
                );
            }
        }
        _ => {
            crate::audit::record_blocked();
            serial_println!("[ranel] blocked unsupported syscall {}", num);
            ENOSYS
        }
    };

    frame.rax = ret as u64;
}
