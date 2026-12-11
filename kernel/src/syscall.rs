use alloc::string::String;
use core::arch::global_asm;
use x86_64::registers::model_specific::{Efer, EferFlags, LStar, Msr, SFMask, Star};
use x86_64::registers::rflags::RFlags;
use x86_64::VirtAddr;

use crate::gdt;
use crate::qemu::{exit_qemu, QemuExitCode};
use crate::serial_println;

pub const USER_ADDR_MIN: u64 = 0x1000;
pub const USER_ADDR_MAX: u64 = 0x0000_0080_0000_0000;

const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_OPEN: u64 = 2;
const SYS_CLOSE: u64 = 3;
const SYS_FSTAT: u64 = 5;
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
const SYS_PIPE: u64 = 22;
const SYS_DUP: u64 = 32;
const SYS_DUP2: u64 = 33;
const SYS_GETPID: u64 = 39;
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
const SYS_GETUID: u64 = 102;
const SYS_GETGID: u64 = 104;
const SYS_GETEUID: u64 = 107;
const SYS_GETEGID: u64 = 108;
const SYS_SIGALTSTACK: u64 = 131;
const SYS_STATFS: u64 = 137;
const SYS_FSTATFS: u64 = 138;
const SYS_ARCH_PRCTL: u64 = 158;
const SYS_GETTID: u64 = 186;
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
const SYS_PPOLL: u64 = 271;
const SYS_EPOLL_PWAIT: u64 = 281;
const SYS_EVENTFD: u64 = 284;
const SYS_EVENTFD2: u64 = 290;
const SYS_EPOLL_CREATE1: u64 = 291;
const SYS_DUP3: u64 = 292;
const SYS_PIPE2: u64 = 293;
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
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const ENOSYS: i64 = -38;
const ENAMETOOLONG: i64 = -36;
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
    SFMask::write(RFlags::INTERRUPT_FLAG);
}

fn validate_user_range(ptr: u64, len: u64) -> Result<(), i64> {
    if len == 0 {
        return Ok(());
    }
    let end = ptr.checked_add(len).ok_or(EFAULT)?;
    if ptr < USER_ADDR_MIN || end > USER_ADDR_MAX {
        return Err(EFAULT);
    }
    Ok(())
}

fn read_user_cstr(ptr: u64, max_len: usize) -> Result<String, i64> {
    if !(USER_ADDR_MIN..USER_ADDR_MAX).contains(&ptr) {
        return Err(EFAULT);
    }
    let mut bytes = alloc::vec::Vec::new();
    for i in 0..max_len {
        let addr = ptr.checked_add(i as u64).ok_or(EFAULT)?;
        if addr >= USER_ADDR_MAX {
            return Err(EFAULT);
        }
        let b = unsafe { *(addr as *const u8) };
        if b == 0 {
            return String::from_utf8(bytes).map_err(|_| EINVAL);
        }
        bytes.push(b);
    }
    Err(ENAMETOOLONG)
}

fn write_stat_buf(dst_ptr: u64, mode: u32, size: u64) -> i64 {
    if let Err(e) = validate_user_range(dst_ptr, 144) {
        return e;
    }
    let mut buf = [0u8; 144];
    buf[0..8].copy_from_slice(&1u64.to_le_bytes());
    buf[8..16].copy_from_slice(&1u64.to_le_bytes());
    buf[16..24].copy_from_slice(&1u64.to_le_bytes());
    buf[24..28].copy_from_slice(&mode.to_le_bytes());
    buf[48..56].copy_from_slice(&(size as i64).to_le_bytes());
    buf[56..64].copy_from_slice(&4096i64.to_le_bytes());
    let blocks = ((size + 511) / 512) as i64;
    buf[64..72].copy_from_slice(&blocks.to_le_bytes());
    unsafe {
        core::ptr::copy_nonoverlapping(buf.as_ptr(), dst_ptr as *mut u8, 144);
    }
    0
}

fn write_statfs_buf(dst_ptr: u64) -> i64 {
    if let Err(e) = validate_user_range(dst_ptr, 120) {
        return e;
    }
    let mut buf = [0u8; 120];
    buf[0..8].copy_from_slice(&0x0102_1994i64.to_le_bytes()); // TMPFS_MAGIC
    buf[8..16].copy_from_slice(&4096i64.to_le_bytes()); // f_bsize
    buf[16..24].copy_from_slice(&4096i64.to_le_bytes()); // f_blocks
    buf[24..32].copy_from_slice(&2048i64.to_le_bytes()); // f_bfree
    buf[32..40].copy_from_slice(&2048i64.to_le_bytes()); // f_bavail
    buf[64..72].copy_from_slice(&255i64.to_le_bytes()); // f_namelen
    buf[72..80].copy_from_slice(&4096i64.to_le_bytes()); // f_frsize
    unsafe {
        core::ptr::copy_nonoverlapping(buf.as_ptr(), dst_ptr as *mut u8, 120);
    }
    0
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
    let total_bytes = nfds * 8;
    if let Err(e) = validate_user_range(fds_ptr, total_bytes) {
        return e;
    }
    let mut ready_count = 0i64;
    for i in 0..nfds {
        let entry = fds_ptr + i * 8;
        let fd = unsafe { *(entry as *const i32) };
        let events = unsafe { *((entry + 4) as *const i16) } as u32;
        let revents = if fd < 0 {
            0u16
        } else if let Some(mask) = crate::vfs::fd_readiness(fd as u64) {
            (mask & (events | crate::vfs::POLLERR | crate::vfs::POLLHUP)) as u16
        } else {
            0x0020u16 // POLLNVAL
        };
        unsafe {
            *((entry + 6) as *mut u16) = revents;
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
    let total_bytes = maxevents * 12;
    if let Err(e) = validate_user_range(events_ptr, total_bytes) {
        return e;
    }
    let ready = match crate::vfs::epoll_wait(epfd, maxevents as usize) {
        Ok(list) => list,
        Err(e) => return e,
    };
    for (i, (ev, data)) in ready.iter().enumerate() {
        let ptr = events_ptr + (i as u64) * 12;
        unsafe {
            core::ptr::write_unaligned(ptr as *mut u32, *ev);
            core::ptr::write_unaligned((ptr + 4) as *mut u64, *data);
        }
    }
    ready.len() as i64
}

#[no_mangle]
extern "C" fn syscall_dispatch(frame: &mut SyscallFrame) {
    let num = frame.rax;
    if num >= crate::win32::WIN32_SYSCALL_BASE {
        frame.rax = crate::win32::dispatch(frame) as u64;
        return;
    }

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
            let len = arg3.min(65536);
            if let Err(e) = validate_user_range(arg2, len) {
                e
            } else if len == 0 {
                0
            } else {
                let dst =
                    unsafe { core::slice::from_raw_parts_mut(arg2 as *mut u8, len as usize) };
                crate::vfs::read(arg1, dst)
            }
        }
        SYS_WRITE => {
            let len = arg3.min(65536);
            if let Err(e) = validate_user_range(arg2, len) {
                e
            } else if len == 0 {
                0
            } else {
                let src = unsafe { core::slice::from_raw_parts(arg2 as *const u8, len as usize) };
                crate::vfs::write(arg1, src)
            }
        }
        SYS_OPEN => match read_user_cstr(arg1, 512) {
            Ok(path) => crate::vfs::open_at(AT_FDCWD, &path, arg2),
            Err(e) => e,
        },
        SYS_CLOSE => crate::vfs::close(arg1),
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
        SYS_IOCTL => ENOTTY,
        SYS_PREAD64 => {
            let len = arg3.min(65536);
            if let Err(e) = validate_user_range(arg2, len) {
                e
            } else if len == 0 {
                0
            } else {
                let dst =
                    unsafe { core::slice::from_raw_parts_mut(arg2 as *mut u8, len as usize) };
                crate::vfs::pread(arg1, arg4 as usize, dst)
            }
        }
        SYS_PWRITE64 => {
            let len = arg3.min(65536);
            if let Err(e) = validate_user_range(arg2, len) {
                e
            } else if len == 0 {
                0
            } else {
                let src = unsafe { core::slice::from_raw_parts(arg2 as *const u8, len as usize) };
                crate::vfs::pwrite(arg1, arg4 as usize, src)
            }
        }
        SYS_READV => {
            if arg3 > 1024 {
                EINVAL
            } else if let Err(e) = validate_user_range(arg2, arg3 * 16) {
                e
            } else {
                let mut total: i64 = 0;
                let mut err: Option<i64> = None;
                for i in 0..arg3 {
                    let entry_ptr = arg2 + i * 16;
                    let base = unsafe { *(entry_ptr as *const u64) };
                    let len = unsafe { *((entry_ptr + 8) as *const u64) };
                    if len == 0 {
                        continue;
                    }
                    let capped = len.min(65536);
                    if let Err(e) = validate_user_range(base, capped) {
                        err = Some(e);
                        break;
                    }
                    let dst =
                        unsafe { core::slice::from_raw_parts_mut(base as *mut u8, capped as usize) };
                    let n = crate::vfs::read(arg1, dst);
                    if n < 0 {
                        err = Some(n);
                        break;
                    }
                    total += n;
                    if (n as u64) < capped {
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
            } else if let Err(e) = validate_user_range(arg2, arg3 * 16) {
                e
            } else {
                let mut total: i64 = 0;
                let mut err: Option<i64> = None;
                for i in 0..arg3 {
                    let entry_ptr = arg2 + i * 16;
                    let base = unsafe { *(entry_ptr as *const u64) };
                    let len = unsafe { *((entry_ptr + 8) as *const u64) };
                    if len == 0 {
                        continue;
                    }
                    let capped = len.min(65536);
                    if let Err(e) = validate_user_range(base, capped) {
                        err = Some(e);
                        break;
                    }
                    let src =
                        unsafe { core::slice::from_raw_parts(base as *const u8, capped as usize) };
                    let n = crate::vfs::write(arg1, src);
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
        SYS_PIPE | SYS_PIPE2 => {
            if let Err(e) = validate_user_range(arg1, 8) {
                e
            } else {
                match crate::vfs::pipe2() {
                    Ok((r_fd, w_fd)) => {
                        unsafe {
                            *(arg1 as *mut i32) = r_fd as i32;
                            *((arg1 + 4) as *mut i32) = w_fd as i32;
                        }
                        0
                    }
                    Err(e) => e,
                }
            }
        }
        SYS_DUP => crate::vfs::dup(arg1),
        SYS_DUP2 => crate::vfs::dup2(arg1, arg2, false),
        SYS_DUP3 => crate::vfs::dup2(arg1, arg2, true),
        SYS_GETPID | SYS_GETTID | SYS_SET_TID_ADDRESS => 1,
        SYS_UNAME => {
            if let Err(e) = validate_user_range(arg1, 390) {
                e
            } else {
                let mut buf = [0u8; 390];
                write_utsname_field(&mut buf, 0, b"Linux");
                write_utsname_field(&mut buf, 1, b"ranel");
                write_utsname_field(&mut buf, 2, b"6.6.0-ranel");
                write_utsname_field(&mut buf, 3, b"#1 SMP Ranel Sandbox");
                write_utsname_field(&mut buf, 4, b"x86_64");
                unsafe {
                    core::ptr::copy_nonoverlapping(buf.as_ptr(), arg1 as *mut u8, 390);
                }
                0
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
            } else if let Err(e) = validate_user_range(arg1, need as u64) {
                e
            } else {
                unsafe {
                    core::ptr::copy_nonoverlapping(cwd.as_ptr(), arg1 as *mut u8, cwd.len());
                    *((arg1 + cwd.len() as u64) as *mut u8) = 0;
                }
                need as i64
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
                if let Err(e) = validate_user_range(arg2, n as u64) {
                    e
                } else {
                    unsafe {
                        core::ptr::copy_nonoverlapping(val.as_ptr(), arg2 as *mut u8, n);
                    }
                    n as i64
                }
            }
            Ok(_) => EINVAL,
            Err(e) => e,
        },
        SYS_GETUID | SYS_GETGID | SYS_GETEUID | SYS_GETEGID => 0,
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
                if let Err(e) = validate_user_range(arg2, 8) {
                    e
                } else {
                    let val = unsafe { Msr::new(0xC000_0100).read() };
                    unsafe {
                        *(arg2 as *mut u64) = val;
                    }
                    0
                }
            }
            _ => EINVAL,
        },
        SYS_SCHED_GETAFFINITY => {
            if arg2 < 8 {
                EINVAL
            } else if let Err(e) = validate_user_range(arg3, 8) {
                e
            } else {
                unsafe {
                    *(arg3 as *mut u64) = 1;
                }
                8
            }
        }
        SYS_GETDENTS64 => {
            let len = arg3.min(65536);
            if let Err(e) = validate_user_range(arg2, len) {
                e
            } else {
                let dst =
                    unsafe { core::slice::from_raw_parts_mut(arg2 as *mut u8, len as usize) };
                crate::vfs::getdents64(arg1, dst)
            }
        }
        SYS_CLOCK_GETTIME => {
            if let Err(e) = validate_user_range(arg2, 16) {
                e
            } else {
                let ms = crate::sandbox::clock_ms();
                let tv_sec = (ms / 1000) as i64;
                let tv_nsec = ((ms % 1000) * 1_000_000) as i64;
                unsafe {
                    *(arg2 as *mut i64) = tv_sec;
                    *((arg2 + 8) as *mut i64) = tv_nsec;
                }
                0
            }
        }
        SYS_EPOLL_CREATE1 => crate::vfs::epoll_create1(),
        SYS_EPOLL_CTL => {
            if arg2 == crate::vfs::EPOLL_CTL_DEL {
                crate::vfs::epoll_ctl(arg1, arg2, arg3, 0, 0)
            } else if let Err(e) = validate_user_range(arg4, 12) {
                e
            } else {
                let ev = unsafe { core::ptr::read_unaligned(arg4 as *const u32) };
                let data = unsafe { core::ptr::read_unaligned((arg4 + 4) as *const u64) };
                crate::vfs::epoll_ctl(arg1, arg2, arg3, ev, data)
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
                if let Err(e) = validate_user_range(arg3, n as u64) {
                    e
                } else {
                    unsafe {
                        core::ptr::copy_nonoverlapping(val.as_ptr(), arg3 as *mut u8, n);
                    }
                    n as i64
                }
            }
            Ok(_) => EINVAL,
            Err(e) => e,
        },
        SYS_GETRANDOM => {
            let len = arg2.min(4096);
            if let Err(e) = validate_user_range(arg1, len) {
                e
            } else {
                let dst =
                    unsafe { core::slice::from_raw_parts_mut(arg1 as *mut u8, len as usize) };
                crate::sandbox::next_random_bytes(dst);
                len as i64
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
                exit_qemu(QemuExitCode::Success);
            } else {
                exit_qemu(QemuExitCode::GuestFailed);
            }
        }
        _ => {
            serial_println!("[ranel] blocked unsupported syscall {}", num);
            ENOSYS
        }
    };

    frame.rax = ret as u64;
}
