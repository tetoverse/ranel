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
const SYS_IOCTL: u64 = 16;
const SYS_READV: u64 = 19;
const SYS_WRITEV: u64 = 20;
const SYS_GETPID: u64 = 39;
const SYS_EXIT: u64 = 60;
const SYS_UNAME: u64 = 63;
const SYS_FCNTL: u64 = 72;
const SYS_GETCWD: u64 = 79;
const SYS_UNLINK: u64 = 87;
const SYS_GETUID: u64 = 102;
const SYS_GETGID: u64 = 104;
const SYS_GETEUID: u64 = 107;
const SYS_GETEGID: u64 = 108;
const SYS_SIGALTSTACK: u64 = 131;
const SYS_ARCH_PRCTL: u64 = 158;
const SYS_GETTID: u64 = 186;
const SYS_SCHED_GETAFFINITY: u64 = 204;
const SYS_SET_TID_ADDRESS: u64 = 218;
const SYS_CLOCK_GETTIME: u64 = 228;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_OPENAT: u64 = 257;
const SYS_NEWFSTATAT: u64 = 262;
const SYS_UNLINKAT: u64 = 263;
const SYS_GETRANDOM: u64 = 318;
const SYS_STATX: u64 = 332;

const ARCH_SET_FS: u64 = 0x1002;
const ARCH_GET_FS: u64 = 0x1003;
const AT_EMPTY_PATH: u64 = 0x1000;

const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const ENOSYS: i64 = -38;
const ENAMETOOLONG: i64 = -36;
const ERANGE: i64 = -34;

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
    push rcx
    push r11
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    push rdi
    push rsi
    push rdx
    push r10
    push r8
    push 0
    push r9

    mov r9, r8
    mov r8, r10
    mov rcx, rdx
    mov rdx, rsi
    mov rsi, rdi
    mov rdi, rax
    call syscall_dispatch

    pop r9
    add rsp, 8
    pop r8
    pop r10
    pop rdx
    pop rsi
    pop rdi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    pop r11
    pop rcx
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
    buf[0..8].copy_from_slice(&1u64.to_le_bytes()); // st_dev
    buf[8..16].copy_from_slice(&1u64.to_le_bytes()); // st_ino
    buf[16..24].copy_from_slice(&1u64.to_le_bytes()); // st_nlink
    buf[24..28].copy_from_slice(&mode.to_le_bytes()); // st_mode
    buf[48..56].copy_from_slice(&(size as i64).to_le_bytes()); // st_size
    buf[56..64].copy_from_slice(&4096i64.to_le_bytes()); // st_blksize
    let blocks = ((size + 511) / 512) as i64;
    buf[64..72].copy_from_slice(&blocks.to_le_bytes()); // st_blocks
    unsafe {
        core::ptr::copy_nonoverlapping(buf.as_ptr(), dst_ptr as *mut u8, 144);
    }
    0
}

fn write_utsname_field(buf: &mut [u8], field_idx: usize, val: &[u8]) {
    let start = field_idx * 65;
    let copy_len = val.len().min(64);
    buf[start..start + copy_len].copy_from_slice(&val[..copy_len]);
}

#[no_mangle]
extern "C" fn syscall_dispatch(
    num: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
    arg6: u64,
) -> i64 {
    match num {
        SYS_READ => {
            let len = arg3.min(65536);
            if let Err(e) = validate_user_range(arg2, len) {
                return e;
            }
            if len == 0 {
                return 0;
            }
            let dst = unsafe { core::slice::from_raw_parts_mut(arg2 as *mut u8, len as usize) };
            crate::vfs::read(arg1, dst)
        }
        SYS_WRITE => {
            let len = arg3.min(65536);
            if let Err(e) = validate_user_range(arg2, len) {
                return e;
            }
            if len == 0 {
                return 0;
            }
            let src = unsafe { core::slice::from_raw_parts(arg2 as *const u8, len as usize) };
            crate::vfs::write(arg1, src)
        }
        SYS_OPEN => {
            let path = match read_user_cstr(arg1, 512) {
                Ok(p) => p,
                Err(e) => return e,
            };
            crate::vfs::open(&path, arg2)
        }
        SYS_CLOSE => crate::vfs::close(arg1),
        SYS_FSTAT => match crate::vfs::stat_fd(arg1) {
            Ok((mode, size)) => write_stat_buf(arg2, mode, size),
            Err(e) => e,
        },
        SYS_POLL => 0,
        SYS_LSEEK => crate::vfs::lseek(arg1, arg2 as i64, arg3),
        SYS_MMAP => crate::sandbox::sys_mmap(arg1, arg2, arg3, arg4, arg5, arg6),
        SYS_MPROTECT => crate::sandbox::sys_mprotect(arg1, arg2, arg3),
        SYS_MUNMAP => crate::sandbox::sys_munmap(arg1, arg2),
        SYS_BRK => crate::sandbox::sys_brk(arg1),
        SYS_RT_SIGACTION | SYS_RT_SIGPROCMASK | SYS_SIGALTSTACK => 0,
        SYS_IOCTL => ENOTTY,
        SYS_READV => {
            if arg3 > 1024 {
                return EINVAL;
            }
            let iov_bytes = arg3 * 16;
            if let Err(e) = validate_user_range(arg2, iov_bytes) {
                return e;
            }
            let mut total: i64 = 0;
            for i in 0..arg3 {
                let entry_ptr = arg2 + i * 16;
                let base = unsafe { *(entry_ptr as *const u64) };
                let len = unsafe { *((entry_ptr + 8) as *const u64) };
                if len == 0 {
                    continue;
                }
                let capped = len.min(65536);
                if let Err(e) = validate_user_range(base, capped) {
                    return if total > 0 { total } else { e };
                }
                let dst = unsafe { core::slice::from_raw_parts_mut(base as *mut u8, capped as usize) };
                let n = crate::vfs::read(arg1, dst);
                if n < 0 {
                    return if total > 0 { total } else { n };
                }
                total += n;
                if (n as u64) < capped {
                    break;
                }
            }
            total
        }
        SYS_WRITEV => {
            if arg3 > 1024 {
                return EINVAL;
            }
            let iov_bytes = arg3 * 16;
            if let Err(e) = validate_user_range(arg2, iov_bytes) {
                return e;
            }
            let mut total: i64 = 0;
            for i in 0..arg3 {
                let entry_ptr = arg2 + i * 16;
                let base = unsafe { *(entry_ptr as *const u64) };
                let len = unsafe { *((entry_ptr + 8) as *const u64) };
                if len == 0 {
                    continue;
                }
                let capped = len.min(65536);
                if let Err(e) = validate_user_range(base, capped) {
                    return if total > 0 { total } else { e };
                }
                let src = unsafe { core::slice::from_raw_parts(base as *const u8, capped as usize) };
                let n = crate::vfs::write(arg1, src);
                if n < 0 {
                    return if total > 0 { total } else { n };
                }
                total += n;
            }
            total
        }
        SYS_GETPID | SYS_GETTID | SYS_SET_TID_ADDRESS => 1,
        SYS_UNAME => {
            if let Err(e) = validate_user_range(arg1, 390) {
                return e;
            }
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
        SYS_FCNTL => 0,
        SYS_GETCWD => {
            if arg2 < 2 {
                return ERANGE;
            }
            if let Err(e) = validate_user_range(arg1, 2) {
                return e;
            }
            unsafe {
                core::ptr::copy_nonoverlapping(b"/\0".as_ptr(), arg1 as *mut u8, 2);
            }
            2
        }
        SYS_UNLINK => {
            let path = match read_user_cstr(arg1, 512) {
                Ok(p) => p,
                Err(e) => return e,
            };
            crate::vfs::unlink(&path)
        }
        SYS_GETUID | SYS_GETGID | SYS_GETEUID | SYS_GETEGID => 0,
        SYS_ARCH_PRCTL => match arg1 {
            ARCH_SET_FS => {
                if arg2 >= USER_ADDR_MAX {
                    return EINVAL;
                }
                unsafe {
                    let mut fs_base = Msr::new(0xC000_0100);
                    fs_base.write(arg2);
                }
                0
            }
            ARCH_GET_FS => {
                if let Err(e) = validate_user_range(arg2, 8) {
                    return e;
                }
                let val = unsafe { Msr::new(0xC000_0100).read() };
                unsafe {
                    *(arg2 as *mut u64) = val;
                }
                0
            }
            _ => EINVAL,
        },
        SYS_SCHED_GETAFFINITY => {
            if arg2 < 8 {
                return EINVAL;
            }
            if let Err(e) = validate_user_range(arg3, 8) {
                return e;
            }
            unsafe {
                *(arg3 as *mut u64) = 1;
            }
            8
        }
        SYS_CLOCK_GETTIME => {
            if let Err(e) = validate_user_range(arg2, 16) {
                return e;
            }
            let ms = crate::timer::elapsed_ms();
            let tv_sec = (ms / 1000) as i64;
            let tv_nsec = ((ms % 1000) * 1_000_000) as i64;
            unsafe {
                *(arg2 as *mut i64) = tv_sec;
                *((arg2 + 8) as *mut i64) = tv_nsec;
            }
            0
        }
        SYS_OPENAT => {
            let path = match read_user_cstr(arg2, 512) {
                Ok(p) => p,
                Err(e) => return e,
            };
            crate::vfs::open(&path, arg3)
        }
        SYS_NEWFSTATAT => {
            let path = match read_user_cstr(arg2, 512) {
                Ok(p) => p,
                Err(e) => return e,
            };
            if path.is_empty() && (arg4 & AT_EMPTY_PATH) != 0 {
                match crate::vfs::stat_fd(arg1) {
                    Ok((mode, size)) => write_stat_buf(arg3, mode, size),
                    Err(e) => e,
                }
            } else {
                match crate::vfs::stat_path(&path) {
                    Ok((mode, size)) => write_stat_buf(arg3, mode, size),
                    Err(e) => e,
                }
            }
        }
        SYS_UNLINKAT => {
            let path = match read_user_cstr(arg2, 512) {
                Ok(p) => p,
                Err(e) => return e,
            };
            crate::vfs::unlink(&path)
        }
        SYS_GETRANDOM => {
            let len = arg2.min(4096);
            if let Err(e) = validate_user_range(arg1, len) {
                return e;
            }
            let mut state = unsafe { core::arch::x86_64::_rdtsc() } | 1;
            let dst = unsafe { core::slice::from_raw_parts_mut(arg1 as *mut u8, len as usize) };
            for b in dst.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = state as u8;
            }
            len as i64
        }
        SYS_STATX => ENOSYS,
        SYS_EXIT | SYS_EXIT_GROUP => {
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
    }
}
