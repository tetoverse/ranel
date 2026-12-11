use alloc::string::String;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use x86_64::registers::model_specific::Msr;
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTableFlags, Size4KiB,
};
use x86_64::VirtAddr;

use crate::qemu::{exit_qemu, QemuExitCode};
use crate::serial_println;
use crate::syscall::{SyscallFrame, USER_ADDR_MAX, USER_ADDR_MIN};
use crate::usermode::{USER_STACK_SIZE, USER_STACK_TOP};

pub const WIN32_SYSCALL_BASE: u64 = 0x10000;
pub const WIN32_SHIM_BASE: u64 = 0x0000_0000_0800_0000;
pub const WIN32_TEB_BASE: u64 = 0x0000_0000_0801_0000;
pub const WIN32_CMDLINE_BASE: u64 = 0x0000_0000_0802_0000;

const WIN32_HANDLE_OFFSET: u64 = 0x100;
const INVALID_HANDLE_VALUE: i64 = -1;
const FAKE_PROCESS_HEAP: u64 = 0x0000_0000_5000_0000;
pub const WIN32_UNSUPPORTED_ID: u32 = 255;

static LAST_ERROR: AtomicU32 = AtomicU32::new(0);
static IMAGE_BASE: AtomicU64 = AtomicU64::new(0);

pub fn shim_addr_for_id(id: u32) -> u64 {
    WIN32_SHIM_BASE + (id as u64) * 16
}

pub fn resolve_import(dll_name: &str, func_name: &str) -> u32 {
    let dll_lower = dll_name.to_ascii_lowercase();
    let is_core = dll_lower.starts_with("kernel32")
        || dll_lower.starts_with("ntdll")
        || dll_lower.starts_with("api-ms-win-core");
    if !is_core {
        return WIN32_UNSUPPORTED_ID;
    }

    match func_name {
        "ExitProcess" | "RtlExitUserProcess" => 0,
        "GetStdHandle" => 1,
        "WriteFile" => 2,
        "WriteConsoleA" => 3,
        "ReadFile" => 4,
        "CreateFileA" => 5,
        "CloseHandle" => 6,
        "DeleteFileA" => 7,
        "GetFileSizeEx" => 8,
        "SetFilePointerEx" => 9,
        "VirtualAlloc" => 10,
        "VirtualFree" => 11,
        "GetProcessHeap" => 12,
        "HeapAlloc" => 13,
        "HeapFree" => 14,
        "GetCommandLineA" => 15,
        "GetCurrentProcessId" => 16,
        "GetCurrentThreadId" => 17,
        "GetLastError" => 18,
        "SetLastError" => 19,
        "QueryPerformanceCounter" => 20,
        "QueryPerformanceFrequency" => 21,
        "GetModuleHandleA" => 22,
        "GetProcAddress" => 23,
        "TerminateProcess" => 24,
        "GetSystemTimeAsFileTime" => 25,
        "IsDebuggerPresent" => 26,
        "VirtualProtect" => 27,
        _ => WIN32_UNSUPPORTED_ID,
    }
}

fn map_win32_page(
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
    vaddr: u64,
    leaf_flags: PageTableFlags,
) -> Result<VirtAddr, &'static str> {
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(vaddr));
    let frame = frame_allocator
        .allocate_frame()
        .ok_or("out of physical frames for Win32 runtime")?;
    let frame_virt = phys_mem_offset + frame.start_address().as_u64();
    let parent_flags =
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;
    unsafe {
        core::ptr::write_bytes(frame_virt.as_mut_ptr::<u8>(), 0, 4096);
        mapper
            .map_to_with_table_flags(page, frame, leaf_flags, parent_flags, frame_allocator)
            .map_err(|_| "failed to map Win32 runtime page")?
            .flush();
    }
    Ok(frame_virt)
}

pub fn setup_runtime(
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
    image_base: u64,
    argv: &[String],
) -> Result<usize, &'static str> {
    LAST_ERROR.store(0, Ordering::Relaxed);
    IMAGE_BASE.store(image_base, Ordering::Relaxed);

    // 1. Executable Ring 3 trampoline page (256 slots x 16 bytes)
    let shim_flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    let shim_virt = map_win32_page(
        mapper,
        frame_allocator,
        phys_mem_offset,
        WIN32_SHIM_BASE,
        shim_flags,
    )?;
    for id in 0..256u32 {
        let syscall_nr = (WIN32_SYSCALL_BASE as u32 + id).to_le_bytes();
        let stub: [u8; 16] = [
            0x49,
            0x89,
            0xCA, // mov r10, rcx
            0xB8,
            syscall_nr[0],
            syscall_nr[1],
            syscall_nr[2],
            syscall_nr[3], // mov eax, WIN32_SYSCALL_BASE + id
            0x0F,
            0x05, // syscall
            0xC3, // ret
            0x90,
            0x90,
            0x90,
            0x90,
            0x90,
        ];
        unsafe {
            core::ptr::copy_nonoverlapping(
                stub.as_ptr(),
                (shim_virt + (id as u64) * 16).as_mut_ptr::<u8>(),
                16,
            );
        }
    }

    // 2. TEB (+0x000) and PEB (+0x800) page + IA32_GS_BASE
    let teb_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::NO_EXECUTE;
    let teb_virt = map_win32_page(
        mapper,
        frame_allocator,
        phys_mem_offset,
        WIN32_TEB_BASE,
        teb_flags,
    )?;
    let peb_user_addr = WIN32_TEB_BASE + 0x800;
    unsafe {
        let base = teb_virt.as_mut_ptr::<u8>();
        core::ptr::write_unaligned(base.add(0x08) as *mut u64, USER_STACK_TOP);
        core::ptr::write_unaligned(base.add(0x10) as *mut u64, USER_STACK_TOP - USER_STACK_SIZE);
        core::ptr::write_unaligned(base.add(0x30) as *mut u64, WIN32_TEB_BASE);
        core::ptr::write_unaligned(base.add(0x40) as *mut u64, 1); // UniqueProcess
        core::ptr::write_unaligned(base.add(0x48) as *mut u64, 1); // UniqueThread
        core::ptr::write_unaligned(base.add(0x60) as *mut u64, peb_user_addr);

        let peb = base.add(0x800);
        core::ptr::write_unaligned(peb.add(0x10) as *mut u64, image_base);
        core::ptr::write_unaligned(peb.add(0x30) as *mut u64, FAKE_PROCESS_HEAP);

        let mut gs_base = Msr::new(0xC000_0101);
        gs_base.write(WIN32_TEB_BASE);
    }

    // 3. Command line page
    let cmd_flags =
        PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::NO_EXECUTE;
    let cmd_virt = map_win32_page(
        mapper,
        frame_allocator,
        phys_mem_offset,
        WIN32_CMDLINE_BASE,
        cmd_flags,
    )?;
    let cmdline = if argv.is_empty() {
        String::from("ranel-guest.exe")
    } else {
        argv.join(" ")
    };
    let copy_len = cmdline.len().min(4095);
    unsafe {
        core::ptr::copy_nonoverlapping(
            cmdline.as_ptr(),
            cmd_virt.as_mut_ptr::<u8>(),
            copy_len,
        );
        *cmd_virt.as_mut_ptr::<u8>().add(copy_len) = 0;
    }

    Ok(3)
}

fn valid_user_range(ptr: u64, len: u64) -> bool {
    if len == 0 {
        return true;
    }
    let Some(end) = ptr.checked_add(len) else {
        return false;
    };
    ptr >= USER_ADDR_MIN && end <= USER_ADDR_MAX
}

fn read_user_cstr(ptr: u64, max_len: usize) -> Option<String> {
    if !(USER_ADDR_MIN..USER_ADDR_MAX).contains(&ptr) {
        return None;
    }
    let mut bytes = alloc::vec::Vec::new();
    for i in 0..max_len {
        let addr = ptr.checked_add(i as u64)?;
        if addr >= USER_ADDR_MAX {
            return None;
        }
        let b = unsafe { *(addr as *const u8) };
        if b == 0 {
            return String::from_utf8(bytes).ok();
        }
        bytes.push(b);
    }
    None
}

fn stack_arg(rsp: u64, idx: u64) -> u64 {
    let addr = rsp.saturating_add(0x28 + idx * 8);
    if valid_user_range(addr, 8) {
        unsafe { *(addr as *const u64) }
    } else {
        0
    }
}

fn normalize_win_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let bytes = replaced.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        String::from(&replaced[2..])
    } else {
        replaced
    }
}

fn win32_handle_to_fd(handle: u64) -> Option<u64> {
    if handle >= WIN32_HANDLE_OFFSET && handle != u64::MAX {
        Some(handle - WIN32_HANDLE_OFFSET)
    } else {
        None
    }
}

fn win_prot_to_linux(fl_protect: u64) -> u64 {
    match fl_protect & 0xFF {
        0x01 => 0,             // PAGE_NOACCESS
        0x02 => 1,             // PAGE_READONLY
        0x04 | 0x08 => 3,      // PAGE_READWRITE / WRITECOPY
        0x10 => 4,             // PAGE_EXECUTE
        0x20 => 5,             // PAGE_EXECUTE_READ
        0x40 | 0x80 => 7,      // PAGE_EXECUTE_READWRITE
        _ => 3,
    }
}

pub fn dispatch(frame: &mut SyscallFrame) -> i64 {
    let id = (frame.rax - WIN32_SYSCALL_BASE) as u32;
    let arg1 = frame.r10;
    let arg2 = frame.rdx;
    let arg3 = frame.r8;
    let arg4 = frame.r9;

    match id {
        // ExitProcess / TerminateProcess
        0 | 24 => {
            let code = if id == 0 { arg1 as u32 } else { arg2 as u32 };
            crate::vfs::emit_exports();
            serial_println!(
                "[ranel] guest exited with status {} (elapsed {} ms, ram {} KiB)",
                code,
                crate::timer::elapsed_ms(),
                crate::sandbox::guest_used_kib()
            );
            if code == 0 {
                exit_qemu(QemuExitCode::Success);
            } else {
                exit_qemu(QemuExitCode::GuestFailed);
            }
        }
        // GetStdHandle
        1 => match (arg1 as u32) as i32 {
            -10 => (WIN32_HANDLE_OFFSET + 0) as i64,
            -11 => (WIN32_HANDLE_OFFSET + 1) as i64,
            -12 => (WIN32_HANDLE_OFFSET + 2) as i64,
            _ => INVALID_HANDLE_VALUE,
        },
        // WriteFile / WriteConsoleA
        2 | 3 => {
            let Some(fd) = win32_handle_to_fd(arg1) else {
                LAST_ERROR.store(6, Ordering::Relaxed);
                return 0;
            };
            let len = (arg3 as u32) as u64;
            let capped = len.min(65536);
            if !valid_user_range(arg2, capped) {
                LAST_ERROR.store(87, Ordering::Relaxed);
                return 0;
            }
            let src = unsafe { core::slice::from_raw_parts(arg2 as *const u8, capped as usize) };
            let n = crate::vfs::write(fd, src);
            if n < 0 {
                LAST_ERROR.store(5, Ordering::Relaxed);
                return 0;
            }
            if arg4 != 0 && valid_user_range(arg4, 4) {
                unsafe { *(arg4 as *mut u32) = n as u32 };
            }
            1
        }
        // ReadFile
        4 => {
            let Some(fd) = win32_handle_to_fd(arg1) else {
                LAST_ERROR.store(6, Ordering::Relaxed);
                return 0;
            };
            let len = (arg3 as u32) as u64;
            let capped = len.min(65536);
            if !valid_user_range(arg2, capped) {
                LAST_ERROR.store(87, Ordering::Relaxed);
                return 0;
            }
            let dst =
                unsafe { core::slice::from_raw_parts_mut(arg2 as *mut u8, capped as usize) };
            let n = crate::vfs::read(fd, dst);
            if n < 0 {
                LAST_ERROR.store(5, Ordering::Relaxed);
                return 0;
            }
            if arg4 != 0 && valid_user_range(arg4, 4) {
                unsafe { *(arg4 as *mut u32) = n as u32 };
            }
            1
        }
        // CreateFileA
        5 => {
            let Some(raw_path) = read_user_cstr(arg1, 512) else {
                LAST_ERROR.store(87, Ordering::Relaxed);
                return INVALID_HANDLE_VALUE;
            };
            let path = normalize_win_path(&raw_path);
            let desired_access = arg2 as u32;
            let disposition = stack_arg(frame.rsp, 0) as u32;

            let want_read = (desired_access & 0x8000_0000) != 0;
            let want_write = (desired_access & 0x4000_0000) != 0;
            let mut flags: u64 = match (want_read, want_write) {
                (true, true) => 2,  // O_RDWR
                (false, true) => 1, // O_WRONLY
                _ => 0,             // O_RDONLY
            };
            match disposition {
                1 => flags |= 0o100 | 0o200,  // CREATE_NEW
                2 => flags |= 0o100 | 0o1000, // CREATE_ALWAYS
                3 => {}                       // OPEN_EXISTING
                4 => flags |= 0o100,          // OPEN_ALWAYS
                5 => flags |= 0o1000,         // TRUNCATE_EXISTING
                _ => {
                    LAST_ERROR.store(87, Ordering::Relaxed);
                    return INVALID_HANDLE_VALUE;
                }
            }

            let fd = crate::vfs::open_at(-100, &path, flags);
            if fd < 0 {
                LAST_ERROR.store((-fd) as u32, Ordering::Relaxed);
                INVALID_HANDLE_VALUE
            } else {
                (WIN32_HANDLE_OFFSET + fd as u64) as i64
            }
        }
        // CloseHandle
        6 => {
            let Some(fd) = win32_handle_to_fd(arg1) else {
                return 0;
            };
            if crate::vfs::close(fd) == 0 {
                1
            } else {
                0
            }
        }
        // DeleteFileA
        7 => {
            let Some(raw_path) = read_user_cstr(arg1, 512) else {
                LAST_ERROR.store(87, Ordering::Relaxed);
                return 0;
            };
            let path = normalize_win_path(&raw_path);
            if crate::vfs::unlink_at(-100, &path, 0) == 0 {
                1
            } else {
                LAST_ERROR.store(2, Ordering::Relaxed);
                0
            }
        }
        // GetFileSizeEx
        8 => {
            let Some(fd) = win32_handle_to_fd(arg1) else {
                return 0;
            };
            if !valid_user_range(arg2, 8) {
                return 0;
            }
            match crate::vfs::stat_fd(fd) {
                Ok((_, size)) => {
                    unsafe { *(arg2 as *mut i64) = size as i64 };
                    1
                }
                Err(_) => 0,
            }
        }
        // SetFilePointerEx
        9 => {
            let Some(fd) = win32_handle_to_fd(arg1) else {
                return 0;
            };
            let new_pos = crate::vfs::lseek(fd, arg2 as i64, arg4);
            if new_pos < 0 {
                return 0;
            }
            if arg3 != 0 && valid_user_range(arg3, 8) {
                unsafe { *(arg3 as *mut i64) = new_pos };
            }
            1
        }
        // VirtualAlloc
        10 => {
            let prot = win_prot_to_linux(arg4);
            let flags = 0x20 | if arg1 != 0 { 0x10 } else { 0 };
            let ret = crate::sandbox::sys_mmap(arg1, arg2, prot, flags, 0, 0);
            if ret < 0 {
                LAST_ERROR.store(8, Ordering::Relaxed);
                0
            } else {
                ret
            }
        }
        // VirtualFree
        11 => {
            if (arg3 & 0x8000) != 0 && arg1 != 0 {
                let _ = crate::sandbox::sys_munmap(arg1, arg2.max(4096));
            }
            1
        }
        // GetProcessHeap
        12 => FAKE_PROCESS_HEAP as i64,
        // HeapAlloc
        13 => {
            let size = arg3.max(1);
            let ret = crate::sandbox::sys_mmap(0, size, 3, 0x20, 0, 0);
            if ret < 0 {
                LAST_ERROR.store(8, Ordering::Relaxed);
                0
            } else {
                ret
            }
        }
        // HeapFree
        14 => 1,
        // GetCommandLineA
        15 => WIN32_CMDLINE_BASE as i64,
        // GetCurrentProcessId / GetCurrentThreadId
        16 | 17 => 1,
        // GetLastError
        18 => LAST_ERROR.load(Ordering::Relaxed) as i64,
        // SetLastError
        19 => {
            LAST_ERROR.store(arg1 as u32, Ordering::Relaxed);
            0
        }
        // QueryPerformanceCounter
        20 => {
            if !valid_user_range(arg1, 8) {
                return 0;
            }
            let ticks = crate::sandbox::clock_ms().saturating_mul(1000);
            unsafe { *(arg1 as *mut i64) = ticks as i64 };
            1
        }
        // QueryPerformanceFrequency
        21 => {
            if !valid_user_range(arg1, 8) {
                return 0;
            }
            unsafe { *(arg1 as *mut i64) = 1_000_000 };
            1
        }
        // GetModuleHandleA
        22 => {
            if arg1 == 0 {
                IMAGE_BASE.load(Ordering::Relaxed) as i64
            } else {
                0
            }
        }
        // GetProcAddress
        23 => {
            let Some(name) = read_user_cstr(arg2, 256) else {
                return 0;
            };
            let func_id = resolve_import("kernel32.dll", &name);
            if func_id == WIN32_UNSUPPORTED_ID {
                0
            } else {
                shim_addr_for_id(func_id) as i64
            }
        }
        // GetSystemTimeAsFileTime
        25 => {
            if !valid_user_range(arg1, 8) {
                return 0;
            }
            let ft = crate::sandbox::clock_ms().saturating_mul(10_000) + 116_444_736_000_000_000;
            unsafe { *(arg1 as *mut u64) = ft };
            0
        }
        // IsDebuggerPresent
        26 => 0,
        // VirtualProtect
        27 => {
            let prot = win_prot_to_linux(arg3);
            if crate::sandbox::sys_mprotect(arg1, arg2, prot) == 0 {
                if arg4 != 0 && valid_user_range(arg4, 4) {
                    unsafe { *(arg4 as *mut u32) = 0x04 };
                }
                1
            } else {
                0
            }
        }
        _ => {
            serial_println!("[ranel] blocked unsupported Win32 import (id={})", id);
            0
        }
    }
}
