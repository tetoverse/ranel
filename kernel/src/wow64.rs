use alloc::string::String;
use core::arch::global_asm;
use x86_64::structures::paging::{FrameAllocator, OffsetPageTable, PageTableFlags, Size4KiB};
use x86_64::VirtAddr;

use crate::usercopy::read_user_val;
use crate::usermode::{USER_STACK_SIZE, USER_STACK_TOP};
use crate::win32::{
    dispatch_win32_args, map_win32_page, set_image_base, setup_cmdline_and_env,
    WIN32_LOADLIB_A_STUB_ID, WIN32_LOADLIB_W_STUB_ID, WIN32_SHIM_BASE, WIN32_SHIM_PAGES,
    WIN32_SYSCALL_BASE, WIN32_TEB_BASE,
};

pub const WOW64_SYSCALL_VECTOR: u8 = 0x81;

#[repr(C)]
pub struct Wow64Frame {
    pub rax: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

global_asm!(
    r#"
.global wow64_int81_entry
wow64_int81_entry:
    push rcx
    push rdx
    push rsi
    push rdi
    push rbx
    push rbp
    push r8
    push r9
    push r10
    push r11
    push rax
    mov rdi, rsp
    call wow64_dispatch
    pop rax
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rbx
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    iretq
"#
);

extern "C" {
    pub fn wow64_int81_entry();
}

#[no_mangle]
pub extern "C" fn wow64_dispatch(frame: &mut Wow64Frame) {
    let id = (frame.rax & 0xFFFF_FFFF) as u32;
    let esp = frame.rsp & 0xFFFF_FFFF;
    crate::audit::record_syscall(WIN32_SYSCALL_BASE + id as u64);

    let mut args = [0u64; 10];
    for (idx, slot) in args.iter_mut().enumerate() {
        let addr = esp.saturating_add(4 + (idx as u64) * 4);
        *slot = read_user_val::<u32>(addr).unwrap_or(0) as u64;
    }

    let ret = dispatch_win32_args(id, &args, true);
    frame.rax = (ret as u32) as u64;
}

fn wow64_arg_bytes(id: u32) -> u16 {
    let n_args: u16 = match id {
        0 => 1,   // ExitProcess
        1 => 1,   // GetStdHandle
        2 => 5,   // WriteFile
        3 => 5,   // WriteConsoleA
        4 => 5,   // ReadFile
        5 => 7,   // CreateFileA
        6 => 1,   // CloseHandle
        7 => 1,   // DeleteFileA
        8 => 2,   // GetFileSizeEx
        9 => 4,   // SetFilePointerEx
        10 => 4,  // VirtualAlloc
        11 => 3,  // VirtualFree
        12 => 0,  // GetProcessHeap
        13 => 3,  // HeapAlloc
        14 => 3,  // HeapFree
        15 => 0,  // GetCommandLineA
        16 => 0,  // GetCurrentProcessId
        17 => 0,  // GetCurrentThreadId
        18 => 0,  // GetLastError
        19 => 1,  // SetLastError
        20 => 1,  // QueryPerformanceCounter
        21 => 1,  // QueryPerformanceFrequency
        22 => 1,  // GetModuleHandleA
        23 => 2,  // GetProcAddress
        24 => 2,  // TerminateProcess
        25 => 1,  // GetSystemTimeAsFileTime
        26 => 0,  // IsDebuggerPresent
        27 => 4,  // VirtualProtect
        28 => 5,  // WriteConsoleW
        29 => 7,  // CreateFileW
        30 => 1,  // DeleteFileW
        31 => 1,  // GetFileAttributesA
        32 => 1,  // GetFileAttributesW
        33 => 1,  // GetFileType
        34 => 2,  // GetConsoleMode
        35 => 2,  // SetConsoleMode
        36 => 2,  // SetStdHandle
        37 => 1,  // FlushFileBuffers
        38 => 2,  // CreateDirectoryA
        39 => 2,  // CreateDirectoryW
        40 => 2,  // GetTempPathA
        41 => 2,  // GetTempPathW
        42 => 2,  // GetCurrentDirectoryA
        43 => 2,  // GetCurrentDirectoryW
        44 => 1,  // SetCurrentDirectoryA
        45 => 1,  // SetCurrentDirectoryW
        46 => 2,  // GetSystemDirectoryA
        47 => 2,  // GetSystemDirectoryW
        48 => 2,  // GetWindowsDirectoryA
        49 => 2,  // GetWindowsDirectoryW
        50 => 3,  // GetModuleFileNameA
        51 => 3,  // GetModuleFileNameW
        52 => 0,  // GetCommandLineW
        53 => 1,  // GetModuleHandleW
        54 => 3,  // GetModuleHandleExW
        55 => 1,  // LoadLibraryA
        56 => 1,  // LoadLibraryW
        57 => 1,  // FreeLibrary
        58 => 0,  // GetEnvironmentStrings
        59 => 0,  // GetEnvironmentStringsW
        60 => 1,  // FreeEnvironmentStrings
        61 => 3,  // GetEnvironmentVariableA
        62 => 3,  // GetEnvironmentVariableW
        63 => 3,  // ExpandEnvironmentStringsW
        64 => 4,  // HeapReAlloc
        65 => 3,  // HeapSize
        66 => 3,  // HeapCreate
        67 => 1,  // HeapDestroy
        68 => 2,  // GetProcessHeaps
        69 => 0,  // TlsAlloc
        70 => 1,  // TlsGetValue
        71 => 2,  // TlsSetValue
        72 => 1,  // TlsFree
        73 => 1,  // FlsAlloc
        74 => 1,  // FlsGetValue
        75 => 2,  // FlsSetValue
        76 => 1,  // FlsFree
        77..=83 => 1,
        84 => 8,  // WideCharToMultiByte
        85 => 6,  // MultiByteToWideChar
        86 => 0,  // GetACP
        87 => 2,  // GetCPInfo
        88 => 1,  // IsValidCodePage / AreFileApisANSI
        89 => 0,  // GetConsoleOutputCP
        90 => 1,  // GetStartupInfoW
        91 => 0,  // GetCurrentProcess
        92 => 0,  // GetCurrentThread
        93 => 1,  // GetSystemInfo
        94 => 0,  // GetTickCount
        95 => 1,  // Sleep
        96 => 2,  // CheckRemoteDebuggerPresent
        97 => 1,  // IsProcessorFeaturePresent
        98 | 99 => 2, // GetComputerNameA/W
        110 | 111 => 10, // CreateProcessA/W
        112 => 2, // WinExec
        113 => 3, // OpenProcess
        114 => 5, // WriteProcessMemory
        115 => 7, // CreateRemoteThread
        150 | 151 => 5, // RegOpenKeyExA/W
        152 | 153 => 9, // RegCreateKeyExA/W
        154 | 155 => 6, // RegQueryValueExA/W
        156 | 157 => 6, // RegSetValueExA/W
        158 | 159 => 2, // RegDeleteValueA/W
        160 => 1, // RegCloseKey
        161 | 162 => 2, // GetUserNameA/W
        170 => 2, // WSAStartup
        171 => 0, // WSACleanup
        172 => 3, // socket
        173 => 4, // getaddrinfo
        174 => 1, // gethostbyname
        175 => 3, // connect
        176 | 177 => 4, // send / recv
        178 => 1, // closesocket
        180 => 5, // InternetOpenA/W
        181 => 8, // InternetConnectA/W
        182 => 6, // InternetOpenUrlA/W
        187 | 188 => 5, // URLDownloadToFileA/W
        190 | 191 => 6, // ShellExecuteA/W
        200 | 201 => 4, // MessageBoxA/W
        _ => 0,
    };
    n_args * 4
}

fn write_wow64_stub(dst: *mut u8, id: u32, arg_bytes: u16) {
    let id_le = id.to_le_bytes();
    let mut stub = [0x90u8; 16];
    stub[0] = 0xB8; // mov eax, id
    stub[1..5].copy_from_slice(&id_le);
    stub[5] = 0xCD; // int 0x81
    stub[6] = WOW64_SYSCALL_VECTOR;
    if arg_bytes == 0 {
        stub[7] = 0xC3; // ret
    } else {
        let ab = arg_bytes.to_le_bytes();
        stub[7] = 0xC2; // ret imm16
        stub[8] = ab[0];
        stub[9] = ab[1];
    }
    unsafe {
        core::ptr::copy_nonoverlapping(stub.as_ptr(), dst, 16);
    }
}

pub fn setup_runtime_32(
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
    image_base: u64,
    tls_block_addr: u64,
    argv: &[String],
    env: &[String],
) -> Result<usize, &'static str> {
    set_image_base(image_base);

    // 1. Executable 32-bit stdcall trampoline pages
    let shim_flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    for page_idx in 0..WIN32_SHIM_PAGES {
        let shim_virt = map_win32_page(
            mapper,
            frame_allocator,
            phys_mem_offset,
            WIN32_SHIM_BASE + (page_idx as u64) * 4096,
            shim_flags,
        )?;
        if page_idx < 4 {
            for slot_in_page in 0..256u32 {
                let id = (page_idx as u32) * 256 + slot_in_page;
                let dst = (shim_virt + (slot_in_page as u64) * 16).as_mut_ptr::<u8>();
                write_wow64_stub(dst, id, wow64_arg_bytes(id));
            }
        } else {
            // LoadLibraryA (+0x100) and LoadLibraryW (+0x200) 32-bit stdcall stubs
            let _ = WIN32_LOADLIB_A_STUB_ID;
            let _ = WIN32_LOADLIB_W_STUB_ID;
            write_wow64_stub((shim_virt + 0x100).as_mut_ptr::<u8>(), 55, 4);
            write_wow64_stub((shim_virt + 0x200).as_mut_ptr::<u8>(), 56, 4);
        }
    }

    // 2. 32-bit TEB (+0x000) and PEB32 (+0x800)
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
    let peb32_addr = (WIN32_TEB_BASE + 0x800) as u32;
    let tls_array_addr = (WIN32_TEB_BASE + 0xB00) as u32;
    let params32_addr = (WIN32_TEB_BASE + 0xD00) as u32;
    let effective_tls = if tls_block_addr != 0 {
        tls_block_addr as u32
    } else {
        (WIN32_TEB_BASE + 0xC00) as u32
    };
    unsafe {
        let base = teb_virt.as_mut_ptr::<u8>();
        core::ptr::write_unaligned(base.add(0x00) as *mut u32, 0xFFFF_FFFF); // ExceptionList
        core::ptr::write_unaligned(base.add(0x04) as *mut u32, USER_STACK_TOP as u32);
        core::ptr::write_unaligned(
            base.add(0x08) as *mut u32,
            (USER_STACK_TOP - USER_STACK_SIZE) as u32,
        );
        core::ptr::write_unaligned(base.add(0x18) as *mut u32, WIN32_TEB_BASE as u32); // Self
        core::ptr::write_unaligned(base.add(0x20) as *mut u32, 1); // UniqueProcess
        core::ptr::write_unaligned(base.add(0x24) as *mut u32, 1); // UniqueThread
        core::ptr::write_unaligned(base.add(0x2C) as *mut u32, tls_array_addr);
        core::ptr::write_unaligned(base.add(0x30) as *mut u32, peb32_addr);
        core::ptr::write_unaligned(base.add(0xB00) as *mut u32, effective_tls);

        let peb = base.add(0x800);
        core::ptr::write_unaligned(peb.add(0x08) as *mut u32, image_base as u32);
        core::ptr::write_unaligned(peb.add(0x10) as *mut u32, params32_addr);
        core::ptr::write_unaligned(peb.add(0x18) as *mut u32, 0x5000_0000u32); // ProcessHeap

        let params = base.add(0xD00);
        core::ptr::write_unaligned(params.add(0x00) as *mut u32, 0x100);
        core::ptr::write_unaligned(params.add(0x04) as *mut u32, 0x100);
        core::ptr::write_unaligned(params.add(0x08) as *mut u32, 1);
    }

    // 3 & 4. Command line & environment block pages
    let env_pages = setup_cmdline_and_env(mapper, frame_allocator, phys_mem_offset, argv, env)?;

    Ok(WIN32_SHIM_PAGES + 1 + env_pages)
}
