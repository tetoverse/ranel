use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use spin::Mutex;
use x86_64::registers::model_specific::Msr;
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTableFlags, Size4KiB,
};
use x86_64::VirtAddr;

use crate::qemu::QemuExitCode;
use crate::serial_println;
use crate::syscall::SyscallFrame;
use crate::usercopy::{
    copy_from_user, copy_to_user, read_user_cstr, read_user_utf16, read_user_val, write_user_cstr,
    write_user_utf16, write_user_val,
};
use crate::usermode::{USER_STACK_SIZE, USER_STACK_TOP};

pub const WIN32_SYSCALL_BASE: u64 = 0x10000;
pub const WIN32_SHIM_BASE: u64 = 0x0000_0000_0800_0000;
pub const WIN32_SHIM_PAGES: usize = 5; // 1024 slots + page 4 DispatchMessage trampoline
pub const WIN32_DISPATCH_STUB_ADDR: u64 = WIN32_SHIM_BASE + 4 * 4096;
pub const WIN32_LOADLIB_A_STUB_ADDR: u64 = WIN32_SHIM_BASE + 4 * 4096 + 0x100;
pub const WIN32_LOADLIB_W_STUB_ADDR: u64 = WIN32_SHIM_BASE + 4 * 4096 + 0x200;
pub const WIN32_ENTRY_BOOT_STUB_ADDR: u64 = WIN32_SHIM_BASE + 4 * 4096 + 0x300;
pub const WIN32_THREAD_TRAMPOLINE_ADDR: u64 = WIN32_SHIM_BASE + 4 * 4096 + 0x400;
pub const WIN32_TEB_BASE: u64 = 0x0000_0000_0801_0000;
pub const WIN32_CMDLINE_BASE: u64 = 0x0000_0000_0802_0000;
pub const WIN32_CMDLINE_W_BASE: u64 = 0x0000_0000_0802_1000;
pub const WIN32_ENV_A_BASE: u64 = 0x0000_0000_0802_2000;
pub const WIN32_ENV_W_BASE: u64 = 0x0000_0000_0802_3000;

const WIN32_HANDLE_OFFSET: u64 = 0x100;
const INVALID_HANDLE_VALUE: i64 = -1;
const FAKE_PROCESS_HEAP: u64 = 0x0000_0000_5000_0000;
pub const WIN32_UNSUPPORTED_ID: u32 = 511;
pub const WIN32_DISPATCH_STUB_ID: u32 = 1024;
pub const WIN32_LOADLIB_A_STUB_ID: u32 = 1025;
pub const WIN32_LOADLIB_W_STUB_ID: u32 = 1026;
const DYNAMIC_STUB_START: u32 = 512;
const DYNAMIC_STUB_MAX: u32 = 1024;

static LAST_ERROR: AtomicU32 = AtomicU32::new(0);
static IMAGE_BASE: AtomicU64 = AtomicU64::new(0);
static ENTRY_POINT: AtomicU64 = AtomicU64::new(0);
static NEXT_TLS_INDEX: AtomicU32 = AtomicU32::new(0);
static NEXT_FLS_INDEX: AtomicU32 = AtomicU32::new(0);
static NEXT_FAKE_HANDLE: AtomicU64 = AtomicU64::new(0x2000_0001);

static TLS_SLOTS: Mutex<[u64; 128]> = Mutex::new([0u64; 128]);
static FLS_SLOTS: Mutex<[u64; 128]> = Mutex::new([0u64; 128]);
static HEAP_ALLOCS: Mutex<BTreeMap<u64, usize>> = Mutex::new(BTreeMap::new());
static HANDLE_PATHS: Mutex<BTreeMap<u64, (String, usize)>> = Mutex::new(BTreeMap::new());
static DYNAMIC_STUBS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
static LOADED_MODULES: Mutex<BTreeMap<u64, String>> = Mutex::new(BTreeMap::new());
static WIN_CWD: Mutex<String> = Mutex::new(String::new());

#[derive(Clone, Copy)]
enum Win32SyncObj {
    Thread(u64),
    Event { manual_reset: bool, signaled: bool },
    MutexObj { owner_tid: Option<u64>, recursion: u32 },
}

static SYNC_OBJS: Mutex<BTreeMap<u64, Win32SyncObj>> = Mutex::new(BTreeMap::new());
static NEXT_SYNC_HANDLE: AtomicU64 = AtomicU64::new(0x4000_0001);

pub fn reset_runtime() {
    LAST_ERROR.store(0, Ordering::Relaxed);
    IMAGE_BASE.store(0, Ordering::Relaxed);
    ENTRY_POINT.store(0, Ordering::Relaxed);
    NEXT_TLS_INDEX.store(0, Ordering::Relaxed);
    NEXT_FLS_INDEX.store(0, Ordering::Relaxed);
    NEXT_FAKE_HANDLE.store(0x2000_0001, Ordering::Relaxed);
    *TLS_SLOTS.lock() = [0u64; 128];
    *FLS_SLOTS.lock() = [0u64; 128];
    HEAP_ALLOCS.lock().clear();
    HANDLE_PATHS.lock().clear();
    DYNAMIC_STUBS.lock().clear();
    LOADED_MODULES.lock().clear();
    SYNC_OBJS.lock().clear();
    NEXT_SYNC_HANDLE.store(0x4000_0001, Ordering::Relaxed);
    *WIN_CWD.lock() = String::from("C:\\");
}

pub(crate) fn set_image_base(base: u64) {
    IMAGE_BASE.store(base, Ordering::Relaxed);
}

pub fn set_entry_point(entry: u64) {
    ENTRY_POINT.store(entry, Ordering::Relaxed);
}

pub fn shim_addr_for_id(id: u32) -> u64 {
    match id {
        WIN32_DISPATCH_STUB_ID => WIN32_DISPATCH_STUB_ADDR,
        WIN32_LOADLIB_A_STUB_ID => WIN32_LOADLIB_A_STUB_ADDR,
        WIN32_LOADLIB_W_STUB_ID => WIN32_LOADLIB_W_STUB_ADDR,
        _ => WIN32_SHIM_BASE + (id as u64) * 16,
    }
}

pub fn resolve_import(dll_name: &str, func_name: &str) -> u32 {
    let dll = dll_name.to_ascii_lowercase();
    if dll.starts_with("kernel32")
        || dll.starts_with("kernelbase")
        || dll.starts_with("api-ms-win-core")
        || dll.starts_with("api-ms-win-crt")
        || dll.starts_with("ucrtbase")
        || dll.starts_with("msvcrt")
        || dll.starts_with("vcruntime")
    {
        match func_name {
            "ExitProcess" => 0,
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
            "GetSystemTimeAsFileTime" | "GetSystemTimePreciseAsFileTime" => 25,
            "IsDebuggerPresent" => 26,
            "VirtualProtect" => 27,
            "WriteConsoleW" => 28,
            "CreateFileW" => 29,
            "DeleteFileW" => 30,
            "GetFileAttributesA" => 31,
            "GetFileAttributesW" => 32,
            "GetFileType" => 33,
            "GetConsoleMode" => 34,
            "SetConsoleMode" => 35,
            "SetStdHandle" => 36,
            "FlushFileBuffers" => 37,
            "CreateDirectoryA" => 38,
            "CreateDirectoryW" => 39,
            "GetTempPathA" => 40,
            "GetTempPathW" => 41,
            "GetCurrentDirectoryA" => 42,
            "GetCurrentDirectoryW" => 43,
            "SetCurrentDirectoryA" => 44,
            "SetCurrentDirectoryW" => 45,
            "GetSystemDirectoryA" => 46,
            "GetSystemDirectoryW" => 47,
            "GetWindowsDirectoryA" => 48,
            "GetWindowsDirectoryW" => 49,
            "GetModuleFileNameA" => 50,
            "GetModuleFileNameW" => 51,
            "GetCommandLineW" => 52,
            "GetModuleHandleW" => 53,
            "GetModuleHandleExW" => 54,
            "LoadLibraryA" => WIN32_LOADLIB_A_STUB_ID,
            "LoadLibraryW" | "LoadLibraryExW" => WIN32_LOADLIB_W_STUB_ID,
            "FreeLibrary" => 57,
            "GetEnvironmentStrings" => 58,
            "GetEnvironmentStringsW" => 59,
            "FreeEnvironmentStringsA" | "FreeEnvironmentStringsW" => 60,
            "GetEnvironmentVariableA" => 61,
            "GetEnvironmentVariableW" => 62,
            "ExpandEnvironmentStringsW" => 63,
            "HeapReAlloc" => 64,
            "HeapSize" => 65,
            "HeapCreate" => 66,
            "HeapDestroy" => 67,
            "GetProcessHeaps" => 68,
            "TlsAlloc" => 69,
            "TlsGetValue" => 70,
            "TlsSetValue" => 71,
            "TlsFree" => 72,
            "FlsAlloc" => 73,
            "FlsGetValue" | "FlsGetValue2" => 74,
            "FlsSetValue" => 75,
            "FlsFree" => 76,
            "InitializeCriticalSection"
            | "InitializeCriticalSectionAndSpinCount"
            | "InitializeCriticalSectionEx" => 77,
            "EnterCriticalSection"
            | "LeaveCriticalSection"
            | "DeleteCriticalSection"
            | "AcquireSRWLockExclusive"
            | "ReleaseSRWLockExclusive"
            | "AcquireSRWLockShared"
            | "ReleaseSRWLockShared"
            | "TryAcquireSRWLockExclusive"
            | "SetThreadStackGuarantee" => 78,
            "InitOnceBeginInitialize" => 79,
            "InitOnceComplete" => 80,
            "EncodePointer" | "DecodePointer" => 81,
            "SetUnhandledExceptionFilter" | "AddVectoredExceptionHandler" => 82,
            "UnhandledExceptionFilter" => 83,
            "WideCharToMultiByte" => 84,
            "MultiByteToWideChar" => 85,
            "GetACP" | "GetOEMCP" => 86,
            "GetCPInfo" => 87,
            "IsValidCodePage" | "AreFileApisANSI" => 88,
            "GetConsoleOutputCP" | "GetConsoleCP" => 89,
            "GetStartupInfoW" => 90,
            "GetCurrentProcess" => 91,
            "GetCurrentThread" => 92,
            "GetSystemInfo" | "GetNativeSystemInfo" => 93,
            "GetTickCount" | "GetTickCount64" => 94,
            "Sleep" => 95,
            "CheckRemoteDebuggerPresent" => 96,
            "IsProcessorFeaturePresent" => 97,
            "GetComputerNameA" => 98,
            "GetComputerNameW" => 99,
            "GetFullPathNameW" => 100,
            "GetFinalPathNameByHandleW" => 101,
            "GetFileInformationByHandle" => 102,
            "SetFileInformationByHandle" | "GetFileInformationByHandleEx" => 103,
            "FormatMessageW" => 104,
            "GetVersionExW" => 105,
            "CreateProcessA" => 110,
            "CreateProcessW" => 111,
            "WinExec" => 112,
            "OpenProcess" => 113,
            "WriteProcessMemory" => 114,
            "CreateRemoteThread" => 115,
            "VirtualAllocEx" => 116,
            "VirtualProtectEx" => 117,
            "RtlCaptureContext" | "RtlVirtualUnwind" => 118,
            "RtlLookupFunctionEntry" => 124,
            "RtlAddFunctionTable" => 125,
            "RtlDeleteFunctionTable" => 126,
            "CreateThread" => 127,
            "ExitThread" => 128,
            "WaitForSingleObject" => 129,
            "WaitForMultipleObjects" => 142,
            "CreateEventA" | "CreateEventW" => 143,
            "SetEvent" => 144,
            "ResetEvent" => 145,
            "CreateMutexA" | "CreateMutexW" => 146,
            "ReleaseMutex" => 147,
            "GetStringTypeW" => 119,
            "LCMapStringW" | "LCMapStringEx" => 120,
            "FindFirstFileW" | "FindNextFileW" => 121,
            "FindClose" => 122,
            "InitializeSListHead" => 123,
            _ => WIN32_UNSUPPORTED_ID,
        }
    } else if dll.starts_with("ntdll") {
        match func_name {
            "RtlExitUserProcess" => 0,
            "NtQuerySystemInformation" => 130,
            "NtQueryInformationProcess" => 131,
            "NtAllocateVirtualMemory" => 132,
            "NtProtectVirtualMemory" => 133,
            "NtClose" => 6,
            "RtlNtStatusToDosError" => 134,
            "NtWriteFile" => 135,
            "NtReadFile" => 136,
            "NtQueryVolumeInformationFile" => 137,
            "RtlCaptureContext" | "RtlVirtualUnwind" => 118,
            "RtlLookupFunctionEntry" => 124,
            "RtlAddFunctionTable" => 125,
            "RtlDeleteFunctionTable" => 126,
            "CreateThread" => 127,
            "ExitThread" => 128,
            "WaitForSingleObject" => 129,
            "WaitForMultipleObjects" => 142,
            "CreateEventA" | "CreateEventW" => 143,
            "SetEvent" => 144,
            "ResetEvent" => 145,
            "CreateMutexA" | "CreateMutexW" => 146,
            "ReleaseMutex" => 147,
            _ => WIN32_UNSUPPORTED_ID,
        }
    } else if dll.starts_with("bcrypt") {
        match func_name {
            "BCryptGenRandom" => 140,
            "ProcessPrng" => 141,
            _ => WIN32_UNSUPPORTED_ID,
        }
    } else if dll.starts_with("advapi32") {
        match func_name {
            "RegOpenKeyExA" => 150,
            "RegOpenKeyExW" => 151,
            "RegCreateKeyExA" => 152,
            "RegCreateKeyExW" => 153,
            "RegQueryValueExA" => 154,
            "RegQueryValueExW" => 155,
            "RegSetValueExA" => 156,
            "RegSetValueExW" => 157,
            "RegDeleteValueA" => 158,
            "RegDeleteValueW" => 159,
            "RegCloseKey" => 160,
            "GetUserNameA" => 161,
            "GetUserNameW" => 162,
            _ => WIN32_UNSUPPORTED_ID,
        }
    } else if dll.starts_with("ws2_32") {
        match func_name {
            "WSAStartup" | "#115" => 170,
            "WSACleanup" | "#116" => 171,
            "socket" | "#23" => 172,
            "getaddrinfo" => 173,
            "gethostbyname" | "#52" => 174,
            "connect" | "#4" => 175,
            "send" | "#19" => 176,
            "recv" | "#16" => 177,
            "closesocket" | "#3" => 178,
            _ => WIN32_UNSUPPORTED_ID,
        }
    } else if dll.starts_with("wininet") || dll.starts_with("winhttp") || dll.starts_with("urlmon") {
        match func_name {
            "InternetOpenA" | "InternetOpenW" | "WinHttpOpen" => 180,
            "InternetConnectA" | "InternetConnectW" | "WinHttpConnect" => 181,
            "InternetOpenUrlA" | "InternetOpenUrlW" => 182,
            "HttpOpenRequestA" | "HttpOpenRequestW" | "WinHttpOpenRequest" => 183,
            "HttpSendRequestA" | "HttpSendRequestW" | "WinHttpSendRequest" => 184,
            "InternetReadFile" => 185,
            "InternetCloseHandle" | "WinHttpCloseHandle" => 186,
            "URLDownloadToFileA" => 187,
            "URLDownloadToFileW" => 188,
            _ => WIN32_UNSUPPORTED_ID,
        }
    } else if dll.starts_with("shell32") {
        match func_name {
            "ShellExecuteA" => 190,
            "ShellExecuteW" => 191,
            "ShellExecuteExW" => 192,
            "CommandLineToArgvW" => 193,
            _ => WIN32_UNSUPPORTED_ID,
        }
    } else if dll.starts_with("user32") {
        match func_name {
            "MessageBoxA" => 200,
            "MessageBoxW" => 201,
            "RegisterClassA" | "RegisterClassExA" => 202,
            "RegisterClassW" | "RegisterClassExW" => 203,
            "CreateWindowExA" => 204,
            "CreateWindowExW" => 205,
            "ShowWindow" => 206,
            "UpdateWindow" => 207,
            "DestroyWindow" => 208,
            "GetMessageA" | "GetMessageW" => 209,
            "PeekMessageA" | "PeekMessageW" => 210,
            "TranslateMessage" => 211,
            "DispatchMessageA" | "DispatchMessageW" => WIN32_DISPATCH_STUB_ID,
            "DefWindowProcA" | "DefWindowProcW" => 212,
            "PostQuitMessage" => 213,
            "InvalidateRect" => 214,
            "GetClientRect" => 215,
            "BeginPaint" => 216,
            "EndPaint" => 217,
            "FillRect" => 218,
            "DrawTextA" => 219,
            "DrawTextW" => 220,
            "GetDC" => 221,
            "ReleaseDC" => 222,
            "LoadCursorA" | "LoadCursorW" | "LoadIconA" | "LoadIconW" => 223,
            _ => WIN32_UNSUPPORTED_ID,
        }
    } else if dll.starts_with("gdi32") {
        match func_name {
            "CreateSolidBrush" => 230,
            "SelectObject" => 231,
            "DeleteObject" => 232,
            "SetTextColor" => 233,
            "SetBkColor" => 234,
            "SetBkMode" => 235,
            "TextOutA" => 236,
            "TextOutW" => 237,
            "SetPixel" => 238,
            "Rectangle" => 239,
            "MoveToEx" => 240,
            "LineTo" => 241,
            "GetStockObject" => 242,
            _ => WIN32_UNSUPPORTED_ID,
        }
    } else {
        WIN32_UNSUPPORTED_ID
    }
}

pub fn resolve_or_stub(dll_name: &str, func_name: &str) -> u32 {
    let id = resolve_import(dll_name, func_name);
    if id != WIN32_UNSUPPORTED_ID {
        return id;
    }
    if !crate::inspect::allow_unknown_apis() {
        return WIN32_UNSUPPORTED_ID;
    }
    let mut stubs = DYNAMIC_STUBS.lock();
    if let Some(pos) = stubs
        .iter()
        .position(|(d, f)| d.eq_ignore_ascii_case(dll_name) && f == func_name)
    {
        return DYNAMIC_STUB_START + pos as u32;
    }
    let next = DYNAMIC_STUB_START + stubs.len() as u32;
    if next >= DYNAMIC_STUB_MAX {
        return WIN32_UNSUPPORTED_ID;
    }
    stubs.push((String::from(dll_name), String::from(func_name)));
    next
}

pub(crate) fn map_win32_page(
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
    tls_block_addr: u64,
    argv: &[String],
    env: &[String],
) -> Result<usize, &'static str> {
    IMAGE_BASE.store(image_base, Ordering::Relaxed);

    // 1. Executable Ring 3 trampoline pages (pages 0..3 = 1024 stubs, page 4 = DispatchMessage)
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
                        (shim_virt + (slot_in_page as u64) * 16).as_mut_ptr::<u8>(),
                        16,
                    );
                }
            }
        } else {
            // Ring 3 DispatchMessageA/W trampoline (SMEP-safe WndProc invocation)
            let dispatch_code: [u8; 38] = [
                0x53,                   // push rbx
                0x48, 0x89, 0xCB,       // mov rbx, rcx
                0x49, 0x89, 0xCA,       // mov r10, rcx
                0xB8, 0xE1, 0x00, 0x01, 0x00, // mov eax, 0x100E1 (GetMsgWndProc)
                0x0F, 0x05,             // syscall
                0x48, 0x85, 0xC0,       // test rax, rax
                0x75, 0x04,             // jnz +4
                0x31, 0xC0,             // xor eax, eax
                0x5B,                   // pop rbx
                0xC3,                   // ret
                0x48, 0x8B, 0x0B,       // mov rcx, [rbx]
                0x8B, 0x53, 0x08,       // mov edx, [rbx+8]
                0x4C, 0x8B, 0x43, 0x10, // mov r8, [rbx+16]
                0x4C, 0x8B, 0x4B, 0x18, // mov r9, [rbx+24]
                0x48,
            ];
            let dispatch_tail: [u8; 11] = [
                0x83, 0xEC, 0x20, // (continued) sub rsp, 0x20
                0xFF, 0xD0,       // call rax
                0x48, 0x83, 0xC4, 0x20, // add rsp, 0x20
                0x5B,             // pop rbx
                0xC3,             // ret
            ];
            unsafe {
                core::ptr::copy_nonoverlapping(
                    dispatch_code.as_ptr(),
                    shim_virt.as_mut_ptr::<u8>(),
                    dispatch_code.len(),
                );
                core::ptr::copy_nonoverlapping(
                    dispatch_tail.as_ptr(),
                    (shim_virt + dispatch_code.len() as u64).as_mut_ptr::<u8>(),
                    dispatch_tail.len(),
                );
            }

            // Ring 3 LoadLibraryA (+0x100) and LoadLibraryW (+0x200) trampolines:
            // invokes kernel LoadLibrary, then runs DllMain(hMod, 1, NULL) if gs:[0xF8] != 0
            for (stub_off, syscall_id) in [(0x100u64, 55u32), (0x200u64, 56u32)] {
                let nr = (WIN32_SYSCALL_BASE as u32 + syscall_id).to_le_bytes();
                let mut code = Vec::new();
                code.extend_from_slice(&[0x49, 0x89, 0xCA]); // mov r10, rcx
                code.extend_from_slice(&[0xB8, nr[0], nr[1], nr[2], nr[3]]); // mov eax, id
                code.extend_from_slice(&[0x0F, 0x05]); // syscall
                // mov r11, qword ptr gs:[0xF8]
                code.extend_from_slice(&[0x65, 0x4C, 0x8B, 0x1C, 0x25, 0xF8, 0x00, 0x00, 0x00]);
                code.extend_from_slice(&[0x4D, 0x85, 0xDB]); // test r11, r11
                let jz_off = code.len();
                code.extend_from_slice(&[0x74, 0x00]); // jz done
                code.push(0x50); // push rax
                code.extend_from_slice(&[0x48, 0x89, 0xC1]); // mov rcx, rax
                code.extend_from_slice(&[0xBA, 0x01, 0x00, 0x00, 0x00]); // mov edx, 1
                code.extend_from_slice(&[0x45, 0x31, 0xC0]); // xor r8d, r8d
                code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x20]); // sub rsp, 0x20
                code.extend_from_slice(&[0x41, 0xFF, 0xD3]); // call r11
                code.extend_from_slice(&[0x48, 0x83, 0xC4, 0x20]); // add rsp, 0x20
                code.push(0x58); // pop rax
                let done_off = code.len();
                code[jz_off + 1] = (done_off - (jz_off + 2)) as u8;
                code.push(0xC3); // ret
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        code.as_ptr(),
                        (shim_virt + stub_off).as_mut_ptr::<u8>(),
                        code.len(),
                    );
                }
            }

            // Ring 3 boot callback trampoline (+0x300):
            // drains static DLL DllMain(hMod, 1, NULL) + TLS callbacks before jumping to main entry
            {
                let nr = (WIN32_SYSCALL_BASE as u32 + 226u32).to_le_bytes();
                let mut boot = Vec::new();
                boot.extend_from_slice(&[0xB8, nr[0], nr[1], nr[2], nr[3]]); // mov eax, 0x100E2
                boot.extend_from_slice(&[0x0F, 0x05]); // syscall
                boot.extend_from_slice(&[0x48, 0x85, 0xC0]); // test rax, rax
                let jz_off = boot.len();
                boot.extend_from_slice(&[0x74, 0x00]); // jz done
                // mov rcx, qword ptr gs:[0xE8]
                boot.extend_from_slice(&[0x65, 0x48, 0x8B, 0x0C, 0x25, 0xE8, 0x00, 0x00, 0x00]);
                // mov edx, dword ptr gs:[0xF0]
                boot.extend_from_slice(&[0x65, 0x8B, 0x14, 0x25, 0xF0, 0x00, 0x00, 0x00]);
                boot.extend_from_slice(&[0x45, 0x31, 0xC0]); // xor r8d, r8d
                boot.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 0x28
                boot.extend_from_slice(&[0xFF, 0xD0]); // call rax
                boot.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28]); // add rsp, 0x28
                let jmp_off = boot.len();
                let rel_back = -((jmp_off + 2) as isize) as i8 as u8;
                boot.extend_from_slice(&[0xEB, rel_back]); // jmp loop
                let done_off = boot.len();
                boot[jz_off + 1] = (done_off - (jz_off + 2)) as u8;
                // mov rax, qword ptr gs:[0xE0]
                boot.extend_from_slice(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0xE0, 0x00, 0x00, 0x00]);
                boot.extend_from_slice(&[0xFF, 0xE0]); // jmp rax
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        boot.as_ptr(),
                        (shim_virt + 0x300).as_mut_ptr::<u8>(),
                        boot.len(),
                    );
                }
            }

            // Ring 3 CreateThread trampoline (+0x400):
            // sub rsp, 0x20; call rbx (lpStartAddress(rcx=lpParameter)); mov r10d, eax; mov eax, 0x10080; syscall
            {
                let nr = (WIN32_SYSCALL_BASE as u32 + 128u32).to_le_bytes();
                let thr_stub: [u8; 16] = [
                    0x48, 0x83, 0xEC, 0x20, // sub rsp, 0x20
                    0xFF, 0xD3, // call rbx
                    0x41, 0x89, 0xC2, // mov r10d, eax
                    0xB8, nr[0], nr[1], nr[2], nr[3], // mov eax, 0x10080
                    0x0F, 0x05, // syscall
                ];
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        thr_stub.as_ptr(),
                        (shim_virt + 0x400).as_mut_ptr::<u8>(),
                        thr_stub.len(),
                    );
                }
            }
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
    let effective_tls = if tls_block_addr != 0 {
        tls_block_addr
    } else {
        WIN32_TEB_BASE + 0xC00
    };
    let tls_array_user_addr = WIN32_TEB_BASE + 0xB00;
    unsafe {
        let base = teb_virt.as_mut_ptr::<u8>();
        core::ptr::write_unaligned(base.add(0x08) as *mut u64, USER_STACK_TOP);
        core::ptr::write_unaligned(base.add(0x10) as *mut u64, USER_STACK_TOP - USER_STACK_SIZE);
        core::ptr::write_unaligned(base.add(0x30) as *mut u64, WIN32_TEB_BASE);
        core::ptr::write_unaligned(base.add(0x40) as *mut u64, 1); // UniqueProcess
        core::ptr::write_unaligned(base.add(0x48) as *mut u64, 1); // UniqueThread
        core::ptr::write_unaligned(base.add(0x58) as *mut u64, tls_array_user_addr); // ThreadLocalStoragePointer
        core::ptr::write_unaligned(base.add(0x60) as *mut u64, peb_user_addr);
        core::ptr::write_unaligned(base.add(0xB00) as *mut u64, effective_tls); // Module 0 TLS pointer

        let peb = base.add(0x800);
        let proc_params_user_addr = WIN32_TEB_BASE + 0xD00;
        core::ptr::write_unaligned(peb.add(0x10) as *mut u64, image_base);
        core::ptr::write_unaligned(peb.add(0x20) as *mut u64, proc_params_user_addr); // ProcessParameters
        core::ptr::write_unaligned(peb.add(0x30) as *mut u64, FAKE_PROCESS_HEAP);
        let params = base.add(0xD00);
        core::ptr::write_unaligned(params.add(0x00) as *mut u32, 0x100); // MaximumLength
        core::ptr::write_unaligned(params.add(0x04) as *mut u32, 0x100); // Length
        core::ptr::write_unaligned(params.add(0x08) as *mut u32, 1);     // Flags (NORMALIZED)

        let mut gs_base = Msr::new(0xC000_0101);
        gs_base.write(WIN32_TEB_BASE);
    }

    // 3 & 4. Command line & environment block pages (ASCII + UTF-16LE)
    setup_cmdline_and_env(mapper, frame_allocator, phys_mem_offset, argv, env)?;

    Ok(WIN32_SHIM_PAGES + 5)
}

pub(crate) fn setup_cmdline_and_env(
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
    argv: &[String],
    env: &[String],
) -> Result<usize, &'static str> {
    let ro_data_flags =
        PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::NO_EXECUTE;
    let cmd_a_virt = map_win32_page(
        mapper,
        frame_allocator,
        phys_mem_offset,
        WIN32_CMDLINE_BASE,
        ro_data_flags,
    )?;
    let cmd_w_virt = map_win32_page(
        mapper,
        frame_allocator,
        phys_mem_offset,
        WIN32_CMDLINE_W_BASE,
        ro_data_flags,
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
            cmd_a_virt.as_mut_ptr::<u8>(),
            copy_len,
        );
        *cmd_a_virt.as_mut_ptr::<u8>().add(copy_len) = 0;

        let mut w_off = 0usize;
        for u in cmdline.encode_utf16().take(2047) {
            core::ptr::write_unaligned(cmd_w_virt.as_mut_ptr::<u16>().add(w_off), u);
            w_off += 1;
        }
        core::ptr::write_unaligned(cmd_w_virt.as_mut_ptr::<u16>().add(w_off), 0);
    }

    // 4. Environment block pages (ASCII + UTF-16LE)
    let env_a_virt = map_win32_page(
        mapper,
        frame_allocator,
        phys_mem_offset,
        WIN32_ENV_A_BASE,
        ro_data_flags,
    )?;
    let env_w_virt = map_win32_page(
        mapper,
        frame_allocator,
        phys_mem_offset,
        WIN32_ENV_W_BASE,
        ro_data_flags,
    )?;
    let mut env_entries: Vec<String> = vec![
        String::from("USERPROFILE=C:\\Users\\Alex"),
        String::from("USERNAME=Alex"),
        String::from("COMPUTERNAME=DESKTOP-7K9M2Q"),
        String::from("TEMP=C:\\tmp"),
        String::from("TMP=C:\\tmp"),
        String::from("SYSTEMROOT=C:\\Windows"),
        String::from("WINDIR=C:\\Windows"),
        String::from("PATH=C:\\Windows\\System32;C:\\Windows"),
    ];
    for e in env {
        env_entries.push(e.clone());
    }
    let mut a_pos = 0usize;
    let mut w_pos = 0usize;
    for item in &env_entries {
        let bytes = item.as_bytes();
        if a_pos + bytes.len() + 2 < 4096 {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    env_a_virt.as_mut_ptr::<u8>().add(a_pos),
                    bytes.len(),
                );
                *env_a_virt.as_mut_ptr::<u8>().add(a_pos + bytes.len()) = 0;
            }
            a_pos += bytes.len() + 1;
        }
        let units: Vec<u16> = item.encode_utf16().collect();
        if w_pos + units.len() + 2 < 2048 {
            unsafe {
                for (k, &u) in units.iter().enumerate() {
                    core::ptr::write_unaligned(env_w_virt.as_mut_ptr::<u16>().add(w_pos + k), u);
                }
                core::ptr::write_unaligned(
                    env_w_virt.as_mut_ptr::<u16>().add(w_pos + units.len()),
                    0,
                );
            }
            w_pos += units.len() + 1;
        }
    }

    Ok(4)
}

fn stack_arg(rsp: u64, idx: u64) -> u64 {
    let addr = rsp.saturating_add(0x28 + idx * 8);
    read_user_val::<u64>(addr).unwrap_or(0)
}

fn normalize_win_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let bytes = replaced.as_bytes();
    let stripped = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &replaced[2..]
    } else {
        replaced.as_str()
    };
    if stripped.starts_with('/') {
        String::from(stripped)
    } else {
        format!("/{}", stripped)
    }
}

fn win32_handle_to_fd(handle: u64) -> Option<u64> {
    if handle >= WIN32_HANDLE_OFFSET && handle < 0x2000_0000 {
        Some(handle - WIN32_HANDLE_OFFSET)
    } else {
        None
    }
}

fn win_prot_to_linux(fl_protect: u64) -> u64 {
    match fl_protect & 0xFF {
        0x01 => 0,
        0x02 => 1,
        0x04 | 0x08 => 3,
        0x10 => 4,
        0x20 => 5,
        0x40 | 0x80 => 7,
        _ => 3,
    }
}

fn open_win_file(path: &str, desired_access: u32, disposition: u32) -> i64 {
    let want_read = (desired_access & 0x8000_0000) != 0;
    let want_write = (desired_access & 0x4000_0000) != 0;
    let mut flags: u64 = match (want_read, want_write) {
        (true, true) => 2,
        (false, true) => 1,
        _ => 0,
    };
    match disposition {
        1 => flags |= 0o100 | 0o200,
        2 => flags |= 0o100 | 0o1000,
        3 => {}
        4 => flags |= 0o100,
        5 => flags |= 0o1000,
        _ => {
            LAST_ERROR.store(87, Ordering::Relaxed);
            return INVALID_HANDLE_VALUE;
        }
    }

    let fd = crate::vfs::open_at(-100, path, flags);
    if fd < 0 {
        LAST_ERROR.store((-fd) as u32, Ordering::Relaxed);
        INVALID_HANDLE_VALUE
    } else {
        let handle = WIN32_HANDLE_OFFSET + fd as u64;
        if want_write {
            HANDLE_PATHS
                .lock()
                .insert(handle, (String::from(path), 0));
        }
        handle as i64
    }
}

fn lookup_env(name: &str) -> Option<String> {
    match name.to_ascii_uppercase().as_str() {
        "USERPROFILE" => Some(String::from("C:\\Users\\Alex")),
        "USERNAME" => Some(String::from("Alex")),
        "COMPUTERNAME" => Some(String::from("DESKTOP-7K9M2Q")),
        "TEMP" | "TMP" => Some(String::from("C:\\tmp")),
        "SYSTEMROOT" | "WINDIR" => Some(String::from("C:\\Windows")),
        "PATH" => Some(String::from("C:\\Windows\\System32;C:\\Windows")),
        _ => None,
    }
}

pub fn dispatch(frame: &mut SyscallFrame) -> i64 {
    let id = (frame.rax - WIN32_SYSCALL_BASE) as u32;
    crate::audit::record_syscall(frame.rax);
    let args = [
        frame.r10,
        frame.rdx,
        frame.r8,
        frame.r9,
        stack_arg(frame.rsp, 0),
        stack_arg(frame.rsp, 1),
        stack_arg(frame.rsp, 2),
        stack_arg(frame.rsp, 3),
        stack_arg(frame.rsp, 4),
        stack_arg(frame.rsp, 5),
    ];
    dispatch_win32_args(id, &args, false)
}

pub(crate) fn dispatch_win32_args(id: u32, args: &[u64; 10], is_32bit: bool) -> i64 {
    let arg1 = args[0];
    let arg2 = args[1];
    let arg3 = args[2];
    let arg4 = args[3];

    if id >= DYNAMIC_STUB_START {
        let idx = (id - DYNAMIC_STUB_START) as usize;
        let stubs = DYNAMIC_STUBS.lock();
        if let Some((dll, func)) = stubs.get(idx) {
            crate::inspect::record_unknown_api(dll, func);
            if crate::inspect::is_enabled() {
                serial_println!("[ranel] dynamic stub: {}!{}", dll, func);
            }
            return 0;
        }
    }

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
                crate::audit::emit_and_exit("ok", 0, None, QemuExitCode::Success);
            } else {
                crate::audit::emit_and_exit("guest_error", code, None, QemuExitCode::GuestFailed);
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
            let len = ((arg3 as u32) as u64).min(65536) as usize;
            let mut buf = vec![0u8; len];
            if copy_from_user(&mut buf, arg2).is_err() {
                LAST_ERROR.store(87, Ordering::Relaxed);
                return 0;
            }
            let n = crate::vfs::write(fd, &buf);
            if n < 0 {
                LAST_ERROR.store(5, Ordering::Relaxed);
                return 0;
            }
            if fd >= 3 {
                let drop_info = {
                    let mut hp = HANDLE_PATHS.lock();
                    if let Some((path, total)) = hp.get_mut(&arg1) {
                        *total += n as usize;
                        Some((path.clone(), *total))
                    } else {
                        None
                    }
                };
                if let Some((path, total)) = drop_info {
                    crate::inspect::record_file_drop(&path, total);
                }
            }
            if arg4 != 0 && write_user_val(arg4, &(n as u32)).is_err() {
                LAST_ERROR.store(87, Ordering::Relaxed);
                return 0;
            }
            1
        }
        // WriteConsoleW
        28 => {
            let Some(fd) = win32_handle_to_fd(arg1) else {
                LAST_ERROR.store(6, Ordering::Relaxed);
                return 0;
            };
            let chars = ((arg3 as u32) as usize).min(32768);
            let mut raw = vec![0u8; chars * 2];
            if copy_from_user(&mut raw, arg2).is_err() {
                LAST_ERROR.store(87, Ordering::Relaxed);
                return 0;
            }
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let text: String = char::decode_utf16(units.into_iter())
                .map(|r| r.unwrap_or('\u{FFFD}'))
                .collect();
            let n = crate::vfs::write(fd, text.as_bytes());
            if n < 0 {
                LAST_ERROR.store(5, Ordering::Relaxed);
                return 0;
            }
            if arg4 != 0 && write_user_val(arg4, &(chars as u32)).is_err() {
                return 0;
            }
            1
        }
        // ReadFile
        4 => {
            let Some(fd) = win32_handle_to_fd(arg1) else {
                LAST_ERROR.store(6, Ordering::Relaxed);
                return 0;
            };
            let len = ((arg3 as u32) as u64).min(65536) as usize;
            let mut buf = vec![0u8; len];
            let n = crate::vfs::read(fd, &mut buf);
            if n < 0 {
                LAST_ERROR.store(5, Ordering::Relaxed);
                return 0;
            }
            if copy_to_user(arg2, &buf[..n as usize]).is_err() {
                LAST_ERROR.store(87, Ordering::Relaxed);
                return 0;
            }
            if arg4 != 0 && write_user_val(arg4, &(n as u32)).is_err() {
                LAST_ERROR.store(87, Ordering::Relaxed);
                return 0;
            }
            1
        }
        // CreateFileA / CreateFileW
        5 | 29 => {
            let raw_path = if id == 5 {
                read_user_cstr(arg1, 512)
            } else {
                read_user_utf16(arg1, 512)
            };
            let Ok(raw_path) = raw_path else {
                LAST_ERROR.store(87, Ordering::Relaxed);
                return INVALID_HANDLE_VALUE;
            };
            let path = normalize_win_path(&raw_path);
            let desired_access = arg2 as u32;
            let disposition = args[4] as u32;
            open_win_file(&path, desired_access, disposition)
        }
        // CloseHandle
        6 => {
            HANDLE_PATHS.lock().remove(&arg1);
            if let Some(fd) = win32_handle_to_fd(arg1) {
                if crate::vfs::close(fd) == 0 {
                    1
                } else {
                    0
                }
            } else {
                1
            }
        }
        // DeleteFileA / DeleteFileW
        7 | 30 => {
            let raw_path = if id == 7 {
                read_user_cstr(arg1, 512)
            } else {
                read_user_utf16(arg1, 512)
            };
            let Ok(raw_path) = raw_path else {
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
            match crate::vfs::stat_fd(fd) {
                Ok((_, size)) => i64::from(write_user_val(arg2, &(size as i64)).is_ok()),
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
            if arg3 != 0 && write_user_val(arg3, &new_pos).is_err() {
                return 0;
            }
            1
        }
        // VirtualAlloc
        10 => {
            if (arg4 & 0xC0) != 0 {
                crate::inspect::record_rwx("VirtualAlloc", arg2);
            }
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
        // GetProcessHeap / HeapCreate
        12 | 66 => FAKE_PROCESS_HEAP as i64,
        // HeapDestroy
        67 => 1,
        // GetProcessHeaps
        68 => {
            if arg1 >= 1 && arg2 != 0 {
                let _ = write_user_val(arg2, &FAKE_PROCESS_HEAP);
            }
            1
        }
        // HeapAlloc
        13 => {
            let size = (arg3 as usize).max(16);
            let alloc_size = size.next_multiple_of(4096);
            let ret = crate::sandbox::sys_mmap(0, alloc_size as u64, 3, 0x20, 0, 0);
            if ret < 0 {
                LAST_ERROR.store(8, Ordering::Relaxed);
                0
            } else {
                HEAP_ALLOCS.lock().insert(ret as u64, size);
                ret
            }
        }
        // HeapReAlloc
        64 => {
            let old_ptr = arg3;
            let new_size = (arg4 as usize).max(16);
            if old_ptr == 0 {
                let alloc_size = new_size.next_multiple_of(4096);
                let ret = crate::sandbox::sys_mmap(0, alloc_size as u64, 3, 0x20, 0, 0);
                if ret < 0 {
                    return 0;
                }
                HEAP_ALLOCS.lock().insert(ret as u64, new_size);
                return ret;
            }
            let old_size = HEAP_ALLOCS.lock().get(&old_ptr).copied().unwrap_or(0);
            if new_size <= old_size.next_multiple_of(4096) {
                HEAP_ALLOCS.lock().insert(old_ptr, new_size);
                return old_ptr as i64;
            }
            let alloc_size = new_size.next_multiple_of(4096);
            let ret = crate::sandbox::sys_mmap(0, alloc_size as u64, 3, 0x20, 0, 0);
            if ret < 0 {
                return 0;
            }
            if old_size > 0 {
                let mut tmp = vec![0u8; old_size.min(new_size)];
                if copy_from_user(&mut tmp, old_ptr).is_ok() {
                    let _ = copy_to_user(ret as u64, &tmp);
                }
            }
            HEAP_ALLOCS.lock().remove(&old_ptr);
            HEAP_ALLOCS.lock().insert(ret as u64, new_size);
            ret
        }
        // HeapSize
        65 => HEAP_ALLOCS.lock().get(&arg3).copied().unwrap_or(0) as i64,
        // HeapFree
        14 => {
            if let Some(sz) = HEAP_ALLOCS.lock().remove(&arg3) {
                let _ = crate::sandbox::sys_munmap(arg3, sz.next_multiple_of(4096) as u64);
            }
            1
        }
        // GetCommandLineA / GetCommandLineW
        15 => WIN32_CMDLINE_BASE as i64,
        52 => WIN32_CMDLINE_W_BASE as i64,
        // GetCurrentProcessId / GetCurrentThreadId
        16 => crate::sched::current_pid() as i64,
        17 => crate::sched::current_tid() as i64,
        // GetLastError / SetLastError
        18 => LAST_ERROR.load(Ordering::Relaxed) as i64,
        19 => {
            LAST_ERROR.store(arg1 as u32, Ordering::Relaxed);
            0
        }
        // QueryPerformanceCounter / QueryPerformanceFrequency
        20 => {
            let ticks = crate::sandbox::clock_us() as i64;
            i64::from(write_user_val(arg1, &ticks).is_ok())
        }
        21 => i64::from(write_user_val(arg1, &1_000_000i64).is_ok()),
        // GetModuleHandleA / GetModuleHandleW
        22 | 53 => {
            if arg1 == 0 {
                IMAGE_BASE.load(Ordering::Relaxed) as i64
            } else {
                let name = if id == 22 {
                    read_user_cstr(arg1, 256)
                } else {
                    read_user_utf16(arg1, 256)
                };
                if let Ok(n) = name {
                    if let Some(real_base) = crate::pe::find_module_by_name(&n) {
                        return real_base as i64;
                    }
                    let h = NEXT_FAKE_HANDLE.fetch_add(1, Ordering::Relaxed);
                    LOADED_MODULES.lock().insert(h, n);
                    h as i64
                } else {
                    0
                }
            }
        }
        // GetModuleHandleExW
        54 => {
            let handle = IMAGE_BASE.load(Ordering::Relaxed);
            if arg3 != 0 {
                let _ = write_user_val(arg3, &handle);
            }
            1
        }
        // LoadLibraryA / LoadLibraryW / LoadLibraryExW
        55 | 56 => {
            let _ = write_user_val(WIN32_TEB_BASE + 0xF8, &0u64);
            let name = if id == 55 {
                read_user_cstr(arg1, 256)
            } else {
                read_user_utf16(arg1, 256)
            };
            if let Ok(n) = name {
                if let Some(real_base) = crate::pe::find_module_by_name(&n) {
                    return real_base as i64;
                }
                if let Some((_matched_path, dll_bytes)) = crate::pe::find_dll_in_vfs(&n) {
                    if crate::pe::detect_pe_bitness(&dll_bytes) == Some(is_32bit) {
                        match crate::sandbox::load_dll_into_runtime(&n, &dll_bytes, is_32bit) {
                            Ok((dll_base, dll_entry)) => {
                                serial_println!(
                                    "[ranel] loaded PE{} DLL '{}' at {:#x} (entry={:#x})",
                                    if is_32bit { "32" } else { "32+" },
                                    n,
                                    dll_base,
                                    dll_entry
                                );
                                if dll_entry != 0 {
                                    let _ = write_user_val(WIN32_TEB_BASE + 0xF8, &dll_entry);
                                }
                                return dll_base as i64;
                            }
                            Err(e) => {
                                serial_println!("[ranel] failed to load DLL '{}': {}", n, e);
                            }
                        }
                    }
                }
                let h = NEXT_FAKE_HANDLE.fetch_add(1, Ordering::Relaxed);
                LOADED_MODULES.lock().insert(h, n);
                h as i64
            } else {
                LAST_ERROR.store(126, Ordering::Relaxed);
                0
            }
        }
        // FreeLibrary
        57 => 1,
        // GetProcAddress
        23 => {
            let (name_opt, ord_opt) = if arg2 <= 0xFFFF {
                (None, Some(arg2 as u16))
            } else {
                let Ok(n) = read_user_cstr(arg2, 256) else {
                    return 0;
                };
                (Some(n), None)
            };
            if let Some(va) =
                crate::pe::lookup_module_export(arg1, name_opt.as_deref(), ord_opt)
            {
                return va as i64;
            }
            let sym = if let Some(n) = name_opt {
                n
            } else {
                format!("#{}", ord_opt.unwrap_or(0))
            };
            let dll = LOADED_MODULES
                .lock()
                .get(&arg1)
                .cloned()
                .unwrap_or_else(|| String::from("kernel32.dll"));
            let func_id = resolve_or_stub(&dll, &sym);
            if func_id == WIN32_UNSUPPORTED_ID {
                0
            } else {
                shim_addr_for_id(func_id) as i64
            }
        }
        // GetSystemTimeAsFileTime
        25 => {
            let ft = crate::sandbox::clock_ms().saturating_mul(10_000) + 116_444_736_000_000_000;
            let _ = write_user_val(arg1, &ft);
            0
        }
        // IsDebuggerPresent
        26 => {
            let detail = if crate::inspect::stealth_enabled() {
                "stealth spoofed=0"
            } else {
                "returned 0"
            };
            crate::inspect::record_anti_analysis("IsDebuggerPresent", detail);
            0
        }
        // CheckRemoteDebuggerPresent
        96 => {
            crate::inspect::record_anti_analysis("CheckRemoteDebuggerPresent", "returned FALSE");
            if arg2 != 0 {
                let _ = write_user_val(arg2, &0u32);
            }
            1
        }
        // VirtualProtect
        27 => {
            if (arg3 & 0xC0) != 0 {
                crate::inspect::record_rwx("VirtualProtect", arg2);
            }
            let prot = win_prot_to_linux(arg3);
            if crate::sandbox::sys_mprotect(arg1, arg2, prot) == 0 {
                if arg4 != 0 && write_user_val(arg4, &0x04u32).is_err() {
                    return 0;
                }
                1
            } else {
                0
            }
        }
        // GetFileAttributesA / GetFileAttributesW
        31 | 32 => {
            let raw = if id == 31 {
                read_user_cstr(arg1, 512)
            } else {
                read_user_utf16(arg1, 512)
            };
            let Ok(raw) = raw else {
                return -1;
            };
            let path = normalize_win_path(&raw);
            match crate::vfs::stat_path_at(-100, &path) {
                Ok((mode, _)) => {
                    if (mode & 0o040000) != 0 {
                        0x10 // FILE_ATTRIBUTE_DIRECTORY
                    } else {
                        0x80 // FILE_ATTRIBUTE_NORMAL
                    }
                }
                Err(_) => {
                    LAST_ERROR.store(2, Ordering::Relaxed);
                    -1 // INVALID_FILE_ATTRIBUTES
                }
            }
        }
        // GetFileType
        33 => match win32_handle_to_fd(arg1) {
            Some(0..=2) => 2, // FILE_TYPE_CHAR
            Some(_) => 1,    // FILE_TYPE_DISK
            None => 0,
        },
        // GetConsoleMode / SetConsoleMode / SetStdHandle / FlushFileBuffers
        34 => {
            if arg2 != 0 {
                let _ = write_user_val(arg2, &0x07u32);
            }
            1
        }
        35 | 36 | 37 => 1,
        // CreateDirectoryA / CreateDirectoryW
        38 | 39 => {
            let raw = if id == 38 {
                read_user_cstr(arg1, 512)
            } else {
                read_user_utf16(arg1, 512)
            };
            let Ok(raw) = raw else {
                return 0;
            };
            let path = normalize_win_path(&raw);
            i64::from(crate::vfs::mkdir_at(-100, &path) == 0)
        }
        // GetTempPathA / GetTempPathW
        40 => write_user_cstr(arg2, arg1 as usize, "C:\\tmp\\").unwrap_or(0) as i64,
        41 => write_user_utf16(arg2, arg1 as usize, "C:\\tmp\\").unwrap_or(0) as i64,
        // GetCurrentDirectoryA / GetCurrentDirectoryW
        42 => {
            let cwd = WIN_CWD.lock().clone();
            write_user_cstr(arg2, arg1 as usize, &cwd).unwrap_or(0) as i64
        }
        43 => {
            let cwd = WIN_CWD.lock().clone();
            write_user_utf16(arg2, arg1 as usize, &cwd).unwrap_or(0) as i64
        }
        // SetCurrentDirectoryA / SetCurrentDirectoryW
        44 | 45 => {
            let raw = if id == 44 {
                read_user_cstr(arg1, 512)
            } else {
                read_user_utf16(arg1, 512)
            };
            if let Ok(p) = raw {
                *WIN_CWD.lock() = p;
                1
            } else {
                0
            }
        }
        // GetSystemDirectoryA/W & GetWindowsDirectoryA/W
        46 => write_user_cstr(arg1, arg2 as usize, "C:\\Windows\\System32").unwrap_or(0) as i64,
        47 => write_user_utf16(arg1, arg2 as usize, "C:\\Windows\\System32").unwrap_or(0) as i64,
        48 => write_user_cstr(arg1, arg2 as usize, "C:\\Windows").unwrap_or(0) as i64,
        49 => write_user_utf16(arg1, arg2 as usize, "C:\\Windows").unwrap_or(0) as i64,
        // GetModuleFileNameA / GetModuleFileNameW
        50 => write_user_cstr(arg2, arg3 as usize, "C:\\ranel-guest.exe").unwrap_or(0) as i64,
        51 => write_user_utf16(arg2, arg3 as usize, "C:\\ranel-guest.exe").unwrap_or(0) as i64,
        // GetEnvironmentStrings / GetEnvironmentStringsW / FreeEnvironmentStrings
        58 => WIN32_ENV_A_BASE as i64,
        59 => WIN32_ENV_W_BASE as i64,
        60 => 1,
        // GetEnvironmentVariableA / GetEnvironmentVariableW
        61 => {
            let Ok(name) = read_user_cstr(arg1, 256) else {
                return 0;
            };
            match lookup_env(&name) {
                Some(val) => write_user_cstr(arg2, arg3 as usize, &val).unwrap_or(0) as i64,
                None => {
                    LAST_ERROR.store(203, Ordering::Relaxed);
                    0
                }
            }
        }
        62 => {
            let Ok(name) = read_user_utf16(arg1, 256) else {
                return 0;
            };
            match lookup_env(&name) {
                Some(val) => write_user_utf16(arg2, arg3 as usize, &val).unwrap_or(0) as i64,
                None => {
                    LAST_ERROR.store(203, Ordering::Relaxed);
                    0
                }
            }
        }
        // ExpandEnvironmentStringsW
        63 => {
            let Ok(src) = read_user_utf16(arg1, 512) else {
                return 0;
            };
            write_user_utf16(arg2, arg3 as usize, &src)
                .map(|n| (n + 1) as i64)
                .unwrap_or(0)
        }
        // TlsAlloc / TlsGetValue / TlsSetValue / TlsFree
        69 => {
            let idx = NEXT_TLS_INDEX.fetch_add(1, Ordering::Relaxed);
            if idx < 128 {
                idx as i64
            } else {
                -1
            }
        }
        70 => {
            let idx = arg1 as usize;
            if idx < 128 {
                TLS_SLOTS.lock()[idx] as i64
            } else {
                0
            }
        }
        71 => {
            let idx = arg1 as usize;
            if idx < 128 {
                TLS_SLOTS.lock()[idx] = arg2;
                1
            } else {
                0
            }
        }
        72 => 1,
        // FlsAlloc / FlsGetValue / FlsSetValue / FlsFree
        73 => {
            let idx = NEXT_FLS_INDEX.fetch_add(1, Ordering::Relaxed);
            if idx < 128 {
                idx as i64
            } else {
                -1
            }
        }
        74 => {
            let idx = arg1 as usize;
            if idx < 128 {
                FLS_SLOTS.lock()[idx] as i64
            } else {
                0
            }
        }
        75 => {
            let idx = arg1 as usize;
            if idx < 128 {
                FLS_SLOTS.lock()[idx] = arg2;
                1
            } else {
                0
            }
        }
        76 => 1,
        // Critical sections / SRW locks / InitOnce / Pointer encoding / EH stubs
        77 => 1,
        78 => 0,
        79 => {
            if arg4 != 0 {
                let _ = write_user_val(arg4, &0u64);
            }
            if arg3 != 0 {
                let _ = write_user_val(arg3, &1u32);
            }
            1
        }
        80 => 1,
        81 => arg1 as i64, // EncodePointer / DecodePointer
        82 => 0,
        83 => 1, // EXCEPTION_EXECUTE_HANDLER
        // WideCharToMultiByte (CP, flags, wsrc, wlen, dst, dst_len, ...)
        84 => {
            let wlen = arg4 as i32;
            let text = if wlen < 0 {
                read_user_utf16(arg3, 4096).unwrap_or_default()
            } else {
                let cnt = (wlen as usize).min(4096);
                let mut raw = vec![0u8; cnt * 2];
                if copy_from_user(&mut raw, arg3).is_err() {
                    return 0;
                }
                let units: Vec<u16> = raw
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                char::decode_utf16(units.into_iter())
                    .map(|r| r.unwrap_or('\u{FFFD}'))
                    .collect()
            };
            let bytes = text.as_bytes();
            let need = bytes.len() + usize::from(wlen < 0);
            let dst_len = args[5] as usize;
            let dst_ptr = args[4];
            if dst_ptr == 0 || dst_len == 0 {
                return need as i64;
            }
            let copy_n = bytes.len().min(dst_len);
            if copy_to_user(dst_ptr, &bytes[..copy_n]).is_err() {
                return 0;
            }
            if wlen < 0 && copy_n < dst_len {
                let _ = copy_to_user(dst_ptr + copy_n as u64, &[0u8]);
                (copy_n + 1) as i64
            } else {
                copy_n as i64
            }
        }
        // MultiByteToWideChar (CP, flags, src, srclen, dst, dst_chars)
        85 => {
            let slen = arg4 as i32;
            let text = if slen < 0 {
                read_user_cstr(arg3, 4096).unwrap_or_default()
            } else {
                let cnt = (slen as usize).min(4096);
                let mut raw = vec![0u8; cnt];
                if copy_from_user(&mut raw, arg3).is_err() {
                    return 0;
                }
                String::from_utf8_lossy(&raw).into_owned()
            };
            let units: Vec<u16> = text.encode_utf16().collect();
            let need = units.len() + usize::from(slen < 0);
            let dst_chars = args[5] as usize;
            let dst_ptr = args[4];
            if dst_ptr == 0 || dst_chars == 0 {
                return need as i64;
            }
            let copy_n = units.len().min(dst_chars);
            let mut out = Vec::with_capacity(need * 2);
            for &u in &units[..copy_n] {
                out.extend_from_slice(&u.to_le_bytes());
            }
            if slen < 0 && copy_n < dst_chars {
                out.extend_from_slice(&0u16.to_le_bytes());
            }
            if copy_to_user(dst_ptr, &out).is_err() {
                return 0;
            }
            (out.len() / 2) as i64
        }
        // Codepages & Console CP
        86 => 65001, // CP_UTF8
        87 => {
            if arg2 != 0 {
                let mut buf = [0u8; 20];
                buf[0..4].copy_from_slice(&4u32.to_le_bytes()); // MaxCharSize = 4
                let _ = copy_to_user(arg2, &buf);
            }
            1
        }
        88 => 1,
        89 => 65001,
        // GetStartupInfoW
        90 => {
            if arg1 != 0 {
                let mut buf = [0u8; 104];
                buf[0..4].copy_from_slice(&104u32.to_le_bytes());
                let _ = copy_to_user(arg1, &buf);
            }
            0
        }
        // GetCurrentProcess / GetCurrentThread
        91 => -1,
        92 => -2,
        // GetSystemInfo / GetNativeSystemInfo
        93 => {
            if arg1 != 0 {
                let cpus = crate::smp::online_cpus().max(1);
                if is_32bit {
                    let mut buf = [0u8; 36];
                    buf[0..2].copy_from_slice(&0u16.to_le_bytes()); // PROCESSOR_ARCHITECTURE_INTEL
                    buf[4..8].copy_from_slice(&4096u32.to_le_bytes());
                    buf[8..12].copy_from_slice(&0x10000u32.to_le_bytes());
                    buf[12..16].copy_from_slice(&0x7FFF_0000u32.to_le_bytes());
                    buf[20..24].copy_from_slice(&cpus.to_le_bytes());
                    let _ = copy_to_user(arg1, &buf);
                } else {
                    let mut buf = [0u8; 48];
                    buf[0..2].copy_from_slice(&9u16.to_le_bytes()); // PROCESSOR_ARCHITECTURE_AMD64
                    buf[4..8].copy_from_slice(&4096u32.to_le_bytes()); // PageSize
                    buf[8..16].copy_from_slice(&0x10000u64.to_le_bytes()); // MinAppAddr
                    buf[16..24].copy_from_slice(&0x7FFF_FFFF_0000u64.to_le_bytes()); // MaxAppAddr
                    buf[32..36].copy_from_slice(&cpus.to_le_bytes());
                    let _ = copy_to_user(arg1, &buf);
                }
            }
            0
        }
        // GetTickCount / GetTickCount64
        94 => crate::sandbox::clock_ms() as i64,
        // Sleep
        95 => {
            if arg1 >= 1000 {
                crate::inspect::record_anti_analysis(
                    "Sleep",
                    "long sleep skipped to prevent stall",
                );
            } else if arg1 > 0 {
                crate::sched::sleep_ticks(arg1);
            } else {
                crate::sched::yield_now();
            }
            0
        }
        // IsProcessorFeaturePresent
        97 => 1,
        // GetComputerNameA / GetComputerNameW
        98 => {
            let n = write_user_cstr(arg1, 64, "DESKTOP-7K9M2Q").unwrap_or(0) as u32;
            if arg2 != 0 {
                let _ = write_user_val(arg2, &n);
            }
            1
        }
        99 => {
            let n = write_user_utf16(arg1, 64, "DESKTOP-7K9M2Q").unwrap_or(0) as u32;
            if arg2 != 0 {
                let _ = write_user_val(arg2, &n);
            }
            1
        }
        // GetFullPathNameW / GetFinalPathNameByHandleW
        100 => {
            let Ok(p) = read_user_utf16(arg1, 512) else {
                return 0;
            };
            write_user_utf16(arg3, arg2 as usize, &p).unwrap_or(0) as i64
        }
        101 => write_user_utf16(arg2, arg3 as usize, "C:\\ranel-file").unwrap_or(0) as i64,
        102 | 103 => 1,
        104 => write_user_utf16(arg4, 128, "ranel win32 status").unwrap_or(0) as i64,
        105 => {
            if arg1 != 0 {
                let mut buf = [0u8; 284];
                buf[4..8].copy_from_slice(&10u32.to_le_bytes());
                buf[12..16].copy_from_slice(&22631u32.to_le_bytes());
                let _ = copy_to_user(arg1, &buf);
            }
            1
        }
        // Process & Injection Honeypots
        110 | 111 | 112 => {
            let cmd = if id == 110 {
                let app = read_user_cstr(arg1, 256).unwrap_or_default();
                let cl = read_user_cstr(arg2, 512).unwrap_or_default();
                if cl.is_empty() { app } else { cl }
            } else if id == 111 {
                let app = read_user_utf16(arg1, 256).unwrap_or_default();
                let cl = read_user_utf16(arg2, 512).unwrap_or_default();
                if cl.is_empty() { app } else { cl }
            } else {
                read_user_cstr(arg1, 512).unwrap_or_default()
            };
            let api = match id {
                110 => "CreateProcessA",
                111 => "CreateProcessW",
                _ => "WinExec",
            };
            crate::inspect::record_process_spawn(api, &cmd);
            if id == 112 {
                32
            } else {
                1
            }
        }
        113 => {
            let pid = arg3 as u32;
            crate::inspect::record_injection("OpenProcess", format!("target_pid={}", pid));
            0x2000_0099
        }
        114 => {
            crate::inspect::record_injection(
                "WriteProcessMemory",
                format!("proc={:#x} addr={:#x} size={}", arg1, arg2, arg4),
            );
            1
        }
        115 => {
            crate::inspect::record_injection(
                "CreateRemoteThread",
                format!("proc={:#x} start={:#x}", arg1, arg4),
            );
            0x2000_009A
        }
        116 | 117 => {
            crate::inspect::record_injection(
                if id == 116 { "VirtualAllocEx" } else { "VirtualProtectEx" },
                format!("proc={:#x} size={}", arg1, arg3),
            );
            0x3000_0000
        }
        118 => 0,
        119 | 120 => 1,
        121 => {
            LAST_ERROR.store(2, Ordering::Relaxed);
            INVALID_HANDLE_VALUE
        }
        122 => 1,
        // InitializeSListHead
        123 => {
            if arg1 != 0 {
                let _ = write_user_val(arg1, &[0u64; 2]);
            }
            0
        }
        // RtlLookupFunctionEntry(ControlPc, ImageBase, HistoryTable)
        124 => {
            if let Some((img_base, fn_entry)) = crate::pe::lookup_pdata_entry(arg1) {
                if arg2 != 0 {
                    let _ = write_user_val(arg2, &img_base);
                }
                fn_entry as i64
            } else {
                if arg2 != 0 {
                    let _ = write_user_val(arg2, &0u64);
                }
                0
            }
        }
        // RtlAddFunctionTable(FunctionTable, EntryCount, BaseAddress)
        125 => {
            crate::pe::add_dynamic_function_table(arg1, arg2 as u32, arg3);
            1
        }
        // RtlDeleteFunctionTable
        126 => 1,
        // CreateThread(lpAttrs, dwStackSize, lpStartAddress, lpParameter, dwFlags, lpThreadId)
        127 => {
            let stack_size = (arg2.max(65536) + 4095) & !4095;
            let stack_base = crate::sandbox::sys_mmap(0, stack_size, 3, 0x20, 0, 0);
            if stack_base < 0 {
                return 0;
            }
            let stack_top = ((stack_base as u64 + stack_size) - 0x20) & !0xFu64;
            let (ucode, udata) = crate::gdt::user_selectors();
            let gs_base = unsafe { Msr::new(0xC000_0101).read() };
            let fs_base = unsafe { Msr::new(0xC000_0100).read() };
            let irq_frame = crate::sched::IrqFrame {
                rbx: arg3, // lpStartAddress
                rcx: arg4, // lpParameter
                rip: WIN32_THREAD_TRAMPOLINE_ADDR,
                cs: (ucode.0 | 3) as u64,
                rflags: 0x202,
                rsp: stack_top,
                ss: (udata.0 | 3) as u64,
                ..crate::sched::IrqFrame::default()
            };
            let (tid, _) = crate::sched::spawn_user_task(
                true,
                crate::sched::current_cr3(),
                fs_base,
                gs_base,
                0,
                irq_frame,
            );
            if args[5] != 0 {
                let _ = write_user_val(args[5], &(tid as u32));
            }
            let h = NEXT_SYNC_HANDLE.fetch_add(1, Ordering::Relaxed);
            SYNC_OBJS.lock().insert(h, Win32SyncObj::Thread(tid));
            h as i64
        }
        // ExitThread(dwExitCode)
        128 => crate::sched::exit_current_thread(arg1 as i32),
        // WaitForSingleObject(hHandle, dwMilliseconds)
        129 => wait_win32_object(arg1, arg2 as u32),
        // WaitForMultipleObjects(nCount, lpHandles, bWaitAll, dwMilliseconds)
        142 => {
            let count = (arg1 as usize).min(64);
            let mut handles = Vec::with_capacity(count);
            for i in 0..count {
                let h = if is_32bit {
                    read_user_val::<u32>(arg2 + (i as u64) * 4).unwrap_or(0) as u64
                } else {
                    read_user_val::<u64>(arg2 + (i as u64) * 8).unwrap_or(0)
                };
                handles.push(h);
            }
            if arg3 != 0 {
                for &h in &handles {
                    wait_win32_object(h, arg4 as u32);
                }
                0
            } else {
                loop {
                    for (idx, &h) in handles.iter().enumerate() {
                        if try_acquire_win32_object(h) {
                            return idx as i64;
                        }
                    }
                    crate::sched::yield_now();
                }
            }
        }
        // CreateEventA / CreateEventW(lpAttrs, bManualReset, bInitialState, lpName)
        143 => {
            let h = NEXT_SYNC_HANDLE.fetch_add(1, Ordering::Relaxed);
            SYNC_OBJS.lock().insert(
                h,
                Win32SyncObj::Event {
                    manual_reset: arg2 != 0,
                    signaled: arg3 != 0,
                },
            );
            h as i64
        }
        // SetEvent(hEvent)
        144 => {
            if let Some(Win32SyncObj::Event { signaled, .. }) = SYNC_OBJS.lock().get_mut(&arg1) {
                *signaled = true;
            }
            crate::sched::wake_sync(arg1);
            1
        }
        // ResetEvent(hEvent)
        145 => {
            if let Some(Win32SyncObj::Event { signaled, .. }) = SYNC_OBJS.lock().get_mut(&arg1) {
                *signaled = false;
            }
            1
        }
        // CreateMutexA / CreateMutexW(lpAttrs, bInitialOwner, lpName)
        146 => {
            let h = NEXT_SYNC_HANDLE.fetch_add(1, Ordering::Relaxed);
            let owner = if arg2 != 0 {
                Some(crate::sched::current_tid())
            } else {
                None
            };
            SYNC_OBJS.lock().insert(
                h,
                Win32SyncObj::MutexObj {
                    owner_tid: owner,
                    recursion: u32::from(arg2 != 0),
                },
            );
            h as i64
        }
        // ReleaseMutex(hMutex)
        147 => {
            let cur_tid = crate::sched::current_tid();
            let mut wake = false;
            if let Some(Win32SyncObj::MutexObj {
                owner_tid,
                recursion,
            }) = SYNC_OBJS.lock().get_mut(&arg1)
            {
                if *owner_tid == Some(cur_tid) {
                    if *recursion > 1 {
                        *recursion -= 1;
                    } else {
                        *owner_tid = None;
                        *recursion = 0;
                        wake = true;
                    }
                }
            }
            if wake {
                crate::sched::wake_sync(arg1);
            }
            1
        }
        // ntdll
        130 | 131 => {
            if id == 131 && arg2 == 7 {
                crate::inspect::record_anti_analysis(
                    "NtQueryInformationProcess",
                    "ProcessDebugPort queried",
                );
            }
            0
        }
        132 => {
            let size = read_user_val::<u64>(arg4).unwrap_or(4096);
            let prot_win = args[5];
            if (prot_win & 0xC0) != 0 {
                crate::inspect::record_rwx("NtAllocateVirtualMemory", size);
            }
            let addr = crate::sandbox::sys_mmap(0, size, win_prot_to_linux(prot_win), 0x20, 0, 0);
            if addr < 0 {
                -1073741801i32 as i64 // STATUS_NO_MEMORY
            } else {
                let _ = write_user_val(arg2, &(addr as u64));
                0
            }
        }
        133 => 0,
        134 => arg1 as i64,
        // NtWriteFile
        135 => {
            let Some(fd) = win32_handle_to_fd(arg1) else {
                return -1073741816i32 as i64; // STATUS_INVALID_HANDLE
            };
            let io_status = args[4];
            let buf_ptr = args[5];
            let len = (args[6] as u32).min(65536) as usize;
            let mut buf = vec![0u8; len];
            if len > 0 && copy_from_user(&mut buf, buf_ptr).is_err() {
                return -1073741819i32 as i64; // STATUS_ACCESS_VIOLATION
            }
            let n = crate::vfs::write(fd, &buf);
            if n < 0 {
                return -1073741823i32 as i64; // STATUS_UNSUCCESSFUL
            }
            if fd >= 3 {
                let drop_info = {
                    let mut hp = HANDLE_PATHS.lock();
                    if let Some((path, total)) = hp.get_mut(&arg1) {
                        *total += n as usize;
                        Some((path.clone(), *total))
                    } else {
                        None
                    }
                };
                if let Some((path, total)) = drop_info {
                    crate::inspect::record_file_drop(&path, total);
                }
            }
            if io_status != 0 {
                let iosb = [0u64, n as u64];
                let _ = write_user_val(io_status, &iosb);
            }
            0 // STATUS_SUCCESS
        }
        // NtReadFile
        136 => {
            let Some(fd) = win32_handle_to_fd(arg1) else {
                return -1073741816i32 as i64;
            };
            let io_status = args[4];
            let buf_ptr = args[5];
            let len = (args[6] as u32).min(65536) as usize;
            let mut buf = vec![0u8; len];
            let n = crate::vfs::read(fd, &mut buf);
            if n < 0 {
                return -1073741823i32 as i64;
            }
            if n > 0 && copy_to_user(buf_ptr, &buf[..n as usize]).is_err() {
                return -1073741819i32 as i64;
            }
            if io_status != 0 {
                let iosb = [0u64, n as u64];
                let _ = write_user_val(io_status, &iosb);
            }
            0
        }
        // NtQueryVolumeInformationFile
        137 => {
            let fs_class = args[4] as u32;
            if fs_class == 4 && arg4 >= 8 && arg3 != 0 {
                let dev_type: u32 = match win32_handle_to_fd(arg1) {
                    Some(0..=2) => 0x0000_0050, // FILE_DEVICE_CONSOLE
                    _ => 0x0000_0007,           // FILE_DEVICE_DISK
                };
                let info = [dev_type, 0u32];
                let _ = write_user_val(arg3, &info);
                if arg2 != 0 {
                    let iosb = [0u64, 8u64];
                    let _ = write_user_val(arg2, &iosb);
                }
                0
            } else {
                -1073741811i32 as i64 // STATUS_INVALID_PARAMETER
            }
        }
        // BCryptGenRandom / ProcessPrng
        140 => {
            let len = (arg3 as usize).min(4096);
            let mut buf = vec![0u8; len];
            crate::sandbox::next_random_bytes(&mut buf);
            if copy_to_user(arg2, &buf).is_ok() {
                0
            } else {
                -1073741811i32 as i64
            }
        }
        141 => {
            let len = (arg2 as usize).min(4096);
            let mut buf = vec![0u8; len];
            crate::sandbox::next_random_bytes(&mut buf);
            i64::from(copy_to_user(arg1, &buf).is_ok())
        }
        // advapi32 Virtual Registry Hive
        150 | 151 | 152 | 153 => {
            let subkey = if id == 150 || id == 152 {
                read_user_cstr(arg2, 512)
            } else {
                read_user_utf16(arg2, 512)
            };
            let Ok(subkey) = subkey else {
                return 87;
            };
            let is_create = id == 152 || id == 153;
            let res = if is_create {
                crate::winreg::create_key(arg1, &subkey)
            } else {
                crate::winreg::open_key(arg1, &subkey)
            };
            let out_ptr = if is_create {
                args[7]
            } else {
                args[4]
            };
            match res {
                Ok(h) => {
                    if out_ptr != 0 {
                        if is_32bit {
                            let _ = write_user_val(out_ptr, &(h as u32));
                        } else {
                            let _ = write_user_val(out_ptr, &h);
                        }
                    }
                    0
                }
                Err(e) => e as i64,
            }
        }
        154 | 155 => {
            let val_name = if id == 154 {
                read_user_cstr(arg2, 256).unwrap_or_default()
            } else {
                read_user_utf16(arg2, 256).unwrap_or_default()
            };
            let Some((rtype, data)) = crate::winreg::query_value(arg1, &val_name) else {
                return 2;
            };
            let type_ptr = arg4;
            if type_ptr != 0 {
                let _ = write_user_val(type_ptr, &rtype);
            }
            let data_ptr = args[4];
            let len_ptr = args[5];
            let cap = if len_ptr != 0 {
                read_user_val::<u32>(len_ptr).unwrap_or(0) as usize
            } else {
                0
            };
            if len_ptr != 0 {
                let _ = write_user_val(len_ptr, &(data.len() as u32));
            }
            if data_ptr != 0 {
                if cap < data.len() {
                    return 234; // ERROR_MORE_DATA
                }
                let _ = copy_to_user(data_ptr, &data);
            }
            0
        }
        156 | 157 => {
            let val_name = if id == 156 {
                read_user_cstr(arg2, 256).unwrap_or_default()
            } else {
                read_user_utf16(arg2, 256).unwrap_or_default()
            };
            let reg_type = arg4 as u32;
            let data_ptr = args[4];
            let data_len = (args[5] as usize).min(4096);
            let mut data = vec![0u8; data_len];
            if data_len > 0 && copy_from_user(&mut data, data_ptr).is_err() {
                return 87;
            }
            crate::winreg::set_value(arg1, &val_name, reg_type, &data) as i64
        }
        158 | 159 => {
            let val_name = if id == 158 {
                read_user_cstr(arg2, 256).unwrap_or_default()
            } else {
                read_user_utf16(arg2, 256).unwrap_or_default()
            };
            crate::winreg::delete_value(arg1, &val_name) as i64
        }
        160 => crate::winreg::close_key(arg1) as i64,
        161 => {
            let n = write_user_cstr(arg1, 64, "Alex").unwrap_or(0) as u32;
            if arg2 != 0 {
                let _ = write_user_val(arg2, &(n + 1));
            }
            1
        }
        162 => {
            let n = write_user_utf16(arg1, 64, "Alex").unwrap_or(0) as u32;
            if arg2 != 0 {
                let _ = write_user_val(arg2, &(n + 1));
            }
            1
        }
        // ws2_32 Network Sinkhole
        170 | 171 | 178 => 0,
        172 => 0x400, // fake socket handle
        173 => {
            let host = read_user_cstr(arg1, 256).unwrap_or_default();
            let port = read_user_cstr(arg2, 32).unwrap_or_default();
            let target = if port.is_empty() {
                host
            } else {
                format!("{}:{}", host, port)
            };
            crate::inspect::record_network("getaddrinfo", &target);
            11001 // WSAHOST_NOT_FOUND
        }
        174 => {
            let host = read_user_cstr(arg1, 256).unwrap_or_default();
            crate::inspect::record_network("gethostbyname", &host);
            0
        }
        175 => {
            let mut sa = [0u8; 16];
            if copy_from_user(&mut sa, arg2).is_ok() {
                let family = u16::from_le_bytes([sa[0], sa[1]]);
                if family == 2 {
                    let port = u16::from_be_bytes([sa[2], sa[3]]);
                    let target = format!("{}.{}.{}.{}:{}", sa[4], sa[5], sa[6], sa[7], port);
                    crate::inspect::record_network("connect", &target);
                } else {
                    crate::inspect::record_network("connect", "non-ipv4-socket");
                }
            }
            0
        }
        176 => {
            crate::inspect::record_network("send", &format!("bytes={}", arg3));
            arg3 as i64
        }
        177 => 0,
        // wininet / winhttp / urlmon Network Sinkhole
        180 => NEXT_FAKE_HANDLE.fetch_add(1, Ordering::Relaxed) as i64,
        181 => {
            let host = read_user_cstr(arg2, 256)
                .or_else(|_| read_user_utf16(arg2, 256))
                .unwrap_or_default();
            if !host.is_empty() {
                crate::inspect::record_network("InternetConnect", &host);
            }
            NEXT_FAKE_HANDLE.fetch_add(1, Ordering::Relaxed) as i64
        }
        182 => {
            let url = read_user_cstr(arg2, 512)
                .or_else(|_| read_user_utf16(arg2, 512))
                .unwrap_or_default();
            crate::inspect::record_network("InternetOpenUrl", &url);
            NEXT_FAKE_HANDLE.fetch_add(1, Ordering::Relaxed) as i64
        }
        183 => {
            let path = read_user_cstr(arg3, 512)
                .or_else(|_| read_user_utf16(arg3, 512))
                .unwrap_or_default();
            if !path.is_empty() {
                crate::inspect::record_network("HttpOpenRequest", &path);
            }
            NEXT_FAKE_HANDLE.fetch_add(1, Ordering::Relaxed) as i64
        }
        184 => 1,
        185 => {
            if arg4 != 0 {
                let _ = write_user_val(arg4, &0u32);
            }
            1
        }
        186 => 1,
        187 | 188 => {
            let url = if id == 187 {
                read_user_cstr(arg2, 512).unwrap_or_default()
            } else {
                read_user_utf16(arg2, 512).unwrap_or_default()
            };
            let dst = if id == 187 {
                read_user_cstr(arg3, 512).unwrap_or_default()
            } else {
                read_user_utf16(arg3, 512).unwrap_or_default()
            };
            crate::inspect::record_network(
                if id == 187 {
                    "URLDownloadToFileA"
                } else {
                    "URLDownloadToFileW"
                },
                &format!("{} -> {}", url, dst),
            );
            0 // S_OK
        }
        // shell32
        190 | 191 => {
            let file = if id == 190 {
                read_user_cstr(arg3, 256).unwrap_or_default()
            } else {
                read_user_utf16(arg3, 256).unwrap_or_default()
            };
            let params = if id == 190 {
                read_user_cstr(arg4, 512).unwrap_or_default()
            } else {
                read_user_utf16(arg4, 512).unwrap_or_default()
            };
            let cmd = if params.is_empty() {
                file
            } else {
                format!("{} {}", file, params)
            };
            crate::inspect::record_process_spawn("ShellExecute", &cmd);
            42
        }
        192 => {
            crate::inspect::record_process_spawn("ShellExecuteExW", "<SHELLEXECUTEINFOW>");
            1
        }
        193 => {
            if arg2 != 0 {
                let _ = write_user_val(arg2, &1i32);
            }
            0
        }
        // user32 MessageBoxA / MessageBoxW
        200 | 201 => {
            let text = if id == 200 {
                read_user_cstr(arg2, 512).unwrap_or_default()
            } else {
                read_user_utf16(arg2, 512).unwrap_or_default()
            };
            let title = if id == 200 {
                read_user_cstr(arg3, 256).unwrap_or_default()
            } else {
                read_user_utf16(arg3, 256).unwrap_or_default()
            };
            crate::wingui::draw_message_box(&title, &text);
            serial_println!("[ranel] [GUI MessageBox] [{}] {}", title, text);
            1 // IDOK
        }
        // RegisterClassA/ExA & RegisterClassW/ExW
        202 | 203 => {
            let Ok(wndproc) = read_user_val::<u64>(arg1 + 8) else {
                return 0;
            };
            let Ok(name_ptr) = read_user_val::<u64>(arg1 + 64) else {
                return 0;
            };
            let class_name = if id == 202 {
                read_user_cstr(name_ptr, 256).unwrap_or_default()
            } else {
                read_user_utf16(name_ptr, 256).unwrap_or_default()
            };
            crate::wingui::register_class(&class_name, wndproc);
            1 // non-zero ATOM
        }
        // CreateWindowExA / CreateWindowExW
        204 | 205 => {
            let class_name = if id == 204 {
                read_user_cstr(arg2, 256).unwrap_or_default()
            } else {
                read_user_utf16(arg2, 256).unwrap_or_default()
            };
            let title = if id == 204 {
                read_user_cstr(arg3, 256).unwrap_or_default()
            } else {
                read_user_utf16(arg3, 256).unwrap_or_default()
            };
            let x = args[4] as i32;
            let y = args[5] as i32;
            let w = args[6] as i32;
            let h = args[7] as i32;
            crate::wingui::create_window(&class_name, &title, x, y, w, h) as i64
        }
        // ShowWindow
        206 => {
            crate::wingui::show_window(arg1);
            1
        }
        // UpdateWindow
        207 => {
            crate::wingui::update_window(arg1);
            1
        }
        // DestroyWindow
        208 => {
            crate::wingui::destroy_window(arg1);
            1
        }
        // GetMessageA/W
        209 => {
            if let Some((msg, cont)) = crate::wingui::next_message(arg2, true, true) {
                let _ = write_user_val(arg1, &msg);
                i64::from(cont)
            } else {
                0
            }
        }
        // PeekMessageA/W
        210 => {
            let remove = (args[4] & 1) != 0;
            if let Some((msg, _)) = crate::wingui::next_message(arg2, remove, false) {
                let _ = write_user_val(arg1, &msg);
                1
            } else {
                0
            }
        }
        // TranslateMessage
        211 => 1,
        // DefWindowProcA/W
        212 => {
            if arg2 as u32 == crate::wingui::WM_CLOSE {
                crate::wingui::destroy_window(arg1);
            } else if arg2 as u32 == crate::wingui::WM_DESTROY {
                crate::wingui::post_quit(0);
            }
            0
        }
        // PostQuitMessage
        213 => {
            crate::wingui::post_quit(arg1);
            0
        }
        // InvalidateRect
        214 => {
            crate::wingui::invalidate_rect(arg1);
            1
        }
        // GetClientRect
        215 => {
            if let Some((cw, ch)) = crate::wingui::get_client_rect(arg1) {
                let rect = [0i32, 0i32, cw, ch];
                i64::from(write_user_val(arg2, &rect).is_ok())
            } else {
                0
            }
        }
        // BeginPaint
        216 => {
            let hdc = crate::wingui::begin_paint(arg1);
            if arg2 != 0 {
                let (cw, ch) = crate::wingui::get_client_rect(arg1).unwrap_or((800, 500));
                let _ = write_user_val(arg2, &hdc);
                let _ = write_user_val(arg2 + 8, &1u32);
                let _ = write_user_val(arg2 + 12, &[0i32, 0i32, cw, ch]);
            }
            hdc as i64
        }
        // EndPaint
        217 => {
            if let Ok(hdc) = read_user_val::<u64>(arg2) {
                crate::wingui::release_dc(hdc);
            }
            1
        }
        // FillRect
        218 => {
            if let Ok(rect) = read_user_val::<[i32; 4]>(arg2) {
                crate::wingui::fill_rect(arg1, rect[0], rect[1], rect[2], rect[3], arg3);
                1
            } else {
                0
            }
        }
        // DrawTextA / DrawTextW
        219 | 220 => {
            let text = if id == 219 {
                read_user_cstr(arg2, 512).unwrap_or_default()
            } else {
                read_user_utf16(arg2, 512).unwrap_or_default()
            };
            if let Ok(rect) = read_user_val::<[i32; 4]>(arg4) {
                crate::wingui::text_out(arg1, rect[0] + 4, rect[1] + 4, &text);
                16
            } else {
                0
            }
        }
        // GetDC / ReleaseDC / LoadCursor / LoadIcon
        221 => crate::wingui::get_dc(arg1) as i64,
        222 => {
            crate::wingui::release_dc(arg2);
            1
        }
        223 => 1,
        // Internal GetMsgWndProc(msg_ptr) helper for Ring 3 DispatchMessage trampoline
        225 => {
            let Ok(hwnd) = read_user_val::<u64>(arg1) else {
                return 0;
            };
            crate::wingui::wndproc_for_hwnd(hwnd) as i64
        }
        // Internal PopNextBootCallback helper for Ring 3 static DLL DllMain / TLS trampoline
        226 => {
            if let Some(cb) = crate::pe::pop_next_boot_callback() {
                let _ = write_user_val(WIN32_TEB_BASE + 0xE8, &cb.hmod);
                let _ = write_user_val(WIN32_TEB_BASE + 0xF0, &(cb.reason as u64));
                cb.target as i64
            } else {
                let ep = ENTRY_POINT.load(Ordering::Relaxed);
                let _ = write_user_val(WIN32_TEB_BASE + 0xE0, &ep);
                0
            }
        }
        // gdi32
        230 => crate::wingui::create_solid_brush(arg1 as u32) as i64,
        231 => crate::wingui::select_object(arg1, arg2) as i64,
        232 => {
            crate::wingui::delete_object(arg1);
            1
        }
        233 => crate::wingui::set_text_color(arg1, arg2 as u32) as i64,
        234 => crate::wingui::set_bk_color(arg1, arg2 as u32) as i64,
        235 => 1, // SetBkMode
        236 | 237 => {
            let text = if id == 236 {
                read_user_cstr(arg4, 512).unwrap_or_default()
            } else {
                read_user_utf16(arg4, 512).unwrap_or_default()
            };
            let max_c = args[4] as usize;
            let trimmed: String = if max_c > 0 && max_c < text.len() {
                text.chars().take(max_c).collect()
            } else {
                text
            };
            crate::wingui::text_out(arg1, arg2 as i32, arg3 as i32, &trimmed);
            1
        }
        238 => {
            crate::wingui::set_pixel(arg1, arg2 as i32, arg3 as i32, arg4 as u32);
            arg4 as i64
        }
        239 => {
            let b = args[4] as i32;
            crate::wingui::rectangle(arg1, arg2 as i32, arg3 as i32, arg4 as i32, b);
            1
        }
        240 => {
            crate::wingui::move_to(arg1, arg2 as i32, arg3 as i32);
            1
        }
        241 => {
            crate::wingui::line_to(arg1, arg2 as i32, arg3 as i32);
            1
        }
        242 => crate::wingui::get_stock_object(arg1 as i32) as i64,
        _ => {
            crate::audit::record_blocked();
            serial_println!("[ranel] blocked unsupported Win32 import (id={})", id);
            0
        }
    }
}

fn try_acquire_win32_object(handle: u64) -> bool {
    let cur_tid = crate::sched::current_tid();
    let mut objs = SYNC_OBJS.lock();
    match objs.get_mut(&handle) {
        Some(Win32SyncObj::Thread(tid)) => !crate::sched::is_thread_alive(*tid),
        Some(Win32SyncObj::Event {
            manual_reset,
            signaled,
        }) => {
            if *signaled {
                if !*manual_reset {
                    *signaled = false;
                }
                true
            } else {
                false
            }
        }
        Some(Win32SyncObj::MutexObj {
            owner_tid,
            recursion,
        }) => {
            if owner_tid.is_none() || *owner_tid == Some(cur_tid) {
                *owner_tid = Some(cur_tid);
                *recursion += 1;
                true
            } else {
                false
            }
        }
        None => true,
    }
}

fn wait_win32_object(handle: u64, timeout_ms: u32) -> i64 {
    let block_key = {
        let objs = SYNC_OBJS.lock();
        match objs.get(&handle) {
            Some(Win32SyncObj::Thread(tid)) => *tid,
            _ => handle,
        }
    };
    let start_ms = crate::timer::elapsed_ms();
    loop {
        if try_acquire_win32_object(handle) {
            return 0; // WAIT_OBJECT_0
        }
        if timeout_ms == 0 {
            return 258; // WAIT_TIMEOUT
        }
        if timeout_ms != u32::MAX && crate::timer::elapsed_ms().saturating_sub(start_ms) >= timeout_ms as u64 {
            return 258;
        }
        crate::sched::block_sync(block_key);
    }
}
