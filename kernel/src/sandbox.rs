use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use spin::Mutex;
use x86_64::structures::paging::mapper::{MappedFrame, TranslateResult};
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTableFlags, PhysFrame, Size4KiB, Translate,
};
use x86_64::{PhysAddr, VirtAddr};

use crate::hardening::{self, SyscallPolicy};
use crate::memory::BootInfoFrameAllocator;
use crate::qemu::QemuExitCode;
use crate::serial_println;
use crate::syscall::{USER_ADDR_MAX, USER_ADDR_MIN};

pub const DEFAULT_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_RAM_LIMIT_BYTES: u64 = 16 * 1024 * 1024;
pub const FLAG_DETERMINISTIC: u64 = 1 << 0;
pub const FLAG_POLICY_STRICT: u64 = 1 << 1;
pub const FLAG_POLICY_READONLY: u64 = 1 << 2;
pub const FLAG_NO_RWX: u64 = 1 << 3;
pub const FLAG_AUDIT: u64 = 1 << 4;
pub const FLAG_INSPECT: u64 = 1 << 5;
pub const FLAG_ALLOW_UNKNOWN_APIS: u64 = 1 << 6;
pub const FLAG_STEALTH: u64 = 1 << 7;
pub const FLAG_SCREENSHOT: u64 = 1 << 8;
pub const FLAG_GUI: u64 = 1 << 9;

pub const GUEST_BRK_MIN_BASE: u64 = 0x0000_0000_1000_0000;
const GUEST_BRK_MAX_LIMIT: u64 = 0x0000_0000_2000_0000;
const GUEST_MMAP_BASE: u64 = 0x0000_0000_2000_0000;
const GUEST_MMAP_LIMIT: u64 = 0x0000_0000_6000_0000;

const MAP_SHARED: u64 = 0x01;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const PROT_WRITE: u64 = 0x2;
const PROT_EXEC: u64 = 0x4;

const EACCES: i64 = -13;
const EINVAL: i64 = -22;
const ENOMEM: i64 = -12;

static DETERMINISTIC: AtomicBool = AtomicBool::new(false);
static DET_PRNG_STATE: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
static DET_CLOCK_MS: AtomicU64 = AtomicU64::new(1_000_000);

pub fn set_deterministic(enabled: bool) {
    DETERMINISTIC.store(enabled, Ordering::Relaxed);
    DET_PRNG_STATE.store(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    DET_CLOCK_MS.store(1_000_000, Ordering::Relaxed);
}

pub fn next_random_bytes(dst: &mut [u8]) {
    let mut state = if DETERMINISTIC.load(Ordering::Relaxed) {
        DET_PRNG_STATE.load(Ordering::Relaxed)
    } else {
        (unsafe { core::arch::x86_64::_rdtsc() }) | 1
    };
    if state == 0 {
        state = 0x9E37_79B9_7F4A_7C15;
    }
    for b in dst.iter_mut() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = state as u8;
    }
    if DETERMINISTIC.load(Ordering::Relaxed) {
        DET_PRNG_STATE.store(state, Ordering::Relaxed);
    }
}

pub fn clock_ms() -> u64 {
    if DETERMINISTIC.load(Ordering::Relaxed) {
        DET_CLOCK_MS.fetch_add(1, Ordering::Relaxed)
    } else {
        crate::timer::elapsed_ms()
    }
}

pub fn clock_us() -> u64 {
    if DETERMINISTIC.load(Ordering::Relaxed) {
        DET_CLOCK_MS.fetch_add(1, Ordering::Relaxed).saturating_mul(1000)
    } else {
        crate::timer::elapsed_us()
    }
}

pub struct MountedFile<'a> {
    pub guest_path: String,
    pub data: &'a [u8],
    pub readonly: bool,
}

pub struct SandboxConfig<'a> {
    pub timeout_ms: u64,
    pub ram_limit_bytes: u64,
    pub deterministic: bool,
    pub policy: SyscallPolicy,
    pub no_rwx: bool,
    pub audit: bool,
    pub inspect: bool,
    pub allow_unknown_apis: bool,
    pub stealth: bool,
    pub screenshot: bool,
    #[allow(dead_code)]
    pub gui: bool,
    pub elf_bytes: &'a [u8],
    pub stdin_bytes: &'a [u8],
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub mounts: Vec<MountedFile<'a>>,
    pub exports: Vec<String>,
}

fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

struct MetaCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> MetaCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, &'static str> {
        let b = *self.buf.get(self.pos).ok_or("RNL2 metadata truncated")?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u32(&mut self) -> Result<u32, &'static str> {
        let s = self
            .buf
            .get(self.pos..self.pos + 4)
            .ok_or("RNL2 metadata truncated")?;
        self.pos += 4;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, &'static str> {
        let s = self
            .buf
            .get(self.pos..self.pos + 8)
            .ok_or("RNL2 metadata truncated")?;
        self.pos += 8;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], &'static str> {
        let end = self.pos.checked_add(len).ok_or("RNL2 metadata overflow")?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or("RNL2 metadata truncated")?;
        self.pos = end;
        Ok(s)
    }

    fn read_string(&mut self) -> Result<String, &'static str> {
        let len = self.read_u32()? as usize;
        let bytes = self.read_bytes(len)?;
        let s = core::str::from_utf8(bytes).map_err(|_| "RNL2 metadata invalid utf-8")?;
        Ok(String::from(s))
    }
}

pub fn parse_ramdisk(ramdisk: &[u8]) -> Result<SandboxConfig<'_>, &'static str> {
    if ramdisk.len() >= 64 && &ramdisk[0..4] == b"RNL2" {
        let version = read_u32_le(ramdisk, 4);
        if version != 2 {
            return Err("unsupported RNL2 ramdisk version");
        }
        let timeout_ms = read_u64_le(ramdisk, 8);
        let raw_ram = read_u64_le(ramdisk, 16);
        let flags = read_u64_le(ramdisk, 24);
        let elf_len = read_u64_le(ramdisk, 32) as usize;
        let stdin_len = read_u64_le(ramdisk, 40) as usize;
        let meta_len = read_u64_le(ramdisk, 48) as usize;

        let elf_end = 64usize.checked_add(elf_len).ok_or("RNL2 length overflow")?;
        let stdin_end = elf_end
            .checked_add(stdin_len)
            .ok_or("RNL2 length overflow")?;
        let meta_end = stdin_end
            .checked_add(meta_len)
            .ok_or("RNL2 length overflow")?;
        if meta_end > ramdisk.len() {
            return Err("RNL2 ramdisk truncated");
        }

        let elf_bytes = &ramdisk[64..elf_end];
        let stdin_bytes = &ramdisk[elf_end..stdin_end];
        let meta_bytes = &ramdisk[stdin_end..meta_end];

        let mut cursor = MetaCursor::new(meta_bytes);
        let argc = cursor.read_u32()? as usize;
        let mut argv = Vec::with_capacity(argc);
        for _ in 0..argc {
            argv.push(cursor.read_string()?);
        }

        let envc = cursor.read_u32()? as usize;
        let mut env = Vec::with_capacity(envc);
        for _ in 0..envc {
            env.push(cursor.read_string()?);
        }

        let mount_count = cursor.read_u32()? as usize;
        let mut mounts = Vec::with_capacity(mount_count);
        for _ in 0..mount_count {
            let guest_path = cursor.read_string()?;
            let data_len = cursor.read_u64()? as usize;
            let data = cursor.read_bytes(data_len)?;
            let readonly = cursor.read_u8()? != 0;
            mounts.push(MountedFile {
                guest_path,
                data,
                readonly,
            });
        }

        let export_count = cursor.read_u32()? as usize;
        let mut exports = Vec::with_capacity(export_count);
        for _ in 0..export_count {
            exports.push(cursor.read_string()?);
        }

        let ram_limit_bytes = if raw_ram == 0 {
            DEFAULT_RAM_LIMIT_BYTES
        } else {
            raw_ram
        };

        let policy = if (flags & FLAG_POLICY_STRICT) != 0 {
            SyscallPolicy::Strict
        } else if (flags & FLAG_POLICY_READONLY) != 0 {
            SyscallPolicy::ReadOnly
        } else {
            SyscallPolicy::Default
        };

        Ok(SandboxConfig {
            timeout_ms,
            ram_limit_bytes,
            deterministic: (flags & FLAG_DETERMINISTIC) != 0,
            policy,
            no_rwx: (flags & FLAG_NO_RWX) != 0,
            audit: (flags & FLAG_AUDIT) != 0,
            inspect: (flags & FLAG_INSPECT) != 0,
            allow_unknown_apis: (flags & FLAG_ALLOW_UNKNOWN_APIS) != 0,
            stealth: (flags & FLAG_STEALTH) != 0,
            screenshot: (flags & FLAG_SCREENSHOT) != 0,
            gui: (flags & FLAG_GUI) != 0,
            elf_bytes,
            stdin_bytes,
            argv,
            env,
            mounts,
            exports,
        })
    } else if ramdisk.len() >= 32 && &ramdisk[0..4] == b"RNL1" {
        let version = read_u32_le(ramdisk, 4);
        if version != 1 {
            return Err("unsupported RNL1 ramdisk version");
        }
        let timeout_ms = read_u64_le(ramdisk, 8);
        let raw_ram = read_u64_le(ramdisk, 16);
        let elf_len = read_u64_le(ramdisk, 24) as usize;
        let total = 32usize.checked_add(elf_len).ok_or("RNL1 length overflow")?;
        if total > ramdisk.len() {
            return Err("RNL1 ramdisk truncated");
        }
        let ram_limit_bytes = if raw_ram == 0 {
            DEFAULT_RAM_LIMIT_BYTES
        } else {
            raw_ram
        };
        Ok(SandboxConfig {
            timeout_ms,
            ram_limit_bytes,
            deterministic: false,
            policy: SyscallPolicy::Default,
            no_rwx: false,
            audit: false,
            inspect: false,
            allow_unknown_apis: false,
            stealth: false,
            screenshot: false,
            gui: false,
            elf_bytes: &ramdisk[32..total],
            stdin_bytes: &[],
            argv: Vec::new(),
            env: Vec::new(),
            mounts: Vec::new(),
            exports: Vec::new(),
        })
    } else if ramdisk.len() >= 4 && &ramdisk[0..4] == b"\x7fELF" {
        Ok(SandboxConfig {
            timeout_ms: DEFAULT_TIMEOUT_MS,
            ram_limit_bytes: DEFAULT_RAM_LIMIT_BYTES,
            deterministic: false,
            policy: SyscallPolicy::Default,
            no_rwx: false,
            audit: false,
            inspect: false,
            allow_unknown_apis: false,
            stealth: false,
            screenshot: false,
            gui: false,
            elf_bytes: ramdisk,
            stdin_bytes: &[],
            argv: Vec::new(),
            env: Vec::new(),
            mounts: Vec::new(),
            exports: Vec::new(),
        })
    } else {
        Err("unrecognized ramdisk format")
    }
}

struct SandboxRuntime {
    ram_limit_bytes: u64,
    guest_mapped_bytes: u64,
    peak_mapped_bytes: u64,
    brk_base: u64,
    brk_current: u64,
    brk_mapped_end: u64,
    mmap_next: u64,
    frame_allocator: BootInfoFrameAllocator,
    phys_mem_offset: VirtAddr,
}

impl SandboxRuntime {
    #[inline]
    fn active_mapper(&self) -> OffsetPageTable<'static> {
        unsafe { crate::memory::init(self.phys_mem_offset) }
    }
}

static RUNTIME: Mutex<Option<SandboxRuntime>> = Mutex::new(None);
static MAIN_ELF_BYTES: Mutex<Vec<u8>> = Mutex::new(Vec::new());

pub fn set_main_elf_bytes(bytes: &[u8]) {
    let mut g = MAIN_ELF_BYTES.lock();
    g.clear();
    g.extend_from_slice(bytes);
}

pub fn main_elf_bytes() -> Vec<u8> {
    MAIN_ELF_BYTES.lock().clone()
}

pub fn init_runtime(
    _mapper: OffsetPageTable<'static>,
    frame_allocator: BootInfoFrameAllocator,
    phys_mem_offset: VirtAddr,
    ram_limit_bytes: u64,
    initial_guest_pages: usize,
    elf_max_vaddr: u64,
) {
    let initial_bytes = (initial_guest_pages as u64).saturating_mul(4096);
    if initial_bytes > ram_limit_bytes {
        serial_println!(
            "[ranel] SANDBOX KILLED: Out of Memory during load (used {} KiB, limit {} KiB)",
            initial_bytes / 1024,
            ram_limit_bytes / 1024
        );
        crate::audit::emit_and_exit("out_of_memory", 137, None, QemuExitCode::OutOfMemory);
    }

    let aligned_elf_end = (elf_max_vaddr.saturating_add(4095)) & !4095;
    let brk_base = if aligned_elf_end >= GUEST_BRK_MAX_LIMIT {
        GUEST_BRK_MIN_BASE
    } else {
        GUEST_BRK_MIN_BASE.max(aligned_elf_end)
    };

    *RUNTIME.lock() = Some(SandboxRuntime {
        ram_limit_bytes,
        guest_mapped_bytes: initial_bytes,
        peak_mapped_bytes: initial_bytes,
        brk_base,
        brk_current: brk_base,
        brk_mapped_end: brk_base,
        mmap_next: GUEST_MMAP_BASE,
        frame_allocator,
        phys_mem_offset,
    });
}

pub fn guest_used_kib() -> u64 {
    RUNTIME
        .lock()
        .as_ref()
        .map(|rt| rt.guest_mapped_bytes / 1024)
        .unwrap_or(0)
}

pub fn peak_guest_kib() -> u64 {
    RUNTIME
        .lock()
        .as_ref()
        .map(|rt| rt.peak_mapped_bytes / 1024)
        .unwrap_or(0)
}

pub fn sys_brk(new_brk: u64) -> i64 {
    let mut guard = RUNTIME.lock();
    let Some(rt) = guard.as_mut() else {
        return -12;
    };

    if new_brk == 0 {
        return rt.brk_current as i64;
    }
    if new_brk < rt.brk_base || new_brk > GUEST_BRK_MAX_LIMIT {
        return rt.brk_current as i64;
    }
    if new_brk <= rt.brk_mapped_end {
        rt.brk_current = new_brk;
        return new_brk as i64;
    }

    let new_mapped_end = (new_brk + 4095) & !4095;
    let needed_bytes = new_mapped_end - rt.brk_mapped_end;
    let total_bytes = rt.guest_mapped_bytes.saturating_add(needed_bytes);
    if total_bytes > rt.ram_limit_bytes {
        serial_println!(
            "[ranel] SANDBOX KILLED: Out of Memory (requested {} KiB, limit {} KiB)",
            total_bytes / 1024,
            rt.ram_limit_bytes / 1024
        );
        drop(guard);
        crate::audit::emit_and_exit("out_of_memory", 137, None, QemuExitCode::OutOfMemory);
    }

    let start_page = Page::<Size4KiB>::containing_address(VirtAddr::new(rt.brk_mapped_end));
    let end_page = Page::<Size4KiB>::containing_address(VirtAddr::new(new_mapped_end - 1));
    let leaf_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::NO_EXECUTE;
    let parent_flags =
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;

    for page in Page::range_inclusive(start_page, end_page) {
        let Some(frame) = rt.frame_allocator.allocate_frame() else {
            serial_println!(
                "[ranel] SANDBOX KILLED: Out of Memory (host physical frames exhausted)"
            );
            drop(guard);
            crate::audit::emit_and_exit("out_of_memory", 137, None, QemuExitCode::OutOfMemory);
        };
        let frame_virt = rt.phys_mem_offset + frame.start_address().as_u64();
        let mut mapper = rt.active_mapper();
        unsafe {
            core::ptr::write_bytes(frame_virt.as_mut_ptr::<u8>(), 0, 4096);
            if mapper
                .map_to_with_table_flags(
                    page,
                    frame,
                    leaf_flags,
                    parent_flags,
                    &mut rt.frame_allocator,
                )
                .is_err()
            {
                serial_println!("[ranel] SANDBOX KILLED: Out of Memory (page table map failed)");
                drop(guard);
                crate::audit::emit_and_exit("out_of_memory", 137, None, QemuExitCode::OutOfMemory);
            }
        }
        x86_64::instructions::tlb::flush(page.start_address());
    }

    rt.guest_mapped_bytes = total_bytes;
    rt.peak_mapped_bytes = rt.peak_mapped_bytes.max(total_bytes);
    rt.brk_mapped_end = new_mapped_end;
    rt.brk_current = new_brk;
    new_brk as i64
}

fn flags_from_prot(prot: u64) -> PageTableFlags {
    if prot == 0 {
        return PageTableFlags::USER_ACCESSIBLE | PageTableFlags::NO_EXECUTE;
    }
    let mut flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    if (prot & PROT_WRITE) != 0 {
        flags |= PageTableFlags::WRITABLE;
    }
    if (prot & PROT_EXEC) == 0 {
        flags |= PageTableFlags::NO_EXECUTE;
    }
    flags
}

fn check_prot_policy(prot: u64) -> Result<(), i64> {
    if hardening::no_rwx() && (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0 {
        crate::audit::record_policy_denial();
        return Err(EACCES);
    }
    if !hardening::allows_exec_mmap() && (prot & PROT_EXEC) != 0 {
        crate::audit::record_policy_denial();
        return Err(EACCES);
    }
    Ok(())
}

pub fn sys_mmap(addr: u64, len: u64, prot: u64, flags: u64, fd: u64, offset: u64) -> i64 {
    if len == 0 {
        return EINVAL;
    }
    if let Err(e) = check_prot_policy(prot) {
        return e;
    }

    if (flags & MAP_ANONYMOUS) == 0 && crate::vfs::is_framebuffer_fd(fd) {
        if (offset & 4095) != 0 {
            return EINVAL;
        }
        let Some(fb) = crate::fb::info() else {
            return EINVAL;
        };
        if fb.phys_addr == 0 || (offset as usize) >= fb.byte_len {
            return EINVAL;
        }
        let map_len = (len as usize).min(fb.byte_len - offset as usize) as u64;
        let Some(aligned_len) = map_len.checked_add(4095).map(|v| v & !4095) else {
            return ENOMEM;
        };
        if aligned_len == 0 {
            return EINVAL;
        }
        let mut guard = RUNTIME.lock();
        let Some(rt) = guard.as_mut() else {
            return ENOMEM;
        };
        let base = if (flags & MAP_FIXED) != 0 {
            if (addr & 4095) != 0 || addr < USER_ADDR_MIN {
                return EINVAL;
            }
            addr
        } else {
            let candidate = rt.mmap_next;
            let Some(end) = candidate.checked_add(aligned_len) else {
                return ENOMEM;
            };
            if end > GUEST_MMAP_LIMIT {
                return ENOMEM;
            }
            rt.mmap_next = end;
            candidate
        };
        let fb_flags = PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::NO_EXECUTE;
        let parent_flags =
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;
        let pages = (aligned_len / 4096) as usize;
        let mut mapper = rt.active_mapper();
        for idx in 0..pages {
            let page_vaddr = VirtAddr::new(base + (idx as u64) * 4096);
            let page = Page::<Size4KiB>::containing_address(page_vaddr);
            let phys = fb.phys_addr + offset + (idx as u64) * 4096;
            let frame = PhysFrame::containing_address(PhysAddr::new(phys));
            unsafe {
                if mapper
                    .map_to_with_table_flags(page, frame, fb_flags, parent_flags, &mut rt.frame_allocator)
                    .is_err()
                {
                    return ENOMEM;
                }
            }
            x86_64::instructions::tlb::flush(page_vaddr);
        }
        return base as i64;
    }

    if (flags & MAP_ANONYMOUS) == 0 && (flags & MAP_SHARED) != 0 {
        if let Some(shm_id) = crate::vfs::memfd_shm_id_for_fd(fd) {
            return map_shm_segment(shm_id, addr, len, prot, (flags & MAP_FIXED) != 0);
        }
    }

    let file_data: Option<Vec<u8>> = if (flags & MAP_ANONYMOUS) == 0 {
        if (offset & 4095) != 0 {
            return EINVAL;
        }
        match crate::vfs::read_file_region(fd, offset as usize, len as usize) {
            Ok(data) => Some(data),
            Err(e) => return e,
        }
    } else {
        None
    };

    let Some(aligned_len) = len.checked_add(4095).map(|v| v & !4095) else {
        return ENOMEM;
    };

    let mut guard = RUNTIME.lock();
    let Some(rt) = guard.as_mut() else {
        return ENOMEM;
    };

    let base = if (flags & MAP_FIXED) != 0 {
        if (addr & 4095) != 0 || addr < USER_ADDR_MIN {
            return EINVAL;
        }
        let Some(end) = addr.checked_add(aligned_len) else {
            return ENOMEM;
        };
        if end > USER_ADDR_MAX {
            return ENOMEM;
        }
        addr
    } else {
        let candidate = if addr >= GUEST_MMAP_BASE
            && (addr & 4095) == 0
            && addr.checked_add(aligned_len).is_some_and(|e| e <= GUEST_MMAP_LIMIT)
            && addr >= rt.mmap_next
        {
            addr
        } else {
            rt.mmap_next
        };
        let Some(end) = candidate.checked_add(aligned_len) else {
            return ENOMEM;
        };
        if end > GUEST_MMAP_LIMIT {
            return ENOMEM;
        }
        rt.mmap_next = end;
        candidate
    };

    let start_page = Page::<Size4KiB>::containing_address(VirtAddr::new(base));
    let end_page = Page::<Size4KiB>::containing_address(VirtAddr::new(base + aligned_len - 1));
    let mut leaf_flags = flags_from_prot(prot);
    if (flags & MAP_SHARED) != 0 {
        leaf_flags |= crate::memory::SHARED_FLAG;
    }
    let parent_flags =
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;

    let mut mapper = rt.active_mapper();
    for (page_idx, page) in Page::range_inclusive(start_page, end_page).enumerate() {
        let frame_phys = match mapper.translate(page.start_address()) {
            TranslateResult::NotMapped => {
                let next_total = rt.guest_mapped_bytes.saturating_add(4096);
                if next_total > rt.ram_limit_bytes {
                    serial_println!(
                        "[ranel] SANDBOX KILLED: Out of Memory (mmap requested {} KiB, limit {} KiB)",
                        next_total / 1024,
                        rt.ram_limit_bytes / 1024
                    );
                    drop(guard);
                    crate::audit::emit_and_exit(
                        "out_of_memory",
                        137,
                        None,
                        QemuExitCode::OutOfMemory,
                    );
                }
                let Some(frame) = rt.frame_allocator.allocate_frame() else {
                    serial_println!(
                        "[ranel] SANDBOX KILLED: Out of Memory (host physical frames exhausted)"
                    );
                    drop(guard);
                    crate::audit::emit_and_exit(
                        "out_of_memory",
                        137,
                        None,
                        QemuExitCode::OutOfMemory,
                    );
                };
                let frame_virt = rt.phys_mem_offset + frame.start_address().as_u64();
                unsafe {
                    core::ptr::write_bytes(frame_virt.as_mut_ptr::<u8>(), 0, 4096);
                    if mapper
                        .map_to_with_table_flags(
                            page,
                            frame,
                            leaf_flags,
                            parent_flags,
                            &mut rt.frame_allocator,
                        )
                        .is_err()
                    {
                        return ENOMEM;
                    }
                }
                x86_64::instructions::tlb::flush(page.start_address());
                rt.guest_mapped_bytes = next_total;
                rt.peak_mapped_bytes = rt.peak_mapped_bytes.max(next_total);
                frame.start_address().as_u64()
            }
            TranslateResult::Mapped {
                frame: MappedFrame::Size4KiB(existing_frame),
                ..
            } => {
                let frame_virt = rt.phys_mem_offset + existing_frame.start_address().as_u64();
                unsafe {
                    core::ptr::write_bytes(frame_virt.as_mut_ptr::<u8>(), 0, 4096);
                    let _ = mapper.update_flags(page, leaf_flags);
                }
                x86_64::instructions::tlb::flush(page.start_address());
                existing_frame.start_address().as_u64()
            }
            _ => return ENOMEM,
        };

        if let Some(ref data) = file_data {
            let file_off = page_idx * 4096;
            if file_off < data.len() {
                let copy_len = (data.len() - file_off).min(4096);
                let dst = (rt.phys_mem_offset + frame_phys).as_mut_ptr::<u8>();
                unsafe {
                    core::ptr::copy_nonoverlapping(data[file_off..file_off + copy_len].as_ptr(), dst, copy_len);
                }
            }
        }
    }

    base as i64
}

pub fn sys_munmap(addr: u64, len: u64) -> i64 {
    if len == 0 || (addr & 4095) != 0 || addr < USER_ADDR_MIN {
        return EINVAL;
    }
    let Some(aligned_len) = len.checked_add(4095).map(|v| v & !4095) else {
        return EINVAL;
    };
    let Some(end) = addr.checked_add(aligned_len) else {
        return EINVAL;
    };
    if end > USER_ADDR_MAX {
        return EINVAL;
    }

    let mut guard = RUNTIME.lock();
    let Some(rt) = guard.as_mut() else {
        return EINVAL;
    };

    let mut mapper = rt.active_mapper();
    let start_page = Page::<Size4KiB>::containing_address(VirtAddr::new(addr));
    let end_page = Page::<Size4KiB>::containing_address(VirtAddr::new(end - 1));
    for page in Page::range_inclusive(start_page, end_page) {
        if let Ok((_frame, flush)) = mapper.unmap(page) {
            flush.flush();
            rt.guest_mapped_bytes = rt.guest_mapped_bytes.saturating_sub(4096);
        }
    }
    0
}

pub fn sys_mprotect(addr: u64, len: u64, prot: u64) -> i64 {
    if len == 0 || (addr & 4095) != 0 || addr < USER_ADDR_MIN {
        return EINVAL;
    }
    if let Err(e) = check_prot_policy(prot) {
        return e;
    }
    let Some(aligned_len) = len.checked_add(4095).map(|v| v & !4095) else {
        return EINVAL;
    };
    let Some(end) = addr.checked_add(aligned_len) else {
        return EINVAL;
    };
    if end > USER_ADDR_MAX {
        return EINVAL;
    }

    let mut guard = RUNTIME.lock();
    let Some(rt) = guard.as_mut() else {
        return EINVAL;
    };

    let mut mapper = rt.active_mapper();
    let flags = flags_from_prot(prot);
    let start_page = Page::<Size4KiB>::containing_address(VirtAddr::new(addr));
    let end_page = Page::<Size4KiB>::containing_address(VirtAddr::new(end - 1));
    for page in Page::range_inclusive(start_page, end_page) {
        if let TranslateResult::Mapped { .. } = mapper.translate(page.start_address()) {
            unsafe {
                if let Ok(flush) = mapper.update_flags(page, flags) {
                    flush.flush();
                }
            }
        }
    }
    0
}

pub fn map_shm_segment(shm_id: u64, addr: u64, len: u64, prot: u64, fixed: bool) -> i64 {
    if let Err(e) = check_prot_policy(prot) {
        return e;
    }
    let aligned_len = ((len.max(4096)) + 4095) & !4095;
    let page_count = (aligned_len / 4096) as usize;
    let mut guard = RUNTIME.lock();
    let Some(rt) = guard.as_mut() else {
        return ENOMEM;
    };
    let phys_mem_offset = rt.phys_mem_offset;
    let frames = {
        let fa = &mut rt.frame_allocator;
        crate::ipc::shm_get_or_init_frames(shm_id, page_count, |init_slice| {
            let frame = fa.allocate_frame()?;
            let phys = frame.start_address().as_u64();
            let dst = (phys_mem_offset + phys).as_mut_ptr::<u8>();
            unsafe {
                core::ptr::write_bytes(dst, 0, 4096);
                if let Some(s) = init_slice {
                    core::ptr::copy_nonoverlapping(s.as_ptr(), dst, s.len().min(4096));
                }
            }
            Some(phys)
        })
    };
    let Some(frames) = frames else {
        return ENOMEM;
    };

    let base = if fixed && addr >= USER_ADDR_MIN && (addr & 4095) == 0 {
        addr
    } else {
        let candidate = rt.mmap_next;
        let end = candidate.saturating_add(aligned_len);
        if end > GUEST_MMAP_LIMIT {
            return ENOMEM;
        }
        rt.mmap_next = end;
        candidate
    };

    let leaf_flags = flags_from_prot(prot) | crate::memory::SHARED_FLAG;
    let parent_flags =
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;
    let mut mapper = rt.active_mapper();
    for (idx, phys) in frames.iter().enumerate() {
        let page_vaddr = VirtAddr::new(base + (idx as u64) * 4096);
        let page = Page::<Size4KiB>::containing_address(page_vaddr);
        let frame = PhysFrame::containing_address(PhysAddr::new(*phys));
        unsafe {
            if mapper
                .map_to_with_table_flags(
                    page,
                    frame,
                    leaf_flags,
                    parent_flags,
                    &mut rt.frame_allocator,
                )
                .is_err()
            {
                return ENOMEM;
            }
        }
        x86_64::instructions::tlb::flush(page_vaddr);
    }
    crate::ipc::record_shm_attach(base, shm_id);
    base as i64
}

pub fn try_handle_cow_fault(fault_addr: u64) -> bool {
    let mut guard = RUNTIME.lock();
    let Some(rt) = guard.as_mut() else {
        return false;
    };
    crate::memory::handle_cow_page_fault(fault_addr, &mut rt.frame_allocator, rt.phys_mem_offset)
}

pub fn clone_current_address_space() -> Result<u64, &'static str> {
    let mut guard = RUNTIME.lock();
    let rt = guard.as_mut().ok_or("sandbox runtime not initialized")?;
    let src_cr3 = crate::sched::current_cr3();
    crate::memory::clone_user_address_space(src_cr3, &mut rt.frame_allocator, rt.phys_mem_offset)
}

pub fn exec_in_new_address_space(
    elf_bytes: &[u8],
    argv: &[String],
    envp: &[String],
) -> Result<(u64, u64, u64), &'static str> {
    let mut guard = RUNTIME.lock();
    let rt = guard.as_mut().ok_or("sandbox runtime not initialized")?;
    let src_cr3 = crate::sched::current_cr3();
    let new_cr3 = crate::memory::new_empty_user_address_space(
        src_cr3,
        &mut rt.frame_allocator,
        rt.phys_mem_offset,
    )?;
    crate::sched::set_current_cr3(new_cr3);
    let mut mapper = rt.active_mapper();
    let loaded = crate::elf::load_elf(
        elf_bytes,
        &mut mapper,
        &mut rt.frame_allocator,
        rt.phys_mem_offset,
        rt.ram_limit_bytes,
    )?;
    let user_rsp = crate::usermode::prepare_user_stack(
        &mut mapper,
        &mut rt.frame_allocator,
        rt.phys_mem_offset,
        &loaded,
        argv,
        envp,
        DETERMINISTIC.load(Ordering::Relaxed),
    )?;
    let aligned_end = (loaded.max_vaddr.saturating_add(4095)) & !4095;
    rt.brk_base = if aligned_end >= GUEST_BRK_MAX_LIMIT {
        GUEST_BRK_MIN_BASE
    } else {
        GUEST_BRK_MIN_BASE.max(aligned_end)
    };
    rt.brk_current = rt.brk_base;
    rt.brk_mapped_end = rt.brk_base;
    Ok((new_cr3, loaded.entry_point, user_rsp))
}

pub fn load_dll_into_runtime(
    dll_name: &str,
    bytes: &[u8],
    is_32bit: bool,
) -> Result<(u64, u64), &'static str> {
    let mut guard = RUNTIME.lock();
    let rt = guard.as_mut().ok_or("sandbox runtime not initialized")?;
    let remaining = rt.ram_limit_bytes.saturating_sub(rt.guest_mapped_bytes);
    let mut mapper = rt.active_mapper();
    let (base, entry, pages) = crate::pe::load_dll_runtime(
        dll_name,
        bytes,
        is_32bit,
        &mut mapper,
        &mut rt.frame_allocator,
        rt.phys_mem_offset,
        remaining,
    )?;
    let added = (pages as u64).saturating_mul(4096);
    rt.guest_mapped_bytes = rt.guest_mapped_bytes.saturating_add(added);
    if rt.guest_mapped_bytes > rt.peak_mapped_bytes {
        rt.peak_mapped_bytes = rt.guest_mapped_bytes;
    }
    Ok((base, entry))
}
