use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;
use x86_64::structures::paging::mapper::{MappedFrame, TranslateResult};
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTableFlags, Size4KiB, Translate,
};
use x86_64::VirtAddr;

use crate::qemu::{exit_qemu, QemuExitCode};
use crate::serial_println;
use crate::syscall::{USER_ADDR_MAX, USER_ADDR_MIN};
use crate::usercopy::read_user_val;
use crate::win32::{resolve_or_stub, shim_addr_for_id};

pub const PE_DEFAULT_BASE: u64 = 0x0000_0000_0040_0000;
pub const WIN32_TLS_DATA_BASE: u64 = 0x0000_0000_0803_0000;
pub const PE_DLL_BASE_START: u64 = 0x0000_0000_1800_0000;
pub const PE_DLL_BASE_LIMIT: u64 = 0x0000_0000_1FF0_0000;

const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const PE32_MAGIC: u16 = 0x010B;
const PE32_PLUS_MAGIC: u16 = 0x020B;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
const IMAGE_REL_BASED_HIGHLOW: u16 = 3;
const IMAGE_REL_BASED_DIR64: u16 = 10;

pub struct LoadedPe {
    pub entry_point: u64,
    pub load_base: u64,
    pub pages_mapped: usize,
    pub max_vaddr: u64,
    pub imports_resolved: usize,
    pub tls_block_addr: u64,
    pub is_32bit: bool,
    pub has_boot_callbacks: bool,
}

#[derive(Clone)]
pub struct LoadedModule {
    pub name: String,
    pub base: u64,
    pub size: u64,
    pub entry_point: u64,
    pub is_32bit: bool,
    pub exports_by_name: BTreeMap<String, u64>,
    pub exports_by_ordinal: BTreeMap<u16, u64>,
    pub pdata_rva: u64,
    pub pdata_size: u64,
}

#[derive(Clone, Copy)]
pub struct BootCallback {
    pub target: u64,
    pub hmod: u64,
    pub reason: u32,
}

static LOADED_MODULES: Mutex<Vec<LoadedModule>> = Mutex::new(Vec::new());
static DYNAMIC_PDATA: Mutex<Vec<(u64, u32, u64)>> = Mutex::new(Vec::new());
static PENDING_BOOT_CALLBACKS: Mutex<Vec<BootCallback>> = Mutex::new(Vec::new());
static NEXT_DLL_BASE: AtomicU64 = AtomicU64::new(PE_DLL_BASE_START);

pub fn reset_modules() {
    LOADED_MODULES.lock().clear();
    DYNAMIC_PDATA.lock().clear();
    PENDING_BOOT_CALLBACKS.lock().clear();
    NEXT_DLL_BASE.store(PE_DLL_BASE_START, Ordering::Relaxed);
}

pub fn detect_pe_bitness(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = read_u32(bytes, 60).ok()? as usize;
    if bytes.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
        return None;
    }
    let machine = read_u16(bytes, e_lfanew + 4).ok()?;
    match machine {
        IMAGE_FILE_MACHINE_I386 => Some(true),
        IMAGE_FILE_MACHINE_AMD64 => Some(false),
        _ => None,
    }
}

fn normalize_dll_basename(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let base = replaced.rsplit('/').next().unwrap_or(&replaced);
    base.to_ascii_lowercase()
}

pub fn find_dll_in_vfs(dll_name: &str) -> Option<(String, Vec<u8>)> {
    let normalized = dll_name.trim().replace('\\', "/");
    let stripped = normalized
        .strip_prefix("C:")
        .or_else(|| normalized.strip_prefix("c:"))
        .unwrap_or(&normalized);
    let base = stripped.rsplit('/').next().unwrap_or(stripped);
    if base.is_empty() {
        return None;
    }

    let mut candidates = Vec::new();
    if stripped.contains('/') {
        let p = if stripped.starts_with('/') {
            String::from(stripped)
        } else {
            format!("/{}", stripped)
        };
        candidates.push(p);
    }
    candidates.push(format!("/{}", base));
    candidates.push(format!("/Windows/System32/{}", base));
    candidates.push(format!("/Windows/{}", base));
    if !base.to_ascii_lowercase().ends_with(".dll") {
        let with_ext = format!("{}.dll", base);
        candidates.push(format!("/{}", with_ext));
        candidates.push(format!("/Windows/System32/{}", with_ext));
        candidates.push(format!("/Windows/{}", with_ext));
    }

    crate::vfs::read_file_bytes_ci(&candidates)
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, &'static str> {
    let s = bytes
        .get(offset..offset + 2)
        .ok_or("PE truncated reading u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, &'static str> {
    let s = bytes
        .get(offset..offset + 4)
        .ok_or("PE truncated reading u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, &'static str> {
    let s = bytes
        .get(offset..offset + 8)
        .ok_or("PE truncated reading u64")?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn guest_ptr(
    mapper: &OffsetPageTable<'static>,
    phys_mem_offset: VirtAddr,
    vaddr: u64,
) -> Result<*mut u8, &'static str> {
    let phys = mapper
        .translate_addr(VirtAddr::new(vaddr))
        .ok_or("PE RVA not mapped")?;
    Ok((phys_mem_offset + phys.as_u64()).as_mut_ptr::<u8>())
}

fn read_guest_u16(
    mapper: &OffsetPageTable<'static>,
    phys_mem_offset: VirtAddr,
    vaddr: u64,
) -> Result<u16, &'static str> {
    let mut b = [0u8; 2];
    for (i, slot) in b.iter_mut().enumerate() {
        let p = guest_ptr(mapper, phys_mem_offset, vaddr + i as u64)?;
        *slot = unsafe { *p };
    }
    Ok(u16::from_le_bytes(b))
}

fn read_guest_u32(
    mapper: &OffsetPageTable<'static>,
    phys_mem_offset: VirtAddr,
    vaddr: u64,
) -> Result<u32, &'static str> {
    let mut b = [0u8; 4];
    for (i, slot) in b.iter_mut().enumerate() {
        let p = guest_ptr(mapper, phys_mem_offset, vaddr + i as u64)?;
        *slot = unsafe { *p };
    }
    Ok(u32::from_le_bytes(b))
}

fn write_guest_u32(
    mapper: &OffsetPageTable<'static>,
    phys_mem_offset: VirtAddr,
    vaddr: u64,
    val: u32,
) -> Result<(), &'static str> {
    let b = val.to_le_bytes();
    for (i, &byte) in b.iter().enumerate() {
        let p = guest_ptr(mapper, phys_mem_offset, vaddr + i as u64)?;
        unsafe { *p = byte };
    }
    Ok(())
}

fn read_guest_u64(
    mapper: &OffsetPageTable<'static>,
    phys_mem_offset: VirtAddr,
    vaddr: u64,
) -> Result<u64, &'static str> {
    let mut b = [0u8; 8];
    for (i, slot) in b.iter_mut().enumerate() {
        let p = guest_ptr(mapper, phys_mem_offset, vaddr + i as u64)?;
        *slot = unsafe { *p };
    }
    Ok(u64::from_le_bytes(b))
}

fn write_guest_u64(
    mapper: &OffsetPageTable<'static>,
    phys_mem_offset: VirtAddr,
    vaddr: u64,
    val: u64,
) -> Result<(), &'static str> {
    let b = val.to_le_bytes();
    for (i, &byte) in b.iter().enumerate() {
        let p = guest_ptr(mapper, phys_mem_offset, vaddr + i as u64)?;
        unsafe { *p = byte };
    }
    Ok(())
}

fn read_guest_cstr(
    mapper: &OffsetPageTable<'static>,
    phys_mem_offset: VirtAddr,
    vaddr: u64,
    max_len: usize,
) -> Result<String, &'static str> {
    let mut out = String::new();
    for i in 0..max_len {
        let p = guest_ptr(mapper, phys_mem_offset, vaddr + i as u64)?;
        let ch = unsafe { *p };
        if ch == 0 {
            return Ok(out);
        }
        out.push(ch as char);
    }
    Err("PE string too long")
}

fn map_and_copy_range(
    bytes: &[u8],
    file_off: usize,
    file_len: usize,
    seg_vaddr: u64,
    seg_end: u64,
    leaf_flags: PageTableFlags,
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
    ram_limit_bytes: u64,
    pages_mapped: &mut usize,
) -> Result<(), &'static str> {
    let parent_flags =
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;
    let start_page = Page::<Size4KiB>::containing_address(VirtAddr::new(seg_vaddr));
    let end_page = Page::<Size4KiB>::containing_address(VirtAddr::new(seg_end - 1));
    let seg_file_end = seg_vaddr + (file_len as u64);

    for page in Page::range_inclusive(start_page, end_page) {
        let page_start = page.start_address().as_u64();
        let frame = match mapper.translate(page.start_address()) {
            TranslateResult::NotMapped => {
                let next_bytes = ((*pages_mapped as u64) + 1).saturating_mul(4096);
                if next_bytes > ram_limit_bytes {
                    serial_println!(
                        "[ranel] SANDBOX KILLED: Out of Memory during PE load (limit {} KiB)",
                        ram_limit_bytes / 1024
                    );
                    exit_qemu(QemuExitCode::OutOfMemory);
                }
                let frame = frame_allocator
                    .allocate_frame()
                    .ok_or("out of physical frames")?;
                let frame_virt = phys_mem_offset + frame.start_address().as_u64();
                unsafe {
                    core::ptr::write_bytes(frame_virt.as_mut_ptr::<u8>(), 0, 4096);
                    mapper
                        .map_to_with_table_flags(
                            page,
                            frame,
                            leaf_flags,
                            parent_flags,
                            frame_allocator,
                        )
                        .map_err(|_| "failed to map PE page")?
                        .flush();
                }
                *pages_mapped += 1;
                frame
            }
            TranslateResult::Mapped {
                frame: MappedFrame::Size4KiB(existing_frame),
                flags: existing_flags,
                ..
            } => {
                let allow_exec = !existing_flags.contains(PageTableFlags::NO_EXECUTE)
                    || !leaf_flags.contains(PageTableFlags::NO_EXECUTE);
                let mut merged = (existing_flags | leaf_flags)
                    & (PageTableFlags::PRESENT
                        | PageTableFlags::WRITABLE
                        | PageTableFlags::USER_ACCESSIBLE);
                if !allow_exec {
                    merged |= PageTableFlags::NO_EXECUTE;
                }
                if merged != existing_flags {
                    unsafe {
                        mapper
                            .update_flags(page, merged)
                            .map_err(|_| "failed to update PE page flags")?
                            .flush();
                    }
                }
                existing_frame
            }
            _ => return Err("unexpected huge or invalid page in PE region"),
        };

        let page_end = page_start + 4096;
        let copy_start = seg_vaddr.max(page_start);
        let copy_end = seg_file_end.min(page_end);
        if copy_start < copy_end {
            let copy_len = (copy_end - copy_start) as usize;
            let src_off = file_off + (copy_start - seg_vaddr) as usize;
            let page_off = (copy_start - page_start) as usize;
            let dst = (phys_mem_offset + frame.start_address().as_u64() + page_off as u64)
                .as_mut_ptr::<u8>();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes[src_off..src_off + copy_len].as_ptr(),
                    dst,
                    copy_len,
                );
            }
        }
    }
    Ok(())
}

fn parse_exports(
    mapper: &OffsetPageTable<'static>,
    phys_mem_offset: VirtAddr,
    load_base: u64,
    export_rva: u64,
    export_size: u64,
) -> (BTreeMap<String, u64>, BTreeMap<u16, u64>) {
    let mut by_name = BTreeMap::new();
    let mut by_ord = BTreeMap::new();
    if export_rva == 0 || export_size < 40 {
        return (by_name, by_ord);
    }

    let dir = load_base + export_rva;
    let Ok(ord_base) = read_guest_u32(mapper, phys_mem_offset, dir + 16) else {
        return (by_name, by_ord);
    };
    let Ok(num_funcs) = read_guest_u32(mapper, phys_mem_offset, dir + 20) else {
        return (by_name, by_ord);
    };
    let Ok(num_names) = read_guest_u32(mapper, phys_mem_offset, dir + 24) else {
        return (by_name, by_ord);
    };
    let Ok(funcs_rva) = read_guest_u32(mapper, phys_mem_offset, dir + 28) else {
        return (by_name, by_ord);
    };
    let Ok(names_rva) = read_guest_u32(mapper, phys_mem_offset, dir + 32) else {
        return (by_name, by_ord);
    };
    let Ok(ords_rva) = read_guest_u32(mapper, phys_mem_offset, dir + 36) else {
        return (by_name, by_ord);
    };

    let resolve_func_rva = |func_rva: u64| -> Option<u64> {
        if func_rva == 0 {
            return None;
        }
        if func_rva >= export_rva && func_rva < export_rva + export_size {
            let fwd = read_guest_cstr(mapper, phys_mem_offset, load_base + func_rva, 256).ok()?;
            if let Some((dll_part, sym_part)) = fwd.split_once('.') {
                let dll_full = if dll_part.to_ascii_lowercase().ends_with(".dll") {
                    String::from(dll_part)
                } else {
                    format!("{}.dll", dll_part)
                };
                if let Some(hmod) = find_module_by_name(&dll_full) {
                    if let Some(va) = lookup_module_export(hmod, Some(sym_part), None) {
                        return Some(va);
                    }
                }
                let id = resolve_or_stub(&dll_full, sym_part);
                return Some(shim_addr_for_id(id));
            }
            None
        } else {
            Some(load_base + func_rva)
        }
    };

    let func_cap = (num_funcs as usize).min(4096);
    for i in 0..func_cap {
        let Ok(func_rva) = read_guest_u32(
            mapper,
            phys_mem_offset,
            load_base + funcs_rva as u64 + (i as u64) * 4,
        ) else {
            break;
        };
        if let Some(va) = resolve_func_rva(func_rva as u64) {
            let ord = (ord_base as u32 + i as u32) as u16;
            by_ord.insert(ord, va);
        }
    }

    let name_cap = (num_names as usize).min(4096);
    for i in 0..name_cap {
        let Ok(name_rva) = read_guest_u32(
            mapper,
            phys_mem_offset,
            load_base + names_rva as u64 + (i as u64) * 4,
        ) else {
            break;
        };
        let Ok(ord_idx) = read_guest_u16(
            mapper,
            phys_mem_offset,
            load_base + ords_rva as u64 + (i as u64) * 2,
        ) else {
            break;
        };
        let Ok(sym_name) =
            read_guest_cstr(mapper, phys_mem_offset, load_base + name_rva as u64, 256)
        else {
            continue;
        };
        if let Some(&va) = by_ord.get(&(ord_base as u16 + ord_idx)) {
            by_name.insert(sym_name, va);
        } else if (ord_idx as u32) < num_funcs {
            if let Ok(func_rva) = read_guest_u32(
                mapper,
                phys_mem_offset,
                load_base + funcs_rva as u64 + (ord_idx as u64) * 4,
            ) {
                if let Some(va) = resolve_func_rva(func_rva as u64) {
                    by_name.insert(sym_name, va);
                }
            }
        }
    }

    (by_name, by_ord)
}

fn find_loaded_module(dll_name: &str, is_32bit: bool) -> Option<LoadedModule> {
    let target = normalize_dll_basename(dll_name);
    let target_no_ext = target.strip_suffix(".dll").unwrap_or(&target);
    let mods = LOADED_MODULES.lock();
    mods.iter()
        .find(|m| {
            m.is_32bit == is_32bit
                && (m.name == target || m.name.strip_suffix(".dll").unwrap_or(&m.name) == target_no_ext)
        })
        .cloned()
}

pub fn find_module_by_name(name: &str) -> Option<u64> {
    let target = normalize_dll_basename(name);
    let target_no_ext = target.strip_suffix(".dll").unwrap_or(&target);
    let mods = LOADED_MODULES.lock();
    mods.iter()
        .find(|m| m.name == target || m.name.strip_suffix(".dll").unwrap_or(&m.name) == target_no_ext)
        .map(|m| m.base)
}

pub fn lookup_module_export(
    hmod: u64,
    name: Option<&str>,
    ordinal: Option<u16>,
) -> Option<u64> {
    let mods = LOADED_MODULES.lock();
    let m = mods.iter().find(|m| m.base == hmod)?;
    if let Some(n) = name {
        if let Some(&va) = m.exports_by_name.get(n) {
            return Some(va);
        }
    }
    if let Some(ord) = ordinal {
        if let Some(&va) = m.exports_by_ordinal.get(&ord) {
            return Some(va);
        }
    }
    None
}

pub fn pop_next_boot_callback() -> Option<BootCallback> {
    let mut queue = PENDING_BOOT_CALLBACKS.lock();
    if queue.is_empty() {
        None
    } else {
        Some(queue.remove(0))
    }
}

pub fn has_pending_boot_callbacks() -> bool {
    !PENDING_BOOT_CALLBACKS.lock().is_empty()
}

pub fn add_dynamic_function_table(table_addr: u64, entry_count: u32, base_addr: u64) {
    DYNAMIC_PDATA
        .lock()
        .push((table_addr, entry_count, base_addr));
}

pub fn lookup_pdata_entry(control_pc: u64) -> Option<(u64, u64)> {
    let mods = LOADED_MODULES.lock().clone();
    for m in &mods {
        if m.is_32bit || m.pdata_rva == 0 || m.pdata_size < 12 {
            continue;
        }
        if control_pc < m.base || control_pc >= m.base.saturating_add(m.size) {
            continue;
        }
        let rva = (control_pc - m.base) as u32;
        let count = (m.pdata_size / 12).min(4096);
        let pdata_base = m.base + m.pdata_rva;
        for idx in 0..count {
            let entry_va = pdata_base + idx * 12;
            let Ok(rf) = read_user_val::<[u32; 3]>(entry_va) else {
                break;
            };
            if rva >= rf[0] && rva < rf[1] {
                return Some((m.base, entry_va));
            }
        }
    }

    let dyn_tables = DYNAMIC_PDATA.lock().clone();
    for (table_addr, entry_count, base_addr) in dyn_tables {
        if control_pc < base_addr {
            continue;
        }
        let rva = (control_pc - base_addr) as u32;
        let count = (entry_count as u64).min(4096);
        for idx in 0..count {
            let entry_va = table_addr + idx * 12;
            let Ok(rf) = read_user_val::<[u32; 3]>(entry_va) else {
                break;
            };
            if rva >= rf[0] && rva < rf[1] {
                return Some((base_addr, entry_va));
            }
        }
    }
    None
}

fn load_pe_image(
    bytes: &[u8],
    module_name: &str,
    is_dll: bool,
    is_runtime_load: bool,
    expected_32bit: Option<bool>,
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
    ram_limit_bytes: u64,
    pages_mapped: &mut usize,
) -> Result<LoadedPe, &'static str> {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return Err("invalid PE DOS header");
    }
    let e_lfanew = read_u32(bytes, 60)? as usize;
    if bytes.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
        return Err("invalid PE signature");
    }

    let coff_off = e_lfanew + 4;
    let machine = read_u16(bytes, coff_off)?;
    let is_32bit = match machine {
        IMAGE_FILE_MACHINE_I386 => true,
        IMAGE_FILE_MACHINE_AMD64 => false,
        _ => return Err("unsupported PE machine architecture"),
    };
    if let Some(exp) = expected_32bit {
        if exp != is_32bit {
            return Err("PE DLL architecture mismatch");
        }
    }

    let num_sections = read_u16(bytes, coff_off + 2)? as usize;
    let size_opt_hdr = read_u16(bytes, coff_off + 16)? as usize;
    let opt_off = coff_off + 20;

    let opt_magic = read_u16(bytes, opt_off)?;
    if is_32bit {
        if size_opt_hdr < 96 || opt_magic != PE32_MAGIC {
            return Err("invalid PE32 optional header");
        }
    } else if size_opt_hdr < 112 || opt_magic != PE32_PLUS_MAGIC {
        return Err("invalid PE32+ optional header");
    }

    let entry_rva = read_u32(bytes, opt_off + 16)? as u64;
    let preferred_base = if is_32bit {
        read_u32(bytes, opt_off + 28)? as u64
    } else {
        read_u64(bytes, opt_off + 24)?
    };
    let size_of_image = read_u32(bytes, opt_off + 56)? as u64;
    let size_of_headers = read_u32(bytes, opt_off + 60)? as usize;
    let (num_rva_sizes, data_dir_off) = if is_32bit {
        (read_u32(bytes, opt_off + 92)? as usize, opt_off + 96)
    } else {
        (read_u32(bytes, opt_off + 108)? as usize, opt_off + 112)
    };

    let read_dir = |idx: usize| -> Result<(u64, u64), &'static str> {
        if num_rva_sizes > idx {
            Ok((
                read_u32(bytes, data_dir_off + idx * 8)? as u64,
                read_u32(bytes, data_dir_off + idx * 8 + 4)? as u64,
            ))
        } else {
            Ok((0, 0))
        }
    };

    let (export_rva, export_size) = read_dir(0)?;
    let (import_rva, import_size) = read_dir(1)?;
    let (pdata_rva, pdata_size) = read_dir(3)?;
    let (reloc_rva, reloc_size) = read_dir(5)?;
    let (tls_rva, tls_size) = read_dir(9)?;

    let load_base = if is_dll {
        let aligned_size = (size_of_image.max(4096) + 0xFFFF) & !0xFFFF;
        let base = NEXT_DLL_BASE.fetch_add(aligned_size, Ordering::Relaxed);
        if base.saturating_add(size_of_image) > PE_DLL_BASE_LIMIT {
            return Err("PE DLL address space exhausted");
        }
        base
    } else if reloc_rva != 0 && reloc_size != 0 {
        PE_DEFAULT_BASE
    } else {
        preferred_base
    };

    let image_end = load_base
        .checked_add(size_of_image)
        .ok_or("PE image end overflow")?;
    let addr_limit = if is_32bit {
        0x0000_0000_8000_0000
    } else {
        USER_ADDR_MAX
    };
    if load_base < USER_ADDR_MIN || image_end > addr_limit {
        return Err("PE image outside user address space");
    }

    let header_copy = size_of_headers.min(bytes.len());
    if header_copy > 0 {
        let ro_flags =
            PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::NO_EXECUTE;
        map_and_copy_range(
            bytes,
            0,
            header_copy,
            load_base,
            load_base + header_copy as u64,
            ro_flags,
            mapper,
            frame_allocator,
            phys_mem_offset,
            ram_limit_bytes,
            pages_mapped,
        )?;
    }

    let sec_table_off = opt_off + size_opt_hdr;
    let mut max_vaddr = load_base + header_copy as u64;

    for i in 0..num_sections {
        let sec_off = sec_table_off + i * 40;
        let virtual_size = read_u32(bytes, sec_off + 8)? as u64;
        let virtual_addr = read_u32(bytes, sec_off + 12)? as u64;
        let size_raw_data = read_u32(bytes, sec_off + 16)? as usize;
        let ptr_raw_data = read_u32(bytes, sec_off + 20)? as usize;
        let characteristics = read_u32(bytes, sec_off + 36)?;

        let mem_size = virtual_size.max(size_raw_data as u64);
        if mem_size == 0 {
            continue;
        }
        let file_end = ptr_raw_data
            .checked_add(size_raw_data)
            .ok_or("PE section file overflow")?;
        if file_end > bytes.len() {
            return Err("PE section data out of bounds");
        }

        let seg_vaddr = load_base
            .checked_add(virtual_addr)
            .ok_or("PE section vaddr overflow")?;
        let seg_end = seg_vaddr
            .checked_add(mem_size)
            .ok_or("PE section end overflow")?;
        if seg_vaddr < USER_ADDR_MIN || seg_end > addr_limit {
            return Err("PE section outside user address space");
        }
        max_vaddr = max_vaddr.max(seg_end);

        let mut leaf_flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
        if (characteristics & IMAGE_SCN_MEM_WRITE) != 0 {
            leaf_flags |= PageTableFlags::WRITABLE;
        }
        if (characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 {
            leaf_flags |= PageTableFlags::NO_EXECUTE;
        }

        map_and_copy_range(
            bytes,
            ptr_raw_data,
            size_raw_data,
            seg_vaddr,
            seg_end,
            leaf_flags,
            mapper,
            frame_allocator,
            phys_mem_offset,
            ram_limit_bytes,
            pages_mapped,
        )?;
    }

    // Apply base relocations if relocated
    if load_base != preferred_base && reloc_rva != 0 && reloc_size != 0 {
        let delta = load_base.wrapping_sub(preferred_base);
        let mut cursor = 0u64;
        while cursor + 8 <= reloc_size {
            let block_addr = load_base + reloc_rva + cursor;
            let block_rva = read_guest_u32(mapper, phys_mem_offset, block_addr)? as u64;
            let block_size = read_guest_u32(mapper, phys_mem_offset, block_addr + 4)? as u64;
            if block_size < 8 || cursor + block_size > reloc_size {
                break;
            }
            let entry_count = (block_size - 8) / 2;
            for j in 0..entry_count {
                let entry_addr = block_addr + 8 + j * 2;
                let entry = read_guest_u16(mapper, phys_mem_offset, entry_addr)?;
                let rel_type = entry >> 12;
                let offset = (entry & 0x0FFF) as u64;
                if rel_type == IMAGE_REL_BASED_ABSOLUTE {
                    continue;
                }
                let target = load_base + block_rva + offset;
                if rel_type == IMAGE_REL_BASED_DIR64 {
                    let old_val = read_guest_u64(mapper, phys_mem_offset, target)?;
                    write_guest_u64(mapper, phys_mem_offset, target, old_val.wrapping_add(delta))?;
                } else if rel_type == IMAGE_REL_BASED_HIGHLOW {
                    let old_val = read_guest_u32(mapper, phys_mem_offset, target)?;
                    write_guest_u32(
                        mapper,
                        phys_mem_offset,
                        target,
                        old_val.wrapping_add(delta as u32),
                    )?;
                }
            }
            cursor += block_size;
        }
    }

    let entry_point = if entry_rva != 0 {
        let ep = load_base
            .checked_add(entry_rva)
            .ok_or("PE entry point overflow")?;
        if !(USER_ADDR_MIN..addr_limit).contains(&ep) {
            return Err("PE entry point outside user address space");
        }
        ep
    } else {
        0
    };

    let (exports_by_name, exports_by_ordinal) =
        parse_exports(mapper, phys_mem_offset, load_base, export_rva, export_size);

    LOADED_MODULES.lock().push(LoadedModule {
        name: normalize_dll_basename(module_name),
        base: load_base,
        size: size_of_image,
        entry_point,
        is_32bit,
        exports_by_name,
        exports_by_ordinal,
        pdata_rva: if is_32bit { 0 } else { pdata_rva },
        pdata_size: if is_32bit { 0 } else { pdata_size },
    });

    // Resolve Import Address Table (IAT)
    let mut imports_resolved = 0usize;
    if import_rva != 0 && import_size >= 20 {
        let mut desc_off = 0u64;
        while desc_off + 20 <= import_size {
            let desc_addr = load_base + import_rva + desc_off;
            let ilt_rva = read_guest_u32(mapper, phys_mem_offset, desc_addr)? as u64;
            let name_rva = read_guest_u32(mapper, phys_mem_offset, desc_addr + 12)? as u64;
            let iat_rva = read_guest_u32(mapper, phys_mem_offset, desc_addr + 16)? as u64;
            if ilt_rva == 0 && name_rva == 0 && iat_rva == 0 {
                break;
            }

            let dll_name = read_guest_cstr(mapper, phys_mem_offset, load_base + name_rva, 256)?;
            let mut real_mod = find_loaded_module(&dll_name, is_32bit);
            if real_mod.is_none() {
                if let Some((_matched_path, dll_bytes)) = find_dll_in_vfs(&dll_name) {
                    if detect_pe_bitness(&dll_bytes) == Some(is_32bit) {
                        let sub = load_pe_image(
                            &dll_bytes,
                            &dll_name,
                            true,
                            is_runtime_load,
                            Some(is_32bit),
                            mapper,
                            frame_allocator,
                            phys_mem_offset,
                            ram_limit_bytes,
                            pages_mapped,
                        )?;
                        serial_println!(
                            "[ranel] loaded static PE{} DLL '{}' at {:#x} (entry={:#x}, {} imports)",
                            if is_32bit { "32" } else { "32+" },
                            dll_name,
                            sub.load_base,
                            sub.entry_point,
                            sub.imports_resolved
                        );
                        if sub.entry_point != 0 && !is_runtime_load {
                            PENDING_BOOT_CALLBACKS.lock().push(BootCallback {
                                target: sub.entry_point,
                                hmod: sub.load_base,
                                reason: 1,
                            });
                        }
                        real_mod = find_loaded_module(&dll_name, is_32bit);
                    }
                }
            }

            let thunk_rva_base = if ilt_rva != 0 { ilt_rva } else { iat_rva };
            let stride = if is_32bit { 4u64 } else { 8u64 };

            let mut idx = 0u64;
            loop {
                let thunk_addr = load_base + thunk_rva_base + idx * stride;
                let thunk_val = if is_32bit {
                    read_guest_u32(mapper, phys_mem_offset, thunk_addr)? as u64
                } else {
                    read_guest_u64(mapper, phys_mem_offset, thunk_addr)?
                };
                if thunk_val == 0 {
                    break;
                }

                let is_ordinal = if is_32bit {
                    (thunk_val & (1u64 << 31)) != 0
                } else {
                    (thunk_val & (1u64 << 63)) != 0
                };

                let resolved_va = if is_ordinal {
                    let ord = (thunk_val & 0xFFFF) as u16;
                    if let Some(va) = real_mod
                        .as_ref()
                        .and_then(|m| m.exports_by_ordinal.get(&ord).copied())
                    {
                        va
                    } else {
                        let ord_str = format!("#{}", ord);
                        shim_addr_for_id(resolve_or_stub(&dll_name, &ord_str))
                    }
                } else {
                    let func_name = read_guest_cstr(
                        mapper,
                        phys_mem_offset,
                        load_base + (thunk_val & 0x7FFF_FFFF) + 2,
                        256,
                    )?;
                    if let Some(va) = real_mod
                        .as_ref()
                        .and_then(|m| m.exports_by_name.get(&func_name).copied())
                    {
                        va
                    } else {
                        shim_addr_for_id(resolve_or_stub(&dll_name, &func_name))
                    }
                };

                let iat_slot = load_base + iat_rva + idx * stride;
                if is_32bit {
                    write_guest_u32(mapper, phys_mem_offset, iat_slot, resolved_va as u32)?;
                } else {
                    write_guest_u64(mapper, phys_mem_offset, iat_slot, resolved_va)?;
                }
                imports_resolved += 1;
                idx += 1;
            }
            desc_off += 20;
        }
    }

    // Initialize implicit PE TLS block & collect TLS callbacks if present (data directory index 9)
    let mut tls_block_addr = 0u64;
    let min_tls_size = if is_32bit { 24 } else { 36 };
    if !is_dll && tls_rva != 0 && tls_size >= min_tls_size {
        let tls_dir = load_base + tls_rva;
        let (start_raw, end_raw, addr_of_index, addr_of_callbacks, zero_fill) = if is_32bit {
            (
                read_guest_u32(mapper, phys_mem_offset, tls_dir)? as u64,
                read_guest_u32(mapper, phys_mem_offset, tls_dir + 4)? as u64,
                read_guest_u32(mapper, phys_mem_offset, tls_dir + 8)? as u64,
                read_guest_u32(mapper, phys_mem_offset, tls_dir + 12)? as u64,
                read_guest_u32(mapper, phys_mem_offset, tls_dir + 16)? as u64,
            )
        } else {
            (
                read_guest_u64(mapper, phys_mem_offset, tls_dir)?,
                read_guest_u64(mapper, phys_mem_offset, tls_dir + 8)?,
                read_guest_u64(mapper, phys_mem_offset, tls_dir + 16)?,
                read_guest_u64(mapper, phys_mem_offset, tls_dir + 24)?,
                read_guest_u32(mapper, phys_mem_offset, tls_dir + 32)? as u64,
            )
        };

        if (USER_ADDR_MIN..addr_limit).contains(&addr_of_index) {
            for off in 0..4u64 {
                if let Ok(bp) = guest_ptr(mapper, phys_mem_offset, addr_of_index + off) {
                    unsafe { *bp = 0 };
                }
            }
        }

        let raw_len = end_raw.saturating_sub(start_raw);
        let total_len = (raw_len + zero_fill).max(64).min(256 * 1024);
        let tls_pages = (total_len as usize).div_ceil(4096);
        let tls_flags = PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::NO_EXECUTE;
        let parent_flags =
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;

        for p_idx in 0..tls_pages {
            let page_vaddr = WIN32_TLS_DATA_BASE + (p_idx as u64) * 4096;
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(page_vaddr));
            let frame = frame_allocator
                .allocate_frame()
                .ok_or("out of physical frames for PE TLS")?;
            let frame_virt = phys_mem_offset + frame.start_address().as_u64();
            unsafe {
                core::ptr::write_bytes(frame_virt.as_mut_ptr::<u8>(), 0, 4096);
                mapper
                    .map_to_with_table_flags(page, frame, tls_flags, parent_flags, frame_allocator)
                    .map_err(|_| "failed to map PE TLS page")?
                    .flush();
            }
            *pages_mapped += 1;
        }

        for off in 0..raw_len {
            if let (Ok(src_p), Ok(dst_p)) = (
                guest_ptr(mapper, phys_mem_offset, start_raw + off),
                guest_ptr(mapper, phys_mem_offset, WIN32_TLS_DATA_BASE + off),
            ) {
                unsafe { *dst_p = *src_p };
            }
        }
        tls_block_addr = WIN32_TLS_DATA_BASE;

        if !is_32bit && (USER_ADDR_MIN..addr_limit).contains(&addr_of_callbacks) {
            for cb_idx in 0..16u64 {
                let Ok(cb_va) = read_guest_u64(mapper, phys_mem_offset, addr_of_callbacks + cb_idx * 8)
                else {
                    break;
                };
                if cb_va == 0 {
                    break;
                }
                if (USER_ADDR_MIN..addr_limit).contains(&cb_va) {
                    PENDING_BOOT_CALLBACKS.lock().push(BootCallback {
                        target: cb_va,
                        hmod: load_base,
                        reason: 1,
                    });
                }
            }
        }
    }

    let has_boot_callbacks = !PENDING_BOOT_CALLBACKS.lock().is_empty();
    Ok(LoadedPe {
        entry_point,
        load_base,
        pages_mapped: *pages_mapped,
        max_vaddr,
        imports_resolved,
        tls_block_addr,
        is_32bit,
        has_boot_callbacks,
    })
}

pub fn load_pe(
    bytes: &[u8],
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
    ram_limit_bytes: u64,
) -> Result<LoadedPe, &'static str> {
    let mut pages_mapped = 0usize;
    load_pe_image(
        bytes,
        "ranel-guest.exe",
        false,
        false,
        None,
        mapper,
        frame_allocator,
        phys_mem_offset,
        ram_limit_bytes,
        &mut pages_mapped,
    )
}

pub fn load_dll_runtime(
    dll_name: &str,
    bytes: &[u8],
    is_32bit: bool,
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
    ram_limit_bytes: u64,
) -> Result<(u64, u64, usize), &'static str> {
    let mut pages_mapped = 0usize;
    let loaded = load_pe_image(
        bytes,
        dll_name,
        true,
        true,
        Some(is_32bit),
        mapper,
        frame_allocator,
        phys_mem_offset,
        ram_limit_bytes,
        &mut pages_mapped,
    )?;
    Ok((loaded.load_base, loaded.entry_point, loaded.pages_mapped))
}
