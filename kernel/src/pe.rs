use alloc::format;
use alloc::string::String;
use x86_64::structures::paging::mapper::{MappedFrame, TranslateResult};
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTableFlags, Size4KiB, Translate,
};
use x86_64::VirtAddr;

use crate::qemu::{exit_qemu, QemuExitCode};
use crate::serial_println;
use crate::syscall::{USER_ADDR_MAX, USER_ADDR_MIN};
use crate::win32::{resolve_or_stub, shim_addr_for_id};

pub const PE_DEFAULT_BASE: u64 = 0x0000_0000_0040_0000;
pub const WIN32_TLS_DATA_BASE: u64 = 0x0000_0000_0803_0000;

const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const PE32_PLUS_MAGIC: u16 = 0x020B;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
const IMAGE_REL_BASED_DIR64: u16 = 10;

pub struct LoadedPe {
    pub entry_point: u64,
    pub load_base: u64,
    pub pages_mapped: usize,
    pub max_vaddr: u64,
    pub imports_resolved: usize,
    pub tls_block_addr: u64,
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
    Err("PE import name too long")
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
                core::ptr::copy_nonoverlapping(bytes[src_off..src_off + copy_len].as_ptr(), dst, copy_len);
            }
        }
    }
    Ok(())
}

pub fn load_pe(
    bytes: &[u8],
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
    ram_limit_bytes: u64,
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
    if machine != IMAGE_FILE_MACHINE_AMD64 {
        return Err("PE is not x86_64");
    }
    let num_sections = read_u16(bytes, coff_off + 2)? as usize;
    let size_opt_hdr = read_u16(bytes, coff_off + 16)? as usize;
    let opt_off = coff_off + 20;

    if size_opt_hdr < 112 {
        return Err("PE optional header too small");
    }
    if read_u16(bytes, opt_off)? != PE32_PLUS_MAGIC {
        return Err("PE is not PE32+ (64-bit)");
    }

    let entry_rva = read_u32(bytes, opt_off + 16)? as u64;
    let preferred_base = read_u64(bytes, opt_off + 24)?;
    let size_of_image = read_u32(bytes, opt_off + 56)? as u64;
    let size_of_headers = read_u32(bytes, opt_off + 60)? as usize;
    let num_rva_sizes = read_u32(bytes, opt_off + 108)? as usize;
    let data_dir_off = opt_off + 112;

    let (import_rva, import_size) = if num_rva_sizes > 1 {
        (
            read_u32(bytes, data_dir_off + 8)? as u64,
            read_u32(bytes, data_dir_off + 12)? as u64,
        )
    } else {
        (0, 0)
    };
    let (reloc_rva, reloc_size) = if num_rva_sizes > 5 {
        (
            read_u32(bytes, data_dir_off + 40)? as u64,
            read_u32(bytes, data_dir_off + 44)? as u64,
        )
    } else {
        (0, 0)
    };
    let (tls_rva, tls_size) = if num_rva_sizes > 9 {
        (
            read_u32(bytes, data_dir_off + 72)? as u64,
            read_u32(bytes, data_dir_off + 76)? as u64,
        )
    } else {
        (0, 0)
    };

    let load_base = if reloc_rva != 0 && reloc_size != 0 {
        PE_DEFAULT_BASE
    } else {
        preferred_base
    };
    let image_end = load_base
        .checked_add(size_of_image)
        .ok_or("PE image end overflow")?;
    if load_base < USER_ADDR_MIN || image_end > USER_ADDR_MAX {
        return Err("PE image outside user address space");
    }

    let mut pages_mapped = 0usize;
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
            &mut pages_mapped,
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
        if seg_vaddr < USER_ADDR_MIN || seg_end > USER_ADDR_MAX {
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
            &mut pages_mapped,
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
                let lo = unsafe { *guest_ptr(mapper, phys_mem_offset, entry_addr)? };
                let hi = unsafe { *guest_ptr(mapper, phys_mem_offset, entry_addr + 1)? };
                let entry = u16::from_le_bytes([lo, hi]);
                let rel_type = entry >> 12;
                let offset = (entry & 0x0FFF) as u64;
                if rel_type == IMAGE_REL_BASED_ABSOLUTE {
                    continue;
                }
                if rel_type == IMAGE_REL_BASED_DIR64 {
                    let target = load_base + block_rva + offset;
                    let old_val = read_guest_u64(mapper, phys_mem_offset, target)?;
                    write_guest_u64(mapper, phys_mem_offset, target, old_val.wrapping_add(delta))?;
                }
            }
            cursor += block_size;
        }
    }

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
            let thunk_rva_base = if ilt_rva != 0 { ilt_rva } else { iat_rva };

            let mut idx = 0u64;
            loop {
                let thunk_val = read_guest_u64(
                    mapper,
                    phys_mem_offset,
                    load_base + thunk_rva_base + idx * 8,
                )?;
                if thunk_val == 0 {
                    break;
                }
                let shim_id = if (thunk_val & (1u64 << 63)) != 0 {
                    let ord = format!("#{}", thunk_val & 0xFFFF);
                    resolve_or_stub(&dll_name, &ord)
                } else {
                    let func_name = read_guest_cstr(
                        mapper,
                        phys_mem_offset,
                        load_base + (thunk_val & 0x7FFF_FFFF) + 2,
                        256,
                    )?;
                    resolve_or_stub(&dll_name, &func_name)
                };
                write_guest_u64(
                    mapper,
                    phys_mem_offset,
                    load_base + iat_rva + idx * 8,
                    shim_addr_for_id(shim_id),
                )?;
                imports_resolved += 1;
                idx += 1;
            }
            desc_off += 20;
        }
    }

    let entry_point = load_base
        .checked_add(entry_rva)
        .ok_or("PE entry point overflow")?;
    if !(USER_ADDR_MIN..USER_ADDR_MAX).contains(&entry_point) {
        return Err("PE entry point outside user address space");
    }

    // Initialize implicit PE TLS block if present (data directory index 9)
    let mut tls_block_addr = 0u64;
    if tls_rva != 0 && tls_size >= 36 {
        let tls_dir = load_base + tls_rva;
        let start_raw = read_guest_u64(mapper, phys_mem_offset, tls_dir)?;
        let end_raw = read_guest_u64(mapper, phys_mem_offset, tls_dir + 8)?;
        let addr_of_index = read_guest_u64(mapper, phys_mem_offset, tls_dir + 16)?;
        let zero_fill = read_guest_u32(mapper, phys_mem_offset, tls_dir + 32)? as u64;

        if (USER_ADDR_MIN..USER_ADDR_MAX).contains(&addr_of_index) {
            if let Ok(p) = guest_ptr(mapper, phys_mem_offset, addr_of_index) {
                for off in 0..4u64 {
                    if let Ok(bp) = guest_ptr(mapper, phys_mem_offset, addr_of_index + off) {
                        unsafe { *bp = 0 };
                    }
                }
                let _ = p;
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
            pages_mapped += 1;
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
    }

    Ok(LoadedPe {
        entry_point,
        load_base,
        pages_mapped,
        max_vaddr,
        imports_resolved,
        tls_block_addr,
    })
}
