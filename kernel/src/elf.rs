use x86_64::structures::paging::mapper::{MappedFrame, TranslateResult};
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTableFlags, Size4KiB, Translate,
};
use x86_64::VirtAddr;

use crate::qemu::{exit_qemu, QemuExitCode};
use crate::serial_println;
use crate::syscall::{USER_ADDR_MAX, USER_ADDR_MIN};

pub const ELF_PIE_BASE: u64 = 0x0000_0000_0040_0000;

const PT_LOAD: u32 = 1;
const PT_PHDR: u32 = 6;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;

pub struct LoadedElf {
    pub entry_point: u64,
    pub pages_mapped: usize,
    pub max_vaddr: u64,
    pub phdr_vaddr: u64,
    pub phentsize: u64,
    pub phnum: u64,
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, &'static str> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or("ELF truncated reading u16")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, &'static str> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or("ELF truncated reading u32")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, &'static str> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or("ELF truncated reading u64")?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

pub fn load_elf(
    bytes: &[u8],
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
    ram_limit_bytes: u64,
) -> Result<LoadedElf, &'static str> {
    if bytes.len() < 64 {
        return Err("ELF too small");
    }
    if &bytes[0..4] != b"\x7fELF" {
        return Err("invalid ELF magic");
    }
    if bytes[4] != 2 {
        return Err("ELF is not 64-bit");
    }
    if bytes[5] != 1 {
        return Err("ELF is not little-endian");
    }

    let e_type = read_u16(bytes, 16)?;
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err("unsupported ELF type");
    }
    let e_machine = read_u16(bytes, 18)?;
    if e_machine != EM_X86_64 {
        return Err("ELF is not x86_64");
    }

    let e_entry = read_u64(bytes, 24)?;
    let e_phoff = read_u64(bytes, 32)? as usize;
    let e_phentsize = read_u16(bytes, 54)? as usize;
    let e_phnum = read_u16(bytes, 56)? as usize;

    if e_phentsize < 56 {
        return Err("invalid ELF program header size");
    }

    let load_base = if e_type == ET_DYN { ELF_PIE_BASE } else { 0 };
    let entry_point = load_base
        .checked_add(e_entry)
        .ok_or("ELF entry overflow")?;
    if !(USER_ADDR_MIN..USER_ADDR_MAX).contains(&entry_point) {
        return Err("ELF entry point outside user address space");
    }

    let parent_flags =
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;
    let mut pages_mapped = 0usize;
    let mut max_vaddr = 0u64;
    let mut phdr_vaddr = 0u64;

    for i in 0..e_phnum {
        let ph_off = e_phoff
            .checked_add(i.checked_mul(e_phentsize).ok_or("phoff overflow")?)
            .ok_or("phoff overflow")?;
        if ph_off.checked_add(56).ok_or("phoff overflow")? > bytes.len() {
            return Err("ELF program header out of bounds");
        }

        let p_type = read_u32(bytes, ph_off)?;
        if p_type == PT_PHDR {
            let p_vaddr = read_u64(bytes, ph_off + 16)?;
            phdr_vaddr = load_base.saturating_add(p_vaddr);
            continue;
        }
        if p_type != PT_LOAD {
            continue;
        }

        let p_flags = read_u32(bytes, ph_off + 4)?;
        let p_offset = read_u64(bytes, ph_off + 8)?;
        let p_vaddr = read_u64(bytes, ph_off + 16)?;
        let p_filesz = read_u64(bytes, ph_off + 32)?;
        let p_memsz = read_u64(bytes, ph_off + 40)?;
        if phdr_vaddr == 0 && p_offset == 0 {
            phdr_vaddr = load_base
                .saturating_add(p_vaddr)
                .saturating_add(e_phoff as u64);
        }

        if p_memsz == 0 {
            continue;
        }
        if p_filesz > p_memsz {
            return Err("ELF segment filesz > memsz");
        }
        let file_end = p_offset
            .checked_add(p_filesz)
            .ok_or("ELF segment file range overflow")?;
        if file_end > bytes.len() as u64 {
            return Err("ELF segment file range out of bounds");
        }

        let seg_vaddr = load_base
            .checked_add(p_vaddr)
            .ok_or("ELF segment vaddr overflow")?;
        let seg_end = seg_vaddr
            .checked_add(p_memsz)
            .ok_or("ELF segment end overflow")?;
        if seg_vaddr < USER_ADDR_MIN || seg_end > USER_ADDR_MAX {
            return Err("ELF segment outside user address space");
        }
        max_vaddr = max_vaddr.max(seg_end);

        let mut leaf_flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
        if p_flags & PF_W != 0 {
            leaf_flags |= PageTableFlags::WRITABLE;
        }
        if p_flags & PF_X == 0 {
            leaf_flags |= PageTableFlags::NO_EXECUTE;
        }

        let start_page = Page::<Size4KiB>::containing_address(VirtAddr::new(seg_vaddr));
        let end_page = Page::<Size4KiB>::containing_address(VirtAddr::new(seg_end - 1));
        let seg_file_end = seg_vaddr + p_filesz;

        for page in Page::range_inclusive(start_page, end_page) {
            let page_start = page.start_address().as_u64();
            let frame = match mapper.translate(page.start_address()) {
                TranslateResult::NotMapped => {
                    let next_bytes = ((pages_mapped as u64) + 1).saturating_mul(4096);
                    if next_bytes > ram_limit_bytes {
                        serial_println!(
                            "[ranel] SANDBOX KILLED: Out of Memory during ELF load (limit {} KiB)",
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
                            .map_err(|_| "failed to map ELF page")?
                            .flush();
                    }
                    pages_mapped += 1;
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
                                .map_err(|_| "failed to update ELF page flags")?
                                .flush();
                        }
                    }
                    existing_frame
                }
                _ => return Err("unexpected huge or invalid page in user region"),
            };

            let page_end = page_start + 4096;
            let copy_start = seg_vaddr.max(page_start);
            let copy_end = seg_file_end.min(page_end);
            if copy_start < copy_end {
                let copy_len = (copy_end - copy_start) as usize;
                let file_off = (p_offset + (copy_start - seg_vaddr)) as usize;
                let page_off = (copy_start - page_start) as usize;
                let dst = (phys_mem_offset + frame.start_address().as_u64() + page_off as u64)
                    .as_mut_ptr::<u8>();
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        bytes[file_off..file_off + copy_len].as_ptr(),
                        dst,
                        copy_len,
                    );
                }
            }
        }
    }

    Ok(LoadedElf {
        entry_point,
        pages_mapped,
        max_vaddr,
        phdr_vaddr,
        phentsize: e_phentsize as u64,
        phnum: e_phnum as u64,
    })
}
