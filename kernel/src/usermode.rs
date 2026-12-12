use alloc::string::String;
use alloc::vec::Vec;
use core::arch::asm;
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTableFlags, Size4KiB, Translate,
};
use x86_64::VirtAddr;

use crate::elf::LoadedElf;

pub const USER_STACK_TOP: u64 = 0x0000_0000_7000_0000;
pub const USER_STACK_SIZE: u64 = 256 * 1024;
pub const USER_STACK_PAGES: usize = (USER_STACK_SIZE / 4096) as usize;

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;

fn write_stack_bytes(
    mapper: &OffsetPageTable<'static>,
    phys_mem_offset: VirtAddr,
    vaddr: u64,
    data: &[u8],
) -> Result<(), &'static str> {
    let mut written = 0usize;
    while written < data.len() {
        let cur_vaddr = vaddr + (written as u64);
        let phys = mapper
            .translate_addr(VirtAddr::new(cur_vaddr))
            .ok_or("user stack address not mapped")?;
        let page_rem = 4096 - ((cur_vaddr as usize) & 0xFFF);
        let chunk = (data.len() - written).min(page_rem);
        let dst = (phys_mem_offset + phys.as_u64()).as_mut_ptr::<u8>();
        unsafe {
            core::ptr::copy_nonoverlapping(data[written..written + chunk].as_ptr(), dst, chunk);
        }
        written += chunk;
    }
    Ok(())
}

pub fn prepare_user_stack(
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
    loaded: &LoadedElf,
    argv: &[String],
    envp: &[String],
    deterministic: bool,
) -> Result<u64, &'static str> {
    let stack_bottom = USER_STACK_TOP - USER_STACK_SIZE;
    let start_page = Page::<Size4KiB>::containing_address(VirtAddr::new(stack_bottom));
    let end_page = Page::<Size4KiB>::containing_address(VirtAddr::new(USER_STACK_TOP - 1));

    let leaf_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::NO_EXECUTE;
    let parent_flags =
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;

    for page in Page::range_inclusive(start_page, end_page) {
        let frame = frame_allocator
            .allocate_frame()
            .ok_or("out of physical frames for user stack")?;
        let frame_virt = phys_mem_offset + frame.start_address().as_u64();
        unsafe {
            core::ptr::write_bytes(frame_virt.as_mut_ptr::<u8>(), 0, 4096);
            mapper
                .map_to_with_table_flags(page, frame, leaf_flags, parent_flags, frame_allocator)
                .map_err(|_| "failed to map user stack page")?
                .flush();
        }
    }

    let rand_bytes: [u8; 16] = if deterministic {
        [
            0x72, 0x61, 0x6e, 0x65, 0x6c, 0x5f, 0x64, 0x65, 0x74, 0x65, 0x72, 0x6d, 0x01, 0x02,
            0x03, 0x04,
        ]
    } else {
        let tsc = unsafe { core::arch::x86_64::_rdtsc() };
        let mut buf = [0u8; 16];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((tsc >> ((i % 8) * 8)) as u8) ^ (0x5Au8.wrapping_mul((i as u8) + 1));
        }
        buf
    };

    let mut cursor = USER_STACK_TOP - 16;
    let at_random_ptr = cursor;
    write_stack_bytes(mapper, phys_mem_offset, at_random_ptr, &rand_bytes)?;

    let default_argv = [String::from("ranel-guest")];
    let effective_argv: &[String] = if argv.is_empty() { &default_argv } else { argv };

    let mut argv_ptrs = Vec::with_capacity(effective_argv.len());
    for arg in effective_argv.iter().rev() {
        let len_with_nul = (arg.len() + 1) as u64;
        cursor = cursor.checked_sub(len_with_nul).ok_or("stack overflow")?;
        if cursor < stack_bottom + 4096 {
            return Err("argv exceeds stack space");
        }
        write_stack_bytes(mapper, phys_mem_offset, cursor, arg.as_bytes())?;
        write_stack_bytes(mapper, phys_mem_offset, cursor + (arg.len() as u64), &[0])?;
        argv_ptrs.push(cursor);
    }
    argv_ptrs.reverse();

    let mut envp_ptrs = Vec::with_capacity(envp.len());
    for var in envp.iter().rev() {
        let len_with_nul = (var.len() + 1) as u64;
        cursor = cursor.checked_sub(len_with_nul).ok_or("stack overflow")?;
        if cursor < stack_bottom + 4096 {
            return Err("envp exceeds stack space");
        }
        write_stack_bytes(mapper, phys_mem_offset, cursor, var.as_bytes())?;
        write_stack_bytes(mapper, phys_mem_offset, cursor + (var.len() as u64), &[0])?;
        envp_ptrs.push(cursor);
    }
    envp_ptrs.reverse();

    let mut words: Vec<u64> = Vec::with_capacity(18 + argv_ptrs.len() + envp_ptrs.len());
    words.push(effective_argv.len() as u64);
    words.extend_from_slice(&argv_ptrs);
    words.push(0);
    words.extend_from_slice(&envp_ptrs);
    words.push(0);
    words.extend_from_slice(&[
        AT_PHDR,
        loaded.phdr_vaddr,
        AT_PHENT,
        loaded.phentsize,
        AT_PHNUM,
        loaded.phnum,
        AT_PAGESZ,
        4096,
        AT_SECURE,
        0,
        AT_RANDOM,
        at_random_ptr,
        AT_NULL,
        0,
    ]);

    let table_size = (words.len() * 8) as u64;
    let user_rsp = (cursor.checked_sub(table_size).ok_or("stack overflow")?) & !0xFu64;
    if user_rsp < stack_bottom + 4096 {
        return Err("startup table exceeds stack space");
    }

    for (idx, word) in words.iter().enumerate() {
        write_stack_bytes(
            mapper,
            phys_mem_offset,
            user_rsp + (idx as u64) * 8,
            &word.to_le_bytes(),
        )?;
    }

    Ok(user_rsp)
}

pub fn prepare_windows_stack(
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
) -> Result<u64, &'static str> {
    let stack_bottom = USER_STACK_TOP - USER_STACK_SIZE;
    let start_page = Page::<Size4KiB>::containing_address(VirtAddr::new(stack_bottom));
    let end_page = Page::<Size4KiB>::containing_address(VirtAddr::new(USER_STACK_TOP - 1));

    let leaf_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::NO_EXECUTE;
    let parent_flags =
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;

    for page in Page::range_inclusive(start_page, end_page) {
        let frame = frame_allocator
            .allocate_frame()
            .ok_or("out of physical frames for Windows user stack")?;
        let frame_virt = phys_mem_offset + frame.start_address().as_u64();
        unsafe {
            core::ptr::write_bytes(frame_virt.as_mut_ptr::<u8>(), 0, 4096);
            mapper
                .map_to_with_table_flags(page, frame, leaf_flags, parent_flags, frame_allocator)
                .map_err(|_| "failed to map Windows user stack page")?
                .flush();
        }
    }

    Ok(USER_STACK_TOP - 0x28)
}

pub fn prepare_windows_stack_32(
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
) -> Result<u64, &'static str> {
    let _ = prepare_windows_stack(mapper, frame_allocator, phys_mem_offset)?;
    Ok(USER_STACK_TOP - 0x20)
}

pub unsafe fn enter_usermode_compat32(entry_point: u32, user_esp: u32) -> ! {
    let (user_code32, user_data, user_teb32) = crate::gdt::user_compat32_selectors();
    let ucode32_sel = (user_code32.0 | 3) as u64;
    let udata_sel = (user_data.0 | 3) as u64;
    let uteb32_sel = (user_teb32.0 | 3) as u64;
    let user_rflags: u64 = 0x202;

    unsafe {
        let mut fs_base = x86_64::registers::model_specific::Msr::new(0xC000_0100);
        asm!(
            "mov ds, {udata:x}",
            "mov es, {udata:x}",
            "mov fs, {uteb32:x}",
            udata = in(reg) udata_sel,
            uteb32 = in(reg) uteb32_sel,
        );
        fs_base.write(crate::win32::WIN32_TEB_BASE);
        asm!(
            "push {udata}",
            "push {rsp_val}",
            "push {rflags}",
            "push {ucode32}",
            "push {rip_val}",
            "xor rax, rax",
            "xor rbx, rbx",
            "xor rcx, rcx",
            "xor rdx, rdx",
            "xor rsi, rsi",
            "xor rdi, rdi",
            "xor rbp, rbp",
            "xor r8, r8",
            "xor r9, r9",
            "xor r10, r10",
            "xor r11, r11",
            "xor r12, r12",
            "xor r13, r13",
            "xor r14, r14",
            "xor r15, r15",
            "iretq",
            udata = in(reg) udata_sel,
            rsp_val = in(reg) user_esp as u64,
            rflags = in(reg) user_rflags,
            ucode32 = in(reg) ucode32_sel,
            rip_val = in(reg) entry_point as u64,
            options(noreturn),
        );
    }
}

pub unsafe fn enter_usermode(entry_point: u64, user_stack_top: u64) -> ! {
    let (user_code, user_data) = crate::gdt::user_selectors();
    let user_rflags: u64 = 0x202;

    unsafe {
        asm!(
            "mov ds, {udata:x}",
            "mov es, {udata:x}",
            "push {udata}",
            "push {rsp_val}",
            "push {rflags}",
            "push {ucode}",
            "push {rip_val}",
            "xor rax, rax",
            "xor rbx, rbx",
            "xor rcx, rcx",
            "xor rdx, rdx",
            "xor rsi, rsi",
            "xor rdi, rdi",
            "xor rbp, rbp",
            "xor r8, r8",
            "xor r9, r9",
            "xor r10, r10",
            "xor r11, r11",
            "xor r12, r12",
            "xor r13, r13",
            "xor r14, r14",
            "xor r15, r15",
            "iretq",
            udata = in(reg) user_data.0 as u64,
            rsp_val = in(reg) user_stack_top,
            rflags = in(reg) user_rflags,
            ucode = in(reg) user_code.0 as u64,
            rip_val = in(reg) entry_point,
            options(noreturn),
        );
    }
}
