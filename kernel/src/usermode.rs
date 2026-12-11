use core::arch::asm;
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTableFlags, PhysFrame, Size4KiB,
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

pub fn prepare_user_stack(
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
    loaded: &LoadedElf,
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

    let mut top_frame: Option<PhysFrame<Size4KiB>> = None;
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
        top_frame = Some(frame);
    }

    let top_frame = top_frame.ok_or("user stack has no top frame")?;
    let top_page_base = USER_STACK_TOP - 4096;
    let top_frame_virt = phys_mem_offset + top_frame.start_address().as_u64();

    let write_bytes_at = |vaddr: u64, data: &[u8]| {
        let offset = (vaddr - top_page_base) as usize;
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                (top_frame_virt + offset as u64).as_mut_ptr::<u8>(),
                data.len(),
            );
        }
    };

    let tsc = unsafe { core::arch::x86_64::_rdtsc() };
    let mut rand_bytes = [0u8; 16];
    for (i, b) in rand_bytes.iter_mut().enumerate() {
        *b = ((tsc >> ((i % 8) * 8)) as u8) ^ (0x5Au8.wrapping_mul((i as u8) + 1));
    }

    let at_random_ptr = USER_STACK_TOP - 16;
    write_bytes_at(at_random_ptr, &rand_bytes);

    let argv0 = b"ranel-guest\0";
    let argv0_ptr = at_random_ptr - (argv0.len() as u64);
    write_bytes_at(argv0_ptr, argv0);

    let words: [u64; 18] = [
        1,              // argc
        argv0_ptr,      // argv[0]
        0,              // argv[1] = NULL
        0,              // envp[0] = NULL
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
    ];

    let table_size = (words.len() * 8) as u64;
    let user_rsp = (argv0_ptr - table_size) & !0xFu64;
    for (idx, word) in words.iter().enumerate() {
        write_bytes_at(user_rsp + (idx as u64) * 8, &word.to_le_bytes());
    }

    Ok(user_rsp)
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
