use alloc::vec::Vec;
use core::arch::global_asm;
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use x86_64::registers::control::{Cr0, Cr0Flags, Cr3, Cr4, Cr4Flags};
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTableFlags, PhysFrame, Size4KiB,
};
use x86_64::{PhysAddr, VirtAddr};

use crate::serial_println;

const TRAMPOLINE_PHYS: u64 = 0x8000;
const TRAMPOLINE_SIPI_VEC: u8 = 0x08;
const SLOT_CR3: u64 = 0x8F00;
const SLOT_ENTRY: u64 = 0x8F08;
const SLOT_STACK: u64 = 0x8F10;
const SLOT_GDT: u64 = 0x8F20;
const SLOT_GDT_DESC: u64 = 0x8F40;

static ONLINE_CPUS: AtomicU32 = AtomicU32::new(1);
static AP_ACK: AtomicBool = AtomicBool::new(false);

global_asm!(
    r#"
.section .rodata
.align 16
.global ap_trampoline_start
ap_trampoline_start:
.code16
    cli
    cld
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax

    lgdt [0x8F40]

    mov eax, cr0
    or eax, 1
    mov cr0, eax

    .byte 0xEA
    .word 0x8000 + (ap_pm32 - ap_trampoline_start)
    .word 0x0008

.code32
ap_pm32:
    mov ax, 0x18
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax

    mov eax, cr4
    or eax, 0x20
    mov cr4, eax

    mov eax, dword ptr [0x8F00]
    mov cr3, eax

    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x901
    wrmsr

    mov eax, cr0
    or eax, 0x80010000
    mov cr0, eax

    .byte 0xEA
    .long 0x8000 + (ap_lm64 - ap_trampoline_start)
    .word 0x0010

.code64
ap_lm64:
    mov ax, 0x18
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax

    mov rsp, qword ptr [0x8F10]
    mov rax, qword ptr [0x8F08]
    jmp rax

.global ap_trampoline_end
ap_trampoline_end:
.previous
"#
);

unsafe extern "C" {
    static ap_trampoline_start: u8;
    static ap_trampoline_end: u8;
}

extern "C" fn ap_rust_entry() -> ! {
    unsafe {
        Cr0::update(|flags| {
            flags.remove(Cr0Flags::EMULATE_COPROCESSOR);
            flags.insert(Cr0Flags::MONITOR_COPROCESSOR);
        });
        Cr4::update(|flags| {
            flags.insert(Cr4Flags::OSFXSR | Cr4Flags::OSXMMEXCPT_ENABLE);
        });
    }
    let _ = crate::hardening::enable_cpu_protections();
    crate::apic::enable_ap_x2apic();
    crate::interrupts::init_idt();

    ONLINE_CPUS.fetch_add(1, Ordering::SeqCst);
    AP_ACK.store(true, Ordering::Release);

    loop {
        x86_64::instructions::hlt();
    }
}

unsafe fn phys_read_bytes(phys_mem_offset: VirtAddr, phys: u64, len: usize) -> &'static [u8] {
    let virt = (phys_mem_offset + phys).as_ptr::<u8>();
    unsafe { core::slice::from_raw_parts(virt, len) }
}

unsafe fn read_u32_phys(phys_mem_offset: VirtAddr, phys: u64) -> u32 {
    let s = unsafe { phys_read_bytes(phys_mem_offset, phys, 4) };
    u32::from_le_bytes([s[0], s[1], s[2], s[3]])
}

unsafe fn read_u64_phys(phys_mem_offset: VirtAddr, phys: u64) -> u64 {
    let s = unsafe { phys_read_bytes(phys_mem_offset, phys, 8) };
    u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
}

fn discover_madt_apic_ids(rsdp_addr: Option<u64>, phys_mem_offset: VirtAddr) -> Vec<u32> {
    let mut ids = Vec::new();
    let Some(rsdp_phys) = rsdp_addr else {
        return ids;
    };

    let rsdp = unsafe { phys_read_bytes(phys_mem_offset, rsdp_phys, 36) };
    if &rsdp[0..8] != b"RSD PTR " {
        return ids;
    }

    let rev = rsdp[15];
    let xsdt_phys = if rev >= 2 {
        u64::from_le_bytes(rsdp[24..32].try_into().unwrap())
    } else {
        0
    };
    let rsdt_phys = u32::from_le_bytes(rsdp[16..20].try_into().unwrap()) as u64;

    let (sdt_phys, entry_size) = if xsdt_phys != 0 {
        (xsdt_phys, 8usize)
    } else if rsdt_phys != 0 {
        (rsdt_phys, 4usize)
    } else {
        return ids;
    };

    let sdt_hdr = unsafe { phys_read_bytes(phys_mem_offset, sdt_phys, 36) };
    let sdt_len = u32::from_le_bytes(sdt_hdr[4..8].try_into().unwrap()) as usize;
    if sdt_len < 36 {
        return ids;
    }

    let mut madt_phys = None;
    let mut off = 36usize;
    while off + entry_size <= sdt_len {
        let tbl_phys = if entry_size == 8 {
            unsafe { read_u64_phys(phys_mem_offset, sdt_phys + off as u64) }
        } else {
            unsafe { read_u32_phys(phys_mem_offset, sdt_phys + off as u64) as u64 }
        };
        if tbl_phys != 0 {
            let sig = unsafe { phys_read_bytes(phys_mem_offset, tbl_phys, 4) };
            if sig == b"APIC" {
                madt_phys = Some(tbl_phys);
                break;
            }
        }
        off += entry_size;
    }

    let Some(madt_addr) = madt_phys else {
        return ids;
    };

    let madt_hdr = unsafe { phys_read_bytes(phys_mem_offset, madt_addr, 44) };
    let madt_len = u32::from_le_bytes(madt_hdr[4..8].try_into().unwrap()) as usize;
    if madt_len < 44 {
        return ids;
    }

    let madt = unsafe { phys_read_bytes(phys_mem_offset, madt_addr, madt_len) };
    let mut pos = 44usize;
    while pos + 2 <= madt_len {
        let entry_type = madt[pos];
        let entry_len = madt[pos + 1] as usize;
        if entry_len < 2 || pos + entry_len > madt_len {
            break;
        }
        if entry_type == 0 && entry_len >= 8 {
            let apic_id = madt[pos + 3] as u32;
            let flags = u32::from_le_bytes([
                madt[pos + 4],
                madt[pos + 5],
                madt[pos + 6],
                madt[pos + 7],
            ]);
            if (flags & 0x3) != 0 {
                ids.push(apic_id);
            }
        }
        pos += entry_len;
    }

    ids
}

pub fn init(
    rsdp_addr: Option<u64>,
    mapper: &mut OffsetPageTable<'static>,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
    phys_mem_offset: VirtAddr,
) {
    let bsp_id = crate::apic::bsp_apic_id();
    let apic_ids = discover_madt_apic_ids(rsdp_addr, phys_mem_offset);

    if apic_ids.len() <= 1 || !crate::apic::is_active() {
        ONLINE_CPUS.store(1, Ordering::Release);
        serial_println!("[ranel] SMP: 1 CPU online (BSP APIC ID={})", bsp_id);
        return;
    }

    let tramp_page = Page::<Size4KiB>::containing_address(VirtAddr::new(TRAMPOLINE_PHYS));
    let tramp_frame = PhysFrame::containing_address(PhysAddr::new(TRAMPOLINE_PHYS));
    unsafe {
        mapper
            .map_to(
                tramp_page,
                tramp_frame,
                PageTableFlags::PRESENT | PageTableFlags::WRITABLE,
                frame_allocator,
            )
            .expect("smp: failed to identity-map AP trampoline")
            .flush();
    }

    let tramp_start = (&raw const ap_trampoline_start) as usize;
    let tramp_end = (&raw const ap_trampoline_end) as usize;
    let tramp_len = tramp_end - tramp_start;
    assert!(tramp_len <= 0x0F00, "smp: AP trampoline too large");

    let tramp_dst = (phys_mem_offset + TRAMPOLINE_PHYS).as_mut_ptr::<u8>();
    unsafe {
        core::ptr::write_bytes(tramp_dst, 0, 4096);
        core::ptr::copy_nonoverlapping(tramp_start as *const u8, tramp_dst, tramp_len);
    }

    let (cr3_frame, _) = Cr3::read();
    let cr3_val = cr3_frame.start_address().as_u64();
    let entry_val = ap_rust_entry as *const () as u64;

    unsafe {
        core::ptr::write_volatile((phys_mem_offset + SLOT_CR3).as_mut_ptr::<u64>(), cr3_val);
        core::ptr::write_volatile(
            (phys_mem_offset + SLOT_ENTRY).as_mut_ptr::<u64>(),
            entry_val,
        );
        let gdt_ptr = (phys_mem_offset + SLOT_GDT).as_mut_ptr::<u64>();
        core::ptr::write_volatile(gdt_ptr.add(0), 0x0000_0000_0000_0000);
        core::ptr::write_volatile(gdt_ptr.add(1), 0x00CF_9A00_0000_FFFF);
        core::ptr::write_volatile(gdt_ptr.add(2), 0x00AF_9A00_0000_FFFF);
        core::ptr::write_volatile(gdt_ptr.add(3), 0x00CF_9200_0000_FFFF);
        let desc_ptr = (phys_mem_offset + SLOT_GDT_DESC).as_mut_ptr::<u16>();
        core::ptr::write_volatile(desc_ptr, 31u16);
        core::ptr::write_volatile(
            (phys_mem_offset + SLOT_GDT_DESC + 2).as_mut_ptr::<u32>(),
            SLOT_GDT as u32,
        );
    }

    for &apic_id in &apic_ids {
        if apic_id == bsp_id {
            continue;
        }

        // Allocate 16 KiB (4 contiguous frames from our O(1) allocator) for AP stack
        let mut stack_base = 0u64;
        for i in 0..4 {
            let f = frame_allocator
                .allocate_frame()
                .expect("smp: out of frames for AP stack");
            if i == 0 {
                stack_base = f.start_address().as_u64();
            }
        }
        let stack_top_virt = (phys_mem_offset + stack_base + 4 * 4096).as_u64();
        unsafe {
            core::ptr::write_volatile(
                (phys_mem_offset + SLOT_STACK).as_mut_ptr::<u64>(),
                stack_top_virt,
            );
        }

        AP_ACK.store(false, Ordering::Release);
        crate::apic::send_init_ipi(apic_id);
        crate::apic::busy_wait_us(10_000);
        crate::apic::send_sipi(apic_id, TRAMPOLINE_SIPI_VEC);

        let mut waited_us = 0u64;
        let mut retried = false;
        while !AP_ACK.load(Ordering::Acquire) {
            if waited_us >= 10_000 && !retried {
                crate::apic::send_sipi(apic_id, TRAMPOLINE_SIPI_VEC);
                retried = true;
            }
            if waited_us >= 50_000 {
                break;
            }
            crate::apic::busy_wait_us(100);
            waited_us += 100;
            spin_loop();
        }
    }

    if let Ok((_f, flusher)) = mapper.unmap(tramp_page) {
        flusher.flush();
    }

    serial_println!(
        "[ranel] SMP: {}/{} CPUs online (BSP APIC ID={})",
        ONLINE_CPUS.load(Ordering::Acquire),
        apic_ids.len(),
        bsp_id
    );
}

pub fn online_cpus() -> u32 {
    ONLINE_CPUS.load(Ordering::Acquire)
}
