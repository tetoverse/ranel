use spin::Lazy;
use x86_64::instructions::segmentation::{Segment, CS, DS, ES, SS};
use x86_64::instructions::tables::load_tss;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector};
use x86_64::structures::tss::TaskStateSegment;
use x86_64::VirtAddr;

pub const DOUBLE_FAULT_IST_INDEX: u16 = 0;

#[repr(C, align(16))]
struct Stack([u8; 4096 * 5]);

#[repr(C, align(16))]
struct Ring0Stack([u8; 4096 * 8]);

static mut DOUBLE_FAULT_STACK: Stack = Stack([0; 4096 * 5]);
static mut RING0_STACK: Ring0Stack = Ring0Stack([0; 4096 * 8]);

pub fn ring0_stack_top() -> u64 {
    let start = core::ptr::addr_of!(RING0_STACK) as u64;
    start + core::mem::size_of::<Ring0Stack>() as u64
}

static mut TSS: TaskStateSegment = {
    let tss = TaskStateSegment::new();
    tss
};

pub fn set_ring0_stack(top: u64) {
    unsafe {
        TSS.privilege_stack_table[0] = VirtAddr::new(top);
    }
}

struct Selectors {
    kernel_code: SegmentSelector,
    kernel_data: SegmentSelector,
    user_data: SegmentSelector,
    user_code: SegmentSelector,
    user_code32: SegmentSelector,
    user_teb32: SegmentSelector,
    tss_selector: SegmentSelector,
}

static GDT: Lazy<(GlobalDescriptorTable<16>, Selectors)> = Lazy::new(|| {
    unsafe {
        TSS.privilege_stack_table[0] = VirtAddr::new(ring0_stack_top());
        TSS.interrupt_stack_table[DOUBLE_FAULT_IST_INDEX as usize] = {
            let stack_start = VirtAddr::from_ptr(core::ptr::addr_of!(DOUBLE_FAULT_STACK));
            stack_start + core::mem::size_of::<Stack>() as u64
        };
    }
    let mut gdt = GlobalDescriptorTable::empty();
    let kernel_code = gdt.append(Descriptor::kernel_code_segment());
    let kernel_data = gdt.append(Descriptor::kernel_data_segment());
    let user_data = gdt.append(Descriptor::user_data_segment());
    let user_code = gdt.append(Descriptor::user_code_segment());
    let tss_selector = unsafe { gdt.append(Descriptor::tss_segment(&*core::ptr::addr_of!(TSS))) };
    let user_code32 = gdt.append(Descriptor::UserSegment(0x00CF_FA00_0000_FFFF));
    let user_teb32 = gdt.append(Descriptor::UserSegment(0x0840_F201_0000_0FFF));
    (
        gdt,
        Selectors {
            kernel_code,
            kernel_data,
            user_data,
            user_code,
            user_code32,
            user_teb32,
            tss_selector,
        },
    )
});

pub fn init() {
    GDT.0.load();
    unsafe {
        CS::set_reg(GDT.1.kernel_code);
        SS::set_reg(GDT.1.kernel_data);
        DS::set_reg(GDT.1.kernel_data);
        ES::set_reg(GDT.1.kernel_data);
        load_tss(GDT.1.tss_selector);
    }
}

pub fn kernel_selectors() -> (SegmentSelector, SegmentSelector) {
    (GDT.1.kernel_code, GDT.1.kernel_data)
}

pub fn user_selectors() -> (SegmentSelector, SegmentSelector) {
    (GDT.1.user_code, GDT.1.user_data)
}

pub fn user_compat32_selectors() -> (SegmentSelector, SegmentSelector, SegmentSelector) {
    (GDT.1.user_code32, GDT.1.user_data, GDT.1.user_teb32)
}
