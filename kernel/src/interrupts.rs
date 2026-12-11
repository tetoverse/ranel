use spin::Lazy;
use x86_64::registers::control::Cr2;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame, PageFaultErrorCode};
use x86_64::PrivilegeLevel;

use crate::gdt;
use crate::qemu::{exit_qemu, QemuExitCode};
use crate::serial_println;
use crate::timer;

static IDT: Lazy<InterruptDescriptorTable> = Lazy::new(|| {
    let mut idt = InterruptDescriptorTable::new();
    idt.breakpoint.set_handler_fn(breakpoint_handler);
    unsafe {
        idt.double_fault
            .set_handler_fn(double_fault_handler)
            .set_stack_index(gdt::DOUBLE_FAULT_IST_INDEX);
    }
    idt.page_fault.set_handler_fn(page_fault_handler);
    idt.general_protection_fault
        .set_handler_fn(general_protection_fault_handler);
    idt.divide_error.set_handler_fn(divide_error_handler);
    idt.invalid_opcode.set_handler_fn(invalid_opcode_handler);
    idt[timer::TIMER_VECTOR].set_handler_fn(timer_interrupt_handler);
    idt
});

pub fn init_idt() {
    IDT.load();
}

extern "x86-interrupt" fn timer_interrupt_handler(_stack_frame: InterruptStackFrame) {
    timer::on_tick();
}

extern "x86-interrupt" fn breakpoint_handler(stack_frame: InterruptStackFrame) {
    serial_println!(
        "[ranel] EXCEPTION: BREAKPOINT at {:?}",
        stack_frame.instruction_pointer
    );
}

extern "x86-interrupt" fn double_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) -> ! {
    serial_println!(
        "[ranel] KERNEL EXCEPTION: DOUBLE FAULT (error_code={})\n{:#?}",
        error_code,
        stack_frame
    );
    exit_qemu(QemuExitCode::KernelPanic);
}

extern "x86-interrupt" fn page_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: PageFaultErrorCode,
) {
    let fault_addr = Cr2::read_raw();
    if stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3 {
        serial_println!(
            "[ranel] SANDBOX KILLED: Page Fault in Ring 3 at rip={:#x} addr={:#x} ({:?})",
            stack_frame.instruction_pointer.as_u64(),
            fault_addr,
            error_code
        );
        exit_qemu(QemuExitCode::SecurityFault);
    }

    serial_println!("[ranel] KERNEL EXCEPTION: PAGE FAULT");
    serial_println!("  accessed address: {:#x}", fault_addr);
    serial_println!("  error code: {:?}", error_code);
    serial_println!("{:#?}", stack_frame);
    exit_qemu(QemuExitCode::KernelPanic);
}

extern "x86-interrupt" fn general_protection_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    if stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3 {
        serial_println!(
            "[ranel] SANDBOX KILLED: General Protection Fault in Ring 3 at rip={:#x} (error_code={})",
            stack_frame.instruction_pointer.as_u64(),
            error_code
        );
        exit_qemu(QemuExitCode::SecurityFault);
    }

    serial_println!(
        "[ranel] KERNEL EXCEPTION: GENERAL PROTECTION FAULT (error_code={})\n{:#?}",
        error_code,
        stack_frame
    );
    exit_qemu(QemuExitCode::KernelPanic);
}

extern "x86-interrupt" fn divide_error_handler(stack_frame: InterruptStackFrame) {
    if stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3 {
        serial_println!(
            "[ranel] SANDBOX KILLED: Divide Error in Ring 3 at rip={:#x}",
            stack_frame.instruction_pointer.as_u64()
        );
        exit_qemu(QemuExitCode::SecurityFault);
    }

    serial_println!("[ranel] KERNEL EXCEPTION: DIVIDE ERROR\n{:#?}", stack_frame);
    exit_qemu(QemuExitCode::KernelPanic);
}

extern "x86-interrupt" fn invalid_opcode_handler(stack_frame: InterruptStackFrame) {
    if stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3 {
        serial_println!(
            "[ranel] SANDBOX KILLED: Invalid Opcode in Ring 3 at rip={:#x}",
            stack_frame.instruction_pointer.as_u64()
        );
        exit_qemu(QemuExitCode::SecurityFault);
    }

    serial_println!("[ranel] KERNEL EXCEPTION: INVALID OPCODE\n{:#?}", stack_frame);
    exit_qemu(QemuExitCode::KernelPanic);
}
