use core::arch::global_asm;
use spin::Lazy;
use x86_64::registers::control::Cr2;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame, PageFaultErrorCode};
use x86_64::{PrivilegeLevel, VirtAddr};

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
    unsafe {
        idt[timer::TIMER_VECTOR].set_handler_addr(VirtAddr::new(
            timer_irq_entry as *const () as u64,
        ));
    }
    unsafe {
        idt[crate::wow64::WOW64_SYSCALL_VECTOR]
            .set_handler_addr(VirtAddr::new(
                crate::wow64::wow64_int81_entry as *const () as u64,
            ))
            .set_privilege_level(PrivilegeLevel::Ring3);
    }
    idt
});

pub fn init_idt() {
    IDT.load();
}

global_asm!(
    r#"
.global timer_irq_entry
timer_irq_entry:
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push rbx
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rdi, [rsp + 16 * 8]
    call timer_irq_rust
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rbx
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    iretq
"#
);

extern "C" {
    fn timer_irq_entry();
}

#[no_mangle]
extern "C" fn timer_irq_rust(cs: u64) {
    timer::on_tick();
    if (cs & 3) == 3 && crate::sched::should_preempt() {
        crate::sched::yield_now();
    }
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
    mut stack_frame: InterruptStackFrame,
    error_code: PageFaultErrorCode,
) {
    let fault_addr = Cr2::read_raw();
    if error_code.contains(PageFaultErrorCode::CAUSED_BY_WRITE | PageFaultErrorCode::PROTECTION_VIOLATION)
        && crate::sandbox::try_handle_cow_fault(fault_addr)
    {
        return;
    }
    if stack_frame.code_segment.rpl() == PrivilegeLevel::Ring0 {
        if let Some(resume_rip) =
            crate::usercopy::fixup_rip(stack_frame.instruction_pointer.as_u64())
        {
            unsafe {
                stack_frame
                    .as_mut()
                    .update(|f| f.instruction_pointer = VirtAddr::new(resume_rip));
            }
            return;
        }
    }

    if stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3 {
        let rip = stack_frame.instruction_pointer.as_u64();
        let guard_end = crate::usermode::USER_STACK_TOP - crate::usermode::USER_STACK_SIZE;
        let guard_start = guard_end - 4096;
        if (guard_start..guard_end).contains(&fault_addr) {
            serial_println!(
                "[ranel] SANDBOX KILLED: Stack Overflow (hit user stack guard page at {:#x}, rip={:#x})",
                fault_addr,
                rip
            );
            crate::audit::emit_and_exit(
                "stack_overflow",
                139,
                Some(("stack_overflow", rip, fault_addr)),
                QemuExitCode::SecurityFault,
            );
        }

        serial_println!(
            "[ranel] SANDBOX KILLED: Page Fault in Ring 3 at rip={:#x} addr={:#x} ({:?})",
            rip,
            fault_addr,
            error_code
        );
        crate::audit::emit_and_exit(
            "security_fault",
            139,
            Some(("page_fault", rip, fault_addr)),
            QemuExitCode::SecurityFault,
        );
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
        let rip = stack_frame.instruction_pointer.as_u64();
        serial_println!(
            "[ranel] SANDBOX KILLED: General Protection Fault in Ring 3 at rip={:#x} (error_code={})",
            rip,
            error_code
        );
        crate::audit::emit_and_exit(
            "security_fault",
            139,
            Some(("general_protection_fault", rip, error_code)),
            QemuExitCode::SecurityFault,
        );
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
        let rip = stack_frame.instruction_pointer.as_u64();
        serial_println!(
            "[ranel] SANDBOX KILLED: Divide Error in Ring 3 at rip={:#x}",
            rip
        );
        crate::audit::emit_and_exit(
            "security_fault",
            139,
            Some(("divide_error", rip, 0)),
            QemuExitCode::SecurityFault,
        );
    }

    serial_println!("[ranel] KERNEL EXCEPTION: DIVIDE ERROR\n{:#?}", stack_frame);
    exit_qemu(QemuExitCode::KernelPanic);
}

extern "x86-interrupt" fn invalid_opcode_handler(stack_frame: InterruptStackFrame) {
    if stack_frame.code_segment.rpl() == PrivilegeLevel::Ring3 {
        let rip = stack_frame.instruction_pointer.as_u64();
        serial_println!(
            "[ranel] SANDBOX KILLED: Invalid Opcode in Ring 3 at rip={:#x}",
            rip
        );
        crate::audit::emit_and_exit(
            "security_fault",
            139,
            Some(("invalid_opcode", rip, 0)),
            QemuExitCode::SecurityFault,
        );
    }

    serial_println!("[ranel] KERNEL EXCEPTION: INVALID OPCODE\n{:#?}", stack_frame);
    exit_qemu(QemuExitCode::KernelPanic);
}
