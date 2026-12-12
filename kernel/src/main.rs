#![no_std]
#![no_main]
#![feature(abi_x86_interrupt)]

extern crate alloc;

mod allocator;
mod apic;
mod audit;
mod elf;
mod fb;
mod fw_cfg;
mod gdt;
mod hardening;
mod input;
mod inspect;
mod interrupts;
mod ipc;
mod memory;
mod pe;
mod qemu;
mod sandbox;
mod sched;
mod serial;
mod signal;
mod smp;
mod syscall;
mod timer;
mod usercopy;
mod usermode;
mod vfs;
mod win32;
mod wingui;
mod winreg;
mod wow64;

use alloc::{boxed::Box, string::String, vec::Vec};
use bootloader_api::config::Mapping;
use bootloader_api::{entry_point, BootInfo, BootloaderConfig};
use core::fmt::Write;
use core::panic::PanicInfo;
use qemu::{exit_qemu, QemuExitCode};
use uart_16550::SerialPort;
use x86_64::registers::control::{Cr0, Cr0Flags, Cr4, Cr4Flags};
use x86_64::VirtAddr;

pub static BOOTLOADER_CONFIG: BootloaderConfig = {
    let mut config = BootloaderConfig::new_default();
    config.mappings.physical_memory = Some(Mapping::Dynamic);
    config
};

entry_point!(kernel_main, config = &BOOTLOADER_CONFIG);

fn enable_sse() {
    unsafe {
        Cr0::update(|flags| {
            flags.remove(Cr0Flags::EMULATE_COPROCESSOR);
            flags.insert(Cr0Flags::MONITOR_COPROCESSOR);
        });
        Cr4::update(|flags| {
            flags.insert(Cr4Flags::OSFXSR | Cr4Flags::OSXMMEXCPT_ENABLE);
        });
    }
}

fn kernel_main(boot_info: &'static mut BootInfo) -> ! {
    enable_sse();
    let (smep, smap) = hardening::enable_cpu_protections();
    serial_println!("[ranel] kernel booted (Phase 12)");
    serial_println!("[ranel] CPU protections: SMEP={}, SMAP={}", smep, smap);

    gdt::init();
    interrupts::init_idt();
    timer::init_timer();
    serial_println!("[ranel] GDT, IDT, and timer initialized");

    x86_64::instructions::interrupts::int3();
    serial_println!("[ranel] IDT breakpoint self-test passed");

    let phys_mem_offset = VirtAddr::new(
        boot_info
            .physical_memory_offset
            .into_option()
            .expect("physical_memory_offset not mapped"),
    );

    let mut mapper = unsafe { memory::init(phys_mem_offset) };
    let mut frame_allocator =
        unsafe { memory::BootInfoFrameAllocator::init(&boot_info.memory_regions) };
    fb::init(boot_info.framebuffer.as_mut(), &mapper);
    input::init();

    let usable_mib = frame_allocator.usable_bytes() / (1024 * 1024);
    serial_println!(
        "[ranel] usable RAM: {} MiB ({} regions)",
        usable_mib,
        boot_info.memory_regions.len()
    );

    allocator::init_heap(&mut mapper, &mut frame_allocator).expect("heap initialization failed");
    serial_println!(
        "[ranel] heap initialized ({} KiB, {} frames allocated)",
        allocator::HEAP_SIZE / 1024,
        frame_allocator.allocated_frames()
    );

    let boxed = Box::new(42u64);
    assert_eq!(*boxed, 42);

    let mut nums = Vec::new();
    for i in 1..=100u64 {
        nums.push(i);
    }
    let vec_sum: u64 = nums.iter().sum();
    assert_eq!(vec_sum, 5050);

    let msg = String::from("ranel sandbox heap ok");
    serial_println!(
        "[ranel] heap self-test passed: box={}, vec_sum={}, msg=\"{}\"",
        *boxed,
        vec_sum,
        msg
    );

    syscall::init();
    signal::init();
    serial_println!("[ranel] syscall/sysret and signal subsystem initialized");

    smp::init(
        boot_info.rsdp_addr.into_option(),
        &mut mapper,
        &mut frame_allocator,
        phys_mem_offset,
    );

    if fw_cfg::is_present()
        && fw_cfg::has_file("opt/ranel.snapshot-mode")
        && !fw_cfg::has_file("opt/ranel.payload")
    {
        serial_println!("[ranel] SNAPSHOT-READY");
        while !fw_cfg::has_file("opt/ranel.payload") {
            core::hint::spin_loop();
        }
    }

    let fw_payload = fw_cfg::load_file_mapped(
        "opt/ranel.payload",
        &mut mapper,
        &mut frame_allocator,
        phys_mem_offset,
    );
    let ramdisk_opt: Option<&'static [u8]> = if fw_payload.is_some() {
        serial_println!(
            "[ranel] loaded RNL2 payload via fw_cfg DMA ({} bytes)",
            fw_payload.unwrap().len()
        );
        fw_payload
    } else if let Some(ramdisk_addr) = boot_info.ramdisk_addr.into_option() {
        if boot_info.ramdisk_len > 0 {
            Some(unsafe {
                core::slice::from_raw_parts(
                    ramdisk_addr as *const u8,
                    boot_info.ramdisk_len as usize,
                )
            })
        } else {
            None
        }
    } else {
        None
    };

    if let Some(ramdisk_bytes) = ramdisk_opt {
        {
            let cfg = sandbox::parse_ramdisk(ramdisk_bytes).expect("invalid ramdisk");
            let is_pe = cfg.elf_bytes.starts_with(b"MZ");
            sandbox::set_deterministic(cfg.deterministic);
            hardening::configure(cfg.policy, cfg.no_rwx);
            inspect::init(cfg.inspect, cfg.allow_unknown_apis, cfg.stealth);
            fb::set_screenshot_enabled(cfg.screenshot);
            wingui::init();
            winreg::init();
            win32::reset_runtime();
            pe::reset_modules();
            let audit_fmt = match pe::detect_pe_bitness(cfg.elf_bytes) {
                Some(true) => "pe32",
                Some(false) => "pe32+",
                None => {
                    if is_pe {
                        "pe32+"
                    } else {
                        "elf64"
                    }
                }
            };
            audit::init(cfg.audit, audit_fmt);
            serial_println!(
                "[ranel] sandbox limits: timeout={} ms, ram={} KiB, policy={}, no_rwx={}, deterministic={}",
                cfg.timeout_ms,
                cfg.ram_limit_bytes / 1024,
                cfg.policy.as_str(),
                cfg.no_rwx,
                cfg.deterministic
            );
            serial_println!(
                "[ranel] loading guest binary ({} bytes)...",
                cfg.elf_bytes.len()
            );

            vfs::init(cfg.ram_limit_bytes);
            vfs::set_stdin(cfg.stdin_bytes);
            for m in &cfg.mounts {
                vfs::mount_file(&m.guest_path, m.data, m.readonly);
            }
            vfs::set_exports(&cfg.exports);

            let (entry_point, user_stack_top, initial_pages, max_vaddr, is_compat32) =
                if is_pe {
                    let loaded = pe::load_pe(
                        cfg.elf_bytes,
                        &mut mapper,
                        &mut frame_allocator,
                        phys_mem_offset,
                        cfg.ram_limit_bytes,
                    )
                    .expect("failed to load guest PE");
                    if loaded.is_32bit {
                        let wow_pages = wow64::setup_runtime_32(
                            &mut mapper,
                            &mut frame_allocator,
                            phys_mem_offset,
                            loaded.load_base,
                            loaded.tls_block_addr,
                            &cfg.argv,
                            &cfg.env,
                        )
                        .expect("failed to initialize WoW64 runtime");
                        let user_esp = usermode::prepare_windows_stack_32(
                            &mut mapper,
                            &mut frame_allocator,
                            phys_mem_offset,
                        )
                        .expect("failed to map WoW64 user stack");
                        serial_println!(
                            "[ranel] entering Ring 3 (PE32 WoW64) at {:#x} (esp {:#x}, {} PE pages, {} imports)",
                            loaded.entry_point,
                            user_esp,
                            loaded.pages_mapped,
                            loaded.imports_resolved
                        );
                        (
                            loaded.entry_point,
                            user_esp,
                            loaded.pages_mapped + wow_pages + usermode::USER_STACK_PAGES,
                            loaded.max_vaddr,
                            true,
                        )
                    } else {
                        let win32_pages = win32::setup_runtime(
                            &mut mapper,
                            &mut frame_allocator,
                            phys_mem_offset,
                            loaded.load_base,
                            loaded.tls_block_addr,
                            &cfg.argv,
                            &cfg.env,
                        )
                        .expect("failed to initialize Win32 runtime");
                        win32::set_entry_point(loaded.entry_point);
                        let start_addr = if loaded.has_boot_callbacks {
                            win32::WIN32_ENTRY_BOOT_STUB_ADDR
                        } else {
                            loaded.entry_point
                        };
                        let user_rsp = usermode::prepare_windows_stack(
                            &mut mapper,
                            &mut frame_allocator,
                            phys_mem_offset,
                        )
                        .expect("failed to map Windows user stack");
                        serial_println!(
                            "[ranel] entering Ring 3 (PE32+) at {:#x} (stack {:#x}, {} PE pages, {} imports)",
                            loaded.entry_point,
                            user_rsp,
                            loaded.pages_mapped,
                            loaded.imports_resolved
                        );
                        (
                            start_addr,
                            user_rsp,
                            loaded.pages_mapped + win32_pages + usermode::USER_STACK_PAGES,
                            loaded.max_vaddr,
                            false,
                        )
                    }
                } else {
                    sandbox::set_main_elf_bytes(cfg.elf_bytes);
                    let loaded = elf::load_elf(
                        cfg.elf_bytes,
                        &mut mapper,
                        &mut frame_allocator,
                        phys_mem_offset,
                        cfg.ram_limit_bytes,
                    )
                    .expect("failed to load guest ELF");
                    let user_rsp = usermode::prepare_user_stack(
                        &mut mapper,
                        &mut frame_allocator,
                        phys_mem_offset,
                        &loaded,
                        &cfg.argv,
                        &cfg.env,
                        cfg.deterministic,
                    )
                    .expect("failed to map user stack");
                    serial_println!(
                        "[ranel] entering Ring 3 (ELF64) at {:#x} (stack {:#x}, {} ELF pages)",
                        loaded.entry_point,
                        user_rsp,
                        loaded.pages_mapped
                    );
                    (
                        loaded.entry_point,
                        user_rsp,
                        loaded.pages_mapped + usermode::USER_STACK_PAGES,
                        loaded.max_vaddr,
                        false,
                    )
                };

            sandbox::init_runtime(
                mapper,
                frame_allocator,
                phys_mem_offset,
                cfg.ram_limit_bytes,
                initial_pages,
                max_vaddr,
            );
            timer::arm_timeout(cfg.timeout_ms);
            {
                let (cr3_frame, _) = x86_64::registers::control::Cr3::read();
                let fs_base = unsafe { x86_64::registers::model_specific::Msr::new(0xC000_0100).read() };
                let gs_base = unsafe { x86_64::registers::model_specific::Msr::new(0xC000_0101).read() };
                sched::init(cr3_frame.start_address().as_u64(), fs_base, gs_base);
            }
            serial_println!("---RANEL-GUEST-START---");
            unsafe {
                if is_compat32 {
                    usermode::enter_usermode_compat32(entry_point as u32, user_stack_top as u32);
                } else {
                    usermode::enter_usermode(entry_point, user_stack_top);
                }
            }
        }
    }

    serial_println!("[ranel] no guest ELF provided; exiting cleanly");
    exit_qemu(QemuExitCode::Success);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let mut serial = unsafe { SerialPort::new(0x3F8) };
    serial.init();
    let _ = writeln!(serial, "[ranel] PANIC: {}", info);
    exit_qemu(QemuExitCode::KernelPanic);
}
