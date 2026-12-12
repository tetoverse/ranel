use core::arch::x86_64::_rdtsc;
use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::instructions::port::Port;

use crate::qemu::QemuExitCode;
use crate::serial_println;

pub const PIC_1_OFFSET: u8 = 32;
pub const PIC_2_OFFSET: u8 = 40;
pub const TIMER_VECTOR: u8 = PIC_1_OFFSET;

const PIT_DIVISOR: u16 = 11932; // 1_193_182 Hz / 100 Hz

static TICK_MS_ATOMIC: AtomicU64 = AtomicU64::new(10);
static TICKS: AtomicU64 = AtomicU64::new(0);
static TIMEOUT_TICKS: AtomicU64 = AtomicU64::new(0);
static TIMEOUT_MS: AtomicU64 = AtomicU64::new(0);
static ARM_TSC: AtomicU64 = AtomicU64::new(0);

#[inline]
unsafe fn io_wait() {
    let mut port = Port::<u8>::new(0x80);
    unsafe { port.write(0) };
}

unsafe fn remap_pic(mask1: u8, mask2: u8) {
    let mut pic1_cmd = Port::<u8>::new(0x20);
    let mut pic1_data = Port::<u8>::new(0x21);
    let mut pic2_cmd = Port::<u8>::new(0xA0);
    let mut pic2_data = Port::<u8>::new(0xA1);

    unsafe {
        // ICW1: start initialization in cascade mode
        pic1_cmd.write(0x11);
        io_wait();
        pic2_cmd.write(0x11);
        io_wait();

        // ICW2: remap IRQ vectors to 32..47
        pic1_data.write(PIC_1_OFFSET);
        io_wait();
        pic2_data.write(PIC_2_OFFSET);
        io_wait();

        // ICW3: master has slave at IRQ2, slave cascade identity 2
        pic1_data.write(4);
        io_wait();
        pic2_data.write(2);
        io_wait();

        // ICW4: 8086 mode
        pic1_data.write(0x01);
        io_wait();
        pic2_data.write(0x01);
        io_wait();

        pic1_data.write(mask1);
        pic2_data.write(mask2);
    }
}

pub fn init_timer() {
    unsafe { remap_pic(0xFF, 0xFF) };
    if crate::apic::init() {
        TICK_MS_ATOMIC.store(1, Ordering::Relaxed);
        return;
    }

    TICK_MS_ATOMIC.store(10, Ordering::Relaxed);
    init_pic_and_pit();
}

pub fn init_pic_and_pit() {
    unsafe {
        remap_pic(0xFE, 0xFF);

        // Program PIT channel 0 in square-wave mode at ~100 Hz
        let mut pit_cmd = Port::<u8>::new(0x43);
        let mut pit_ch0 = Port::<u8>::new(0x40);
        pit_cmd.write(0x36);
        pit_ch0.write((PIT_DIVISOR & 0xFF) as u8);
        pit_ch0.write((PIT_DIVISOR >> 8) as u8);
    }
}

pub fn arm_timeout(timeout_ms: u64) {
    TICKS.store(0, Ordering::Relaxed);
    ARM_TSC.store(unsafe { _rdtsc() }, Ordering::Relaxed);
    TIMEOUT_MS.store(timeout_ms, Ordering::Relaxed);
    let tick_ms = TICK_MS_ATOMIC.load(Ordering::Relaxed).max(1);
    let ticks = if timeout_ms == 0 {
        0
    } else {
        timeout_ms.div_ceil(tick_ms).max(1)
    };
    TIMEOUT_TICKS.store(ticks, Ordering::Relaxed);
}

pub fn current_ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

pub fn elapsed_ms() -> u64 {
    TICKS.load(Ordering::Relaxed) * TICK_MS_ATOMIC.load(Ordering::Relaxed)
}

pub fn elapsed_us() -> u64 {
    let tsc_per_us = crate::apic::tsc_ticks_per_us();
    if tsc_per_us > 0 {
        let start = ARM_TSC.load(Ordering::Relaxed);
        if start > 0 {
            let now = unsafe { _rdtsc() };
            return now.saturating_sub(start) / tsc_per_us;
        }
    }
    elapsed_ms().saturating_mul(1000)
}

pub fn send_eoi() {
    if crate::apic::is_active() {
        crate::apic::eoi();
    } else {
        unsafe {
            let mut pic1_cmd = Port::<u8>::new(0x20);
            pic1_cmd.write(0x20);
        }
    }
}

pub fn on_tick() {
    send_eoi();
    let ticks = TICKS.fetch_add(1, Ordering::Relaxed) + 1;
    if (ticks & 3) == 0 {
        crate::input::poll_ps2();
    }
    crate::sched::on_timer_tick(ticks);
    let limit = TIMEOUT_TICKS.load(Ordering::Relaxed);
    if limit > 0 && ticks >= limit {
        serial_println!(
            "[ranel] SANDBOX KILLED: Timeout exceeded ({} ms)",
            TIMEOUT_MS.load(Ordering::Relaxed)
        );
        crate::audit::emit_and_exit("timeout", 124, None, QemuExitCode::Timeout);
    }
}
