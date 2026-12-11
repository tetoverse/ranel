use core::sync::atomic::{AtomicU64, Ordering};
use x86_64::instructions::port::Port;

use crate::qemu::QemuExitCode;
use crate::serial_println;

pub const PIC_1_OFFSET: u8 = 32;
pub const PIC_2_OFFSET: u8 = 40;
pub const TIMER_VECTOR: u8 = PIC_1_OFFSET;
pub const TICK_MS: u64 = 10;

const PIT_DIVISOR: u16 = 11932; // 1_193_182 Hz / 100 Hz

static TICKS: AtomicU64 = AtomicU64::new(0);
static TIMEOUT_TICKS: AtomicU64 = AtomicU64::new(0);
static TIMEOUT_MS: AtomicU64 = AtomicU64::new(0);

#[inline]
unsafe fn io_wait() {
    let mut port = Port::<u8>::new(0x80);
    unsafe { port.write(0) };
}

pub fn init_pic_and_pit() {
    unsafe {
        let mut pic1_cmd = Port::<u8>::new(0x20);
        let mut pic1_data = Port::<u8>::new(0x21);
        let mut pic2_cmd = Port::<u8>::new(0xA0);
        let mut pic2_data = Port::<u8>::new(0xA1);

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

        // Unmask only IRQ0 (PIT timer) on master; mask all on slave
        pic1_data.write(0xFE);
        pic2_data.write(0xFF);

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
    TIMEOUT_MS.store(timeout_ms, Ordering::Relaxed);
    let ticks = if timeout_ms == 0 {
        0
    } else {
        timeout_ms.div_ceil(TICK_MS).max(1)
    };
    TIMEOUT_TICKS.store(ticks, Ordering::Relaxed);
}

pub fn elapsed_ms() -> u64 {
    TICKS.load(Ordering::Relaxed) * TICK_MS
}

pub fn send_eoi() {
    unsafe {
        let mut pic1_cmd = Port::<u8>::new(0x20);
        pic1_cmd.write(0x20);
    }
}

pub fn on_tick() {
    send_eoi();
    let ticks = TICKS.fetch_add(1, Ordering::Relaxed) + 1;
    let limit = TIMEOUT_TICKS.load(Ordering::Relaxed);
    if limit > 0 && ticks >= limit {
        serial_println!(
            "[ranel] SANDBOX KILLED: Timeout exceeded ({} ms)",
            TIMEOUT_MS.load(Ordering::Relaxed)
        );
        crate::audit::emit_and_exit("timeout", 124, None, QemuExitCode::Timeout);
    }
}
