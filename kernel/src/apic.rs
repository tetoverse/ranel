use core::arch::x86_64::{__cpuid, _rdtsc};
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use x86_64::instructions::port::Port;
use x86_64::registers::model_specific::Msr;

use crate::serial_println;
use crate::timer;

const IA32_APIC_BASE: u32 = 0x1B;
const MSR_X2APIC_ID: u32 = 0x802;
const MSR_X2APIC_EOI: u32 = 0x80B;
const MSR_X2APIC_SVR: u32 = 0x80F;
const MSR_X2APIC_ICR: u32 = 0x830;
const MSR_X2APIC_LVT_TIMER: u32 = 0x832;
const MSR_X2APIC_TIMER_INIT: u32 = 0x838;
const MSR_X2APIC_TIMER_CUR: u32 = 0x839;
const MSR_X2APIC_TIMER_DIV: u32 = 0x83E;

const APIC_BASE_ENABLE: u64 = 1 << 11;
const APIC_BASE_X2APIC: u64 = 1 << 10;

static X2APIC_ACTIVE: AtomicBool = AtomicBool::new(false);
static BSP_APIC_ID: AtomicU32 = AtomicU32::new(0);
static TSC_TICKS_PER_US: AtomicU64 = AtomicU64::new(0);

#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    unsafe { Msr::new(msr).read() }
}

#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    unsafe { Msr::new(msr).write(val) };
}

pub fn init() -> bool {
    let leaf1 = __cpuid(1);
    let has_x2apic = (leaf1.ecx & (1 << 21)) != 0;
    if !has_x2apic {
        serial_println!("[ranel] x2APIC not advertised by CPUID; using legacy 8259 PIC + PIT");
        return false;
    }

    unsafe {
        let base = rdmsr(IA32_APIC_BASE);
        wrmsr(IA32_APIC_BASE, base | APIC_BASE_ENABLE | APIC_BASE_X2APIC);
        wrmsr(MSR_X2APIC_SVR, 0x1FF);
        wrmsr(MSR_X2APIC_TIMER_DIV, 0x3); // Divide by 16

        let bsp_id = rdmsr(MSR_X2APIC_ID) as u32;
        BSP_APIC_ID.store(bsp_id, Ordering::Relaxed);

        // Calibrate LAPIC timer + TSC against PIT channel 2 over a 10 ms gate (11932 ticks)
        let mut ppi = Port::<u8>::new(0x61);
        let mut pit_cmd = Port::<u8>::new(0x43);
        let mut pit_ch2 = Port::<u8>::new(0x42);

        let cur_61 = ppi.read();
        ppi.write((cur_61 & 0xFC) | 0x01); // Gate=1, speaker=0
        pit_cmd.write(0xB0); // Ch2, lobyte/hibyte, mode 0 (interrupt on terminal count)
        let div: u16 = 11932; // ~10 ms
        pit_ch2.write((div & 0xFF) as u8);
        pit_ch2.write((div >> 8) as u8);

        // Pulse gate low->high to reload counter cleanly
        let g = ppi.read() & 0xFC;
        ppi.write(g);
        ppi.write(g | 0x01);

        wrmsr(MSR_X2APIC_LVT_TIMER, 0x10000); // Masked during calibration
        wrmsr(MSR_X2APIC_TIMER_INIT, 0xFFFF_FFFF);
        let tsc_start = _rdtsc();

        while (ppi.read() & 0x20) == 0 {
            spin_loop();
        }

        let lapic_cur = rdmsr(MSR_X2APIC_TIMER_CUR) as u32;
        let tsc_end = _rdtsc();
        wrmsr(MSR_X2APIC_TIMER_INIT, 0);

        let lapic_elapsed = 0xFFFF_FFFFu32.saturating_sub(lapic_cur) as u64;
        let lapic_per_ms = (lapic_elapsed / 10).max(1);
        let tsc_per_us = (tsc_end.saturating_sub(tsc_start) / 10_000).max(1);

        TSC_TICKS_PER_US.store(tsc_per_us, Ordering::Relaxed);

        // Arm periodic 1000 Hz (1 ms) LAPIC timer on TIMER_VECTOR
        wrmsr(
            MSR_X2APIC_LVT_TIMER,
            0x20000 | (timer::TIMER_VECTOR as u64),
        );
        wrmsr(MSR_X2APIC_TIMER_INIT, lapic_per_ms);
        X2APIC_ACTIVE.store(true, Ordering::Release);

        serial_println!(
            "[ranel] x2APIC 1000 Hz timer active (BSP ID={}, lapic_ms={}, tsc_mhz={})",
            bsp_id,
            lapic_per_ms,
            tsc_per_us
        );
    }

    true
}

pub fn enable_ap_x2apic() {
    unsafe {
        let base = rdmsr(IA32_APIC_BASE);
        wrmsr(IA32_APIC_BASE, base | APIC_BASE_ENABLE | APIC_BASE_X2APIC);
        wrmsr(MSR_X2APIC_SVR, 0x1FF);
        wrmsr(MSR_X2APIC_LVT_TIMER, 0x10000); // Keep AP timer masked
    }
}

pub fn is_active() -> bool {
    X2APIC_ACTIVE.load(Ordering::Acquire)
}

#[inline]
pub fn eoi() {
    unsafe { wrmsr(MSR_X2APIC_EOI, 0) };
}

pub fn bsp_apic_id() -> u32 {
    BSP_APIC_ID.load(Ordering::Relaxed)
}

pub fn tsc_ticks_per_us() -> u64 {
    TSC_TICKS_PER_US.load(Ordering::Relaxed)
}

pub fn send_init_ipi(target_apic_id: u32) {
    let val = ((target_apic_id as u64) << 32) | 0x0000_4500;
    unsafe { wrmsr(MSR_X2APIC_ICR, val) };
}

pub fn send_sipi(target_apic_id: u32, vector_page: u8) {
    let val = ((target_apic_id as u64) << 32) | 0x0000_4600 | (vector_page as u64);
    unsafe { wrmsr(MSR_X2APIC_ICR, val) };
}

pub fn busy_wait_us(us: u64) {
    let per_us = TSC_TICKS_PER_US.load(Ordering::Relaxed).max(1000);
    let target = unsafe { _rdtsc() }.saturating_add(us.saturating_mul(per_us));
    while unsafe { _rdtsc() } < target {
        spin_loop();
    }
}
