use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use spin::Mutex;

use crate::hardening;
use crate::qemu::{exit_qemu, QemuExitCode};
use crate::serial_println;

static ENABLED: AtomicBool = AtomicBool::new(false);
static SYSCALLS_TOTAL: AtomicU64 = AtomicU64::new(0);
static SYSCALLS_BLOCKED: AtomicU64 = AtomicU64::new(0);
static POLICY_DENIALS: AtomicU64 = AtomicU64::new(0);
static FORMAT: Mutex<&'static str> = Mutex::new("elf64");
static SYSCALL_COUNTS: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());

pub fn init(enabled: bool, format: &'static str) {
    ENABLED.store(enabled, Ordering::Relaxed);
    SYSCALLS_TOTAL.store(0, Ordering::Relaxed);
    SYSCALLS_BLOCKED.store(0, Ordering::Relaxed);
    POLICY_DENIALS.store(0, Ordering::Relaxed);
    *FORMAT.lock() = format;
    SYSCALL_COUNTS.lock().clear();
}

pub fn record_syscall(num: u64) {
    SYSCALLS_TOTAL.fetch_add(1, Ordering::Relaxed);
    if ENABLED.load(Ordering::Relaxed) {
        let mut counts = SYSCALL_COUNTS.lock();
        *counts.entry(num).or_insert(0) += 1;
    }
}

pub fn record_blocked() {
    SYSCALLS_BLOCKED.fetch_add(1, Ordering::Relaxed);
}

pub fn record_policy_denial() {
    POLICY_DENIALS.fetch_add(1, Ordering::Relaxed);
}

pub fn emit_and_exit(
    outcome: &str,
    exit_code: u32,
    fault: Option<(&str, u64, u64)>,
    qemu_code: QemuExitCode,
) -> ! {
    if ENABLED.load(Ordering::Relaxed) {
        let format_str = *FORMAT.lock();
        let elapsed_ms = crate::timer::elapsed_ms();
        let peak_ram_kib = crate::sandbox::peak_guest_kib();
        let tmpfs_written = crate::vfs::total_bytes_written();
        let smep = hardening::smep_enabled();
        let smap = hardening::smap_enabled();
        let policy = hardening::policy().as_str();
        let no_rwx = hardening::no_rwx();
        let syscalls_total = SYSCALLS_TOTAL.load(Ordering::Relaxed);
        let syscalls_blocked = SYSCALLS_BLOCKED.load(Ordering::Relaxed);
        let policy_denials = POLICY_DENIALS.load(Ordering::Relaxed);

        let fault_json = match fault {
            Some((kind, rip, addr)) => {
                format!("{{\"kind\":\"{}\",\"rip\":\"{:#x}\",\"addr\":\"{:#x}\"}}", kind, rip, addr)
            }
            None => String::from("null"),
        };

        let counts_entries: Vec<String> = {
            let counts = SYSCALL_COUNTS.lock();
            counts
                .iter()
                .map(|(k, v)| format!("\"{}\":{}", k, v))
                .collect()
        };
        let counts_json = format!("{{{}}}", counts_entries.join(","));

        serial_println!(
            "---RANEL-AUDIT-JSON {{\"format\":\"{}\",\"outcome\":\"{}\",\"exit_code\":{},\"elapsed_ms\":{},\"peak_ram_kib\":{},\"tmpfs_written_bytes\":{},\"smep\":{},\"smap\":{},\"policy\":\"{}\",\"no_rwx\":{},\"syscalls_total\":{},\"syscalls_blocked\":{},\"policy_denials\":{},\"fault\":{},\"syscall_counts\":{}}}---",
            format_str,
            outcome,
            exit_code,
            elapsed_ms,
            peak_ram_kib,
            tmpfs_written,
            smep,
            smap,
            policy,
            no_rwx,
            syscalls_total,
            syscalls_blocked,
            policy_denials,
            fault_json,
            counts_json
        );
    }

    crate::inspect::emit_report();
    crate::fb::emit_screenshot_if_enabled();
    exit_qemu(qemu_code);
}
