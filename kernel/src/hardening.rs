use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use x86_64::registers::control::{Cr4, Cr4Flags};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SyscallPolicy {
    Default = 0,
    Strict = 1,
    ReadOnly = 2,
}

impl SyscallPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            SyscallPolicy::Default => "default",
            SyscallPolicy::Strict => "strict",
            SyscallPolicy::ReadOnly => "readonly",
        }
    }
}

static SMEP_ENABLED: AtomicBool = AtomicBool::new(false);
static SMAP_ENABLED: AtomicBool = AtomicBool::new(false);
static NO_RWX: AtomicBool = AtomicBool::new(false);
static POLICY: AtomicU8 = AtomicU8::new(0);

pub fn enable_cpu_protections() -> (bool, bool) {
    let max_leaf = core::arch::x86_64::__cpuid(0).eax;
    let (has_smep, has_smap) = if max_leaf >= 7 {
        let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
        ((leaf7.ebx & (1 << 7)) != 0, (leaf7.ebx & (1 << 20)) != 0)
    } else {
        (false, false)
    };

    unsafe {
        Cr4::update(|flags| {
            if has_smep {
                flags.insert(Cr4Flags::SUPERVISOR_MODE_EXECUTION_PROTECTION);
            }
            if has_smap {
                flags.insert(Cr4Flags::SUPERVISOR_MODE_ACCESS_PREVENTION);
            }
        });
    }

    SMEP_ENABLED.store(has_smep, Ordering::Relaxed);
    SMAP_ENABLED.store(has_smap, Ordering::Relaxed);
    (has_smep, has_smap)
}

pub fn smep_enabled() -> bool {
    SMEP_ENABLED.load(Ordering::Relaxed)
}

pub fn smap_enabled() -> bool {
    SMAP_ENABLED.load(Ordering::Relaxed)
}

pub fn configure(policy: SyscallPolicy, no_rwx: bool) {
    POLICY.store(policy as u8, Ordering::Relaxed);
    NO_RWX.store(no_rwx, Ordering::Relaxed);
}

pub fn policy() -> SyscallPolicy {
    match POLICY.load(Ordering::Relaxed) {
        1 => SyscallPolicy::Strict,
        2 => SyscallPolicy::ReadOnly,
        _ => SyscallPolicy::Default,
    }
}

pub fn no_rwx() -> bool {
    NO_RWX.load(Ordering::Relaxed)
}

pub fn allows_fs_write() -> bool {
    policy() == SyscallPolicy::Default
}

pub fn allows_exec_mmap() -> bool {
    policy() != SyscallPolicy::Strict
}
