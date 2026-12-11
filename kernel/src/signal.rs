use spin::Mutex;

use crate::qemu::{exit_qemu, QemuExitCode};
use crate::serial_println;
use crate::syscall::{SyscallFrame, USER_ADDR_MAX, USER_ADDR_MIN};

const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;

const SIGKILL: u64 = 9;
const SIGCHLD: u64 = 17;
const SIGSTOP: u64 = 19;
const SIGURG: u64 = 23;
const SIGWINCH: u64 = 28;

const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const SIG_SETMASK: u64 = 2;

const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

#[derive(Clone, Copy)]
struct SigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

impl SigAction {
    const fn default_action() -> Self {
        Self {
            handler: SIG_DFL,
            flags: 0,
            restorer: 0,
            mask: 0,
        }
    }
}

struct SignalState {
    actions: [SigAction; 65],
    blocked: u64,
}

impl SignalState {
    const fn new() -> Self {
        Self {
            actions: [SigAction::default_action(); 65],
            blocked: 0,
        }
    }
}

static SIGNALS: Mutex<SignalState> = Mutex::new(SignalState::new());

pub fn init() {
    let mut state = SIGNALS.lock();
    state.actions = [SigAction::default_action(); 65];
    state.blocked = 0;
}

fn valid_user_range(ptr: u64, len: u64) -> bool {
    let Some(end) = ptr.checked_add(len) else {
        return false;
    };
    ptr >= USER_ADDR_MIN && end <= USER_ADDR_MAX
}

pub fn sys_rt_sigaction(sig: u64, act_ptr: u64, oldact_ptr: u64) -> i64 {
    if sig == 0 || sig > 64 {
        return EINVAL;
    }
    if act_ptr != 0 && (sig == SIGKILL || sig == SIGSTOP) {
        return EINVAL;
    }

    let mut state = SIGNALS.lock();
    if oldact_ptr != 0 {
        if !valid_user_range(oldact_ptr, 32) {
            return EFAULT;
        }
        let cur = state.actions[sig as usize];
        unsafe {
            *(oldact_ptr as *mut u64) = cur.handler;
            *((oldact_ptr + 8) as *mut u64) = cur.flags;
            *((oldact_ptr + 16) as *mut u64) = cur.restorer;
            *((oldact_ptr + 24) as *mut u64) = cur.mask;
        }
    }

    if act_ptr != 0 {
        if !valid_user_range(act_ptr, 32) {
            return EFAULT;
        }
        let new_act = unsafe {
            SigAction {
                handler: *(act_ptr as *const u64),
                flags: *((act_ptr + 8) as *const u64),
                restorer: *((act_ptr + 16) as *const u64),
                mask: *((act_ptr + 24) as *const u64),
            }
        };
        state.actions[sig as usize] = new_act;
    }

    0
}

pub fn sys_rt_sigprocmask(how: u64, set_ptr: u64, oldset_ptr: u64) -> i64 {
    let mut state = SIGNALS.lock();
    if oldset_ptr != 0 {
        if !valid_user_range(oldset_ptr, 8) {
            return EFAULT;
        }
        unsafe {
            *(oldset_ptr as *mut u64) = state.blocked;
        }
    }

    if set_ptr != 0 {
        if !valid_user_range(set_ptr, 8) {
            return EFAULT;
        }
        let set = unsafe { *(set_ptr as *const u64) };
        let unmaskable = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));
        match how {
            SIG_BLOCK => state.blocked = (state.blocked | set) & !unmaskable,
            SIG_UNBLOCK => state.blocked &= !set,
            SIG_SETMASK => state.blocked = set & !unmaskable,
            _ => return EINVAL,
        }
    }

    0
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UserSignalFrame {
    pub ret_addr: u64,
    pub saved_mask: u64,
    pub saved_regs: SyscallFrame,
}

pub fn deliver_signal(frame: &mut SyscallFrame, sig: u64) -> i64 {
    if sig == 0 {
        return 0;
    }
    if sig > 64 {
        return EINVAL;
    }
    if sig == SIGKILL {
        serial_println!("[ranel] guest killed by SIGKILL");
        exit_qemu(QemuExitCode::GuestFailed);
    }

    let (action, old_mask) = {
        let state = SIGNALS.lock();
        (state.actions[sig as usize], state.blocked)
    };

    if action.handler == SIG_IGN {
        return 0;
    }
    if action.handler == SIG_DFL {
        if sig == SIGCHLD || sig == SIGURG || sig == SIGWINCH {
            return 0;
        }
        serial_println!("[ranel] guest terminated by signal {}", sig);
        exit_qemu(QemuExitCode::GuestFailed);
    }

    if action.handler < USER_ADDR_MIN
        || action.handler >= USER_ADDR_MAX
        || action.restorer < USER_ADDR_MIN
        || action.restorer >= USER_ADDR_MAX
    {
        return EINVAL;
    }

    let mut saved = *frame;
    saved.rax = 0;

    let frame_size = core::mem::size_of::<UserSignalFrame>() as u64;
    let raw_sp = frame.rsp.saturating_sub(128).saturating_sub(frame_size);
    let sig_rsp = (raw_sp & !0xFu64).saturating_sub(8);
    if !valid_user_range(sig_rsp, frame_size) {
        return EFAULT;
    }

    let user_frame = UserSignalFrame {
        ret_addr: action.restorer,
        saved_mask: old_mask,
        saved_regs: saved,
    };
    unsafe {
        *(sig_rsp as *mut UserSignalFrame) = user_frame;
    }

    {
        let mut state = SIGNALS.lock();
        let unmaskable = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));
        state.blocked = (old_mask | action.mask) & !unmaskable;
    }

    frame.rcx = action.handler;
    frame.rdi = sig;
    frame.rsi = 0;
    frame.rdx = 0;
    frame.rsp = sig_rsp;
    frame.rax = 0;
    0
}

pub fn sys_rt_sigreturn(frame: &mut SyscallFrame) {
    let payload_len = 8u64 + core::mem::size_of::<SyscallFrame>() as u64;
    if !valid_user_range(frame.rsp, payload_len) {
        serial_println!("[ranel] SANDBOX KILLED: Invalid rt_sigreturn stack");
        exit_qemu(QemuExitCode::SecurityFault);
    }

    let saved_mask = unsafe { *(frame.rsp as *const u64) };
    let saved_regs = unsafe { *((frame.rsp + 8) as *const SyscallFrame) };

    if saved_regs.rcx < USER_ADDR_MIN
        || saved_regs.rcx >= USER_ADDR_MAX
        || saved_regs.rsp < USER_ADDR_MIN
        || saved_regs.rsp >= USER_ADDR_MAX
    {
        serial_println!("[ranel] SANDBOX KILLED: Invalid rt_sigreturn target");
        exit_qemu(QemuExitCode::SecurityFault);
    }

    {
        let mut state = SIGNALS.lock();
        let unmaskable = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));
        state.blocked = saved_mask & !unmaskable;
    }

    *frame = saved_regs;
    frame.r11 = (frame.r11 & 0x003F_FFFF) | 0x202;
}
