use spin::Mutex;

use crate::qemu::QemuExitCode;
use crate::serial_println;
use crate::syscall::{SyscallFrame, USER_ADDR_MAX, USER_ADDR_MIN};
use crate::usercopy::{read_user_val, valid_user_range, write_user_val};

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

#[repr(C)]
#[derive(Clone, Copy)]
struct KernelSigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

impl KernelSigAction {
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
    actions: [KernelSigAction; 65],
    blocked: u64,
}

impl SignalState {
    const fn new() -> Self {
        Self {
            actions: [KernelSigAction::default_action(); 65],
            blocked: 0,
        }
    }
}

static SIGNALS: Mutex<SignalState> = Mutex::new(SignalState::new());

pub fn init() {
    let mut state = SIGNALS.lock();
    state.actions = [KernelSigAction::default_action(); 65];
    state.blocked = 0;
}

pub fn sys_rt_sigaction(sig: u64, act_ptr: u64, oldact_ptr: u64) -> i64 {
    if sig == 0 || sig > 64 {
        return EINVAL;
    }
    if act_ptr != 0 && (sig == SIGKILL || sig == SIGSTOP) {
        return EINVAL;
    }

    let old_action = { SIGNALS.lock().actions[sig as usize] };
    if oldact_ptr != 0 {
        if let Err(e) = write_user_val(oldact_ptr, &old_action) {
            return e;
        }
    }

    if act_ptr != 0 {
        let new_act = match read_user_val::<KernelSigAction>(act_ptr) {
            Ok(a) => a,
            Err(e) => return e,
        };
        SIGNALS.lock().actions[sig as usize] = new_act;
    }

    0
}

pub fn sys_rt_sigprocmask(how: u64, set_ptr: u64, oldset_ptr: u64) -> i64 {
    let old_blocked = { SIGNALS.lock().blocked };
    if oldset_ptr != 0 {
        if let Err(e) = write_user_val(oldset_ptr, &old_blocked) {
            return e;
        }
    }

    if set_ptr != 0 {
        let set = match read_user_val::<u64>(set_ptr) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let unmaskable = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));
        let mut state = SIGNALS.lock();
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
        crate::audit::emit_and_exit("killed_sigkill", 1, None, QemuExitCode::GuestFailed);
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
        crate::audit::emit_and_exit("killed_signal", 1, None, QemuExitCode::GuestFailed);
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
    if let Err(e) = write_user_val(sig_rsp, &user_frame) {
        return e;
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
    let Ok(saved_mask) = read_user_val::<u64>(frame.rsp) else {
        serial_println!("[ranel] SANDBOX KILLED: Invalid rt_sigreturn stack");
        crate::audit::emit_and_exit(
            "security_fault",
            139,
            Some(("sigreturn_fault", frame.rcx, frame.rsp)),
            QemuExitCode::SecurityFault,
        );
    };
    let Ok(saved_regs) = read_user_val::<SyscallFrame>(frame.rsp + 8) else {
        serial_println!("[ranel] SANDBOX KILLED: Invalid rt_sigreturn frame");
        crate::audit::emit_and_exit(
            "security_fault",
            139,
            Some(("sigreturn_fault", frame.rcx, frame.rsp)),
            QemuExitCode::SecurityFault,
        );
    };

    if saved_regs.rcx < USER_ADDR_MIN
        || saved_regs.rcx >= USER_ADDR_MAX
        || saved_regs.rsp < USER_ADDR_MIN
        || saved_regs.rsp >= USER_ADDR_MAX
    {
        serial_println!("[ranel] SANDBOX KILLED: Invalid rt_sigreturn target");
        crate::audit::emit_and_exit(
            "security_fault",
            139,
            Some(("sigreturn_target", saved_regs.rcx, saved_regs.rsp)),
            QemuExitCode::SecurityFault,
        );
    }

    {
        let mut state = SIGNALS.lock();
        let unmaskable = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));
        state.blocked = saved_mask & !unmaskable;
    }

    *frame = saved_regs;
    frame.r11 = (frame.r11 & 0x003F_FFFF) | 0x202;
}
