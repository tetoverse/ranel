use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::arch::global_asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::registers::control::Cr3;
use x86_64::registers::model_specific::Msr;
use x86_64::structures::paging::{PhysFrame, Size4KiB};
use x86_64::PhysAddr;

pub const KERNEL_TASK_STACK_SIZE: usize = 32 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Runnable,
    BlockedFutex { addr: u64, bitset: u32 },
    BlockedWait { target_pid: i64 },
    SleepingUntil(u64),
    BlockedSync(u64),
    Zombie(i32),
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CpuContext {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbx: u64,
    pub rbp: u64,
    pub rip: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IrqFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

pub struct Task {
    pub tid: u64,
    pub pid: u64,
    pub ppid: u64,
    pub pgid: u64,
    pub sid: u64,
    pub state: TaskState,
    pub ctx_rsp: u64,
    pub _kernel_stack: Vec<u8>,
    pub kernel_stack_top: u64,
    pub cr3_phys: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub clear_child_tid: u64,
    pub wait_result: Option<(u64, i32)>,
    pub futex_woken: bool,
}

struct SchedState {
    tasks: Vec<Box<Task>>,
    current_idx: usize,
    next_id: u64,
    initialized: bool,
}

impl SchedState {
    const fn new() -> Self {
        Self {
            tasks: Vec::new(),
            current_idx: 0,
            next_id: 2,
            initialized: false,
        }
    }
}

static SCHED: Mutex<SchedState> = Mutex::new(SchedState::new());
static PREEMPT_NEEDED: AtomicBool = AtomicBool::new(false);
static CURRENT_TID: AtomicU64 = AtomicU64::new(1);
static CURRENT_PID: AtomicU64 = AtomicU64::new(1);

global_asm!(
    r#"
.global switch_context
switch_context:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov [rdi], rsp
    mov rsp, rsi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.global fork_ret_trampoline
fork_ret_trampoline:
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
    fn switch_context(old_rsp_ptr: *mut u64, new_rsp: u64);
    fn fork_ret_trampoline();
}

#[inline]
fn read_msr(id: u32) -> u64 {
    unsafe { Msr::new(id).read() }
}

#[inline]
fn write_msr(id: u32, val: u64) {
    unsafe { Msr::new(id).write(val) };
}

fn activate_task_hardware(cr3_phys: u64, kstack_top: u64, fs_base: u64, gs_base: u64) {
    crate::gdt::set_ring0_stack(kstack_top);
    crate::syscall::set_kernel_syscall_rsp(kstack_top);

    let (cur_frame, flags) = Cr3::read();
    if cur_frame.start_address().as_u64() != cr3_phys {
        let new_frame = PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(cr3_phys));
        unsafe { Cr3::write(new_frame, flags) };
    }
    write_msr(0xC000_0100, fs_base);
    write_msr(0xC000_0101, gs_base);
}

pub fn init(cr3_phys: u64, fs_base: u64, gs_base: u64) {
    let mut kstack = vec![0u8; KERNEL_TASK_STACK_SIZE];
    let kstack_top = ((kstack.as_mut_ptr() as u64) + KERNEL_TASK_STACK_SIZE as u64) & !0xFu64;

    let task = Box::new(Task {
        tid: 1,
        pid: 1,
        ppid: 0,
        pgid: 1,
        sid: 1,
        state: TaskState::Runnable,
        ctx_rsp: 0,
        _kernel_stack: kstack,
        kernel_stack_top: kstack_top,
        cr3_phys,
        fs_base,
        gs_base,
        clear_child_tid: 0,
        wait_result: None,
        futex_woken: false,
    });

    let mut st = SCHED.lock();
    st.tasks.clear();
    st.tasks.push(task);
    st.current_idx = 0;
    st.next_id = 2;
    st.initialized = true;
    CURRENT_TID.store(1, Ordering::Relaxed);
    CURRENT_PID.store(1, Ordering::Relaxed);
}

pub fn is_initialized() -> bool {
    SCHED.lock().initialized
}

pub fn current_tid() -> u64 {
    CURRENT_TID.load(Ordering::Relaxed)
}

pub fn current_pid() -> u64 {
    CURRENT_PID.load(Ordering::Relaxed)
}

pub fn current_ppid() -> u64 {
    let st = SCHED.lock();
    if !st.initialized {
        return 0;
    }
    st.tasks[st.current_idx].ppid
}

pub fn current_pgid() -> u64 {
    let st = SCHED.lock();
    if !st.initialized {
        return 1;
    }
    st.tasks[st.current_idx].pgid
}

pub fn current_sid() -> u64 {
    let st = SCHED.lock();
    if !st.initialized {
        return 1;
    }
    st.tasks[st.current_idx].sid
}

pub fn current_cr3() -> u64 {
    let st = SCHED.lock();
    if !st.initialized {
        return Cr3::read().0.start_address().as_u64();
    }
    st.tasks[st.current_idx].cr3_phys
}

pub fn set_current_cr3(cr3_phys: u64) {
    interrupts::without_interrupts(|| {
        let mut st = SCHED.lock();
        if st.initialized {
            let idx = st.current_idx;
            st.tasks[idx].cr3_phys = cr3_phys;
        }
        let (_, flags) = Cr3::read();
        let frame = PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(cr3_phys));
        unsafe { Cr3::write(frame, flags) };
    });
}

pub fn set_current_fs_base(fs_base: u64) {
    interrupts::without_interrupts(|| {
        let mut st = SCHED.lock();
        if st.initialized {
            let idx = st.current_idx;
            st.tasks[idx].fs_base = fs_base;
        }
        write_msr(0xC000_0100, fs_base);
    });
}

pub fn set_clear_child_tid(addr: u64) {
    let mut st = SCHED.lock();
    if st.initialized {
        let idx = st.current_idx;
        st.tasks[idx].clear_child_tid = addr;
    }
}

pub fn clear_child_tid_addr() -> u64 {
    let st = SCHED.lock();
    if st.initialized {
        st.tasks[st.current_idx].clear_child_tid
    } else {
        0
    }
}

pub fn set_pgid(target_pid: u64, new_pgid: u64) -> i64 {
    let mut st = SCHED.lock();
    if !st.initialized {
        return 0;
    }
    let cur_pid = st.tasks[st.current_idx].pid;
    let pid = if target_pid == 0 { cur_pid } else { target_pid };
    let pgid = if new_pgid == 0 { pid } else { new_pgid };
    let mut found = false;
    for t in &mut st.tasks {
        if t.pid == pid {
            t.pgid = pgid;
            found = true;
        }
    }
    if found {
        0
    } else {
        -3 // ESRCH
    }
}

pub fn get_pgid(target_pid: u64) -> i64 {
    let st = SCHED.lock();
    if !st.initialized {
        return 1;
    }
    let cur_pid = st.tasks[st.current_idx].pid;
    let pid = if target_pid == 0 { cur_pid } else { target_pid };
    st.tasks
        .iter()
        .find(|t| t.pid == pid)
        .map(|t| t.pgid as i64)
        .unwrap_or(-3)
}

pub fn setsid() -> i64 {
    let mut st = SCHED.lock();
    if !st.initialized {
        return 1;
    }
    let cur_pid = st.tasks[st.current_idx].pid;
    for t in &mut st.tasks {
        if t.pid == cur_pid {
            t.sid = cur_pid;
            t.pgid = cur_pid;
        }
    }
    cur_pid as i64
}

pub fn getsid(target_pid: u64) -> i64 {
    let st = SCHED.lock();
    if !st.initialized {
        return 1;
    }
    let cur_pid = st.tasks[st.current_idx].pid;
    let pid = if target_pid == 0 { cur_pid } else { target_pid };
    st.tasks
        .iter()
        .find(|t| t.pid == pid)
        .map(|t| t.sid as i64)
        .unwrap_or(-3)
}

pub fn spawn_user_task(
    same_process: bool,
    cr3_phys: u64,
    fs_base: u64,
    gs_base: u64,
    clear_child_tid: u64,
    irq_frame: IrqFrame,
) -> (u64, u64) {
    let mut kstack = vec![0u8; KERNEL_TASK_STACK_SIZE];
    let kstack_top = ((kstack.as_mut_ptr() as u64) + KERNEL_TASK_STACK_SIZE as u64) & !0xFu64;

    let mut sp = kstack_top;
    sp -= core::mem::size_of::<IrqFrame>() as u64;
    unsafe {
        core::ptr::write(sp as *mut IrqFrame, irq_frame);
    }
    sp -= core::mem::size_of::<CpuContext>() as u64;
    unsafe {
        core::ptr::write(
            sp as *mut CpuContext,
            CpuContext {
                rip: fork_ret_trampoline as *const () as u64,
                ..CpuContext::default()
            },
        );
    }

    let mut st = SCHED.lock();
    let tid = st.next_id;
    st.next_id += 1;
    let (pid, ppid, pgid, sid) = {
        let cur = &st.tasks[st.current_idx];
        if same_process {
            (cur.pid, cur.ppid, cur.pgid, cur.sid)
        } else {
            (tid, cur.pid, cur.pgid, cur.sid)
        }
    };

    st.tasks.push(Box::new(Task {
        tid,
        pid,
        ppid,
        pgid,
        sid,
        state: TaskState::Runnable,
        ctx_rsp: sp,
        _kernel_stack: kstack,
        kernel_stack_top: kstack_top,
        cr3_phys,
        fs_base,
        gs_base,
        clear_child_tid,
        wait_result: None,
        futex_woken: false,
    }));

    (tid, pid)
}

pub fn on_timer_tick(now_ticks: u64) {
    if let Some(mut st) = SCHED.try_lock() {
        if !st.initialized {
            return;
        }
        let mut runnable_count = 0usize;
        for t in &mut st.tasks {
            if let TaskState::SleepingUntil(wake_tick) = t.state {
                if now_ticks >= wake_tick {
                    t.state = TaskState::Runnable;
                }
            }
            if t.state == TaskState::Runnable {
                runnable_count += 1;
            }
        }
        if runnable_count > 1 {
            PREEMPT_NEEDED.store(true, Ordering::Relaxed);
        }
    }
}

pub fn should_preempt() -> bool {
    PREEMPT_NEEDED.swap(false, Ordering::Relaxed)
}

fn schedule_inner(block_state: Option<TaskState>) {
    interrupts::without_interrupts(|| {
        loop {
            let switch_plan = {
                let mut st = SCHED.lock();
                if !st.initialized {
                    return;
                }
                let cur_idx = st.current_idx;
                st.tasks[cur_idx].fs_base = read_msr(0xC000_0100);
                st.tasks[cur_idx].gs_base = read_msr(0xC000_0101);
                if let Some(bs) = block_state {
                    st.tasks[cur_idx].state = bs;
                }

                let len = st.tasks.len();
                let mut next_idx = None;
                for off in 1..=len {
                    let cand = (cur_idx + off) % len;
                    if st.tasks[cand].state == TaskState::Runnable {
                        next_idx = Some(cand);
                        break;
                    }
                }

                if let Some(ni) = next_idx {
                    if ni == cur_idx {
                        None
                    } else {
                        st.current_idx = ni;
                        let old_rsp_ptr: *mut u64 = &mut st.tasks[cur_idx].ctx_rsp;
                        let new_rsp = st.tasks[ni].ctx_rsp;
                        let cr3 = st.tasks[ni].cr3_phys;
                        let ktop = st.tasks[ni].kernel_stack_top;
                        let fs = st.tasks[ni].fs_base;
                        let gs = st.tasks[ni].gs_base;
                        let tid = st.tasks[ni].tid;
                        let pid = st.tasks[ni].pid;
                        Some((old_rsp_ptr, new_rsp, cr3, ktop, fs, gs, tid, pid))
                    }
                } else if block_state.is_some() {
                    // Nobody is runnable right now — wait for timer/IRQ interrupt
                    drop(st);
                    interrupts::enable_and_hlt();
                    interrupts::disable();
                    continue;
                } else {
                    None
                }
            };

            if let Some((old_rsp_ptr, new_rsp, cr3, ktop, fs, gs, tid, pid)) = switch_plan {
                CURRENT_TID.store(tid, Ordering::Relaxed);
                CURRENT_PID.store(pid, Ordering::Relaxed);
                activate_task_hardware(cr3, ktop, fs, gs);
                unsafe { switch_context(old_rsp_ptr, new_rsp) };
                break;
            } else {
                break;
            }
        }
    });
}

pub fn yield_now() {
    schedule_inner(None);
}

pub fn sleep_ticks(ticks: u64) {
    let wake = crate::timer::current_ticks().saturating_add(ticks.max(1));
    schedule_inner(Some(TaskState::SleepingUntil(wake)));
}

pub fn block_futex(addr: u64, bitset: u32, timeout_ticks: Option<u64>) -> bool {
    let wake_tick = timeout_ticks.map(|dt| crate::timer::current_ticks().saturating_add(dt.max(1)));
    interrupts::without_interrupts(|| {
        {
            let mut st = SCHED.lock();
            let idx = st.current_idx;
            st.tasks[idx].futex_woken = false;
        }
        loop {
            if let Some(wt) = wake_tick {
                if crate::timer::current_ticks() >= wt {
                    let mut st = SCHED.lock();
                    let idx = st.current_idx;
                    st.tasks[idx].state = TaskState::Runnable;
                    return false;
                }
            }
            {
                let st = SCHED.lock();
                let idx = st.current_idx;
                if st.tasks[idx].futex_woken {
                    return true;
                }
            }
            schedule_inner(Some(TaskState::BlockedFutex { addr, bitset }));
        }
    })
}

pub fn wake_futex(addr: u64, max_wake: usize, bitset: u32) -> usize {
    let mut woken = 0usize;
    let mut st = SCHED.lock();
    for t in &mut st.tasks {
        if woken >= max_wake {
            break;
        }
        if let TaskState::BlockedFutex {
            addr: t_addr,
            bitset: t_bits,
        } = t.state
        {
            if t_addr == addr && (t_bits & bitset) != 0 {
                t.state = TaskState::Runnable;
                t.futex_woken = true;
                woken += 1;
            }
        }
    }
    woken
}

pub fn requeue_futex(addr1: u64, max_wake: usize, addr2: u64, max_requeue: usize) -> usize {
    let mut woken = 0usize;
    let mut requeued = 0usize;
    let mut st = SCHED.lock();
    for t in &mut st.tasks {
        if let TaskState::BlockedFutex {
            addr: t_addr,
            bitset,
        } = t.state
        {
            if t_addr == addr1 {
                if woken < max_wake {
                    t.state = TaskState::Runnable;
                    t.futex_woken = true;
                    woken += 1;
                } else if requeued < max_requeue {
                    t.state = TaskState::BlockedFutex {
                        addr: addr2,
                        bitset,
                    };
                    requeued += 1;
                }
            }
        }
    }
    woken
}

pub fn block_sync(handle: u64) {
    schedule_inner(Some(TaskState::BlockedSync(handle)));
}

pub fn wake_sync(handle: u64) {
    let mut st = SCHED.lock();
    for t in &mut st.tasks {
        if t.state == TaskState::BlockedSync(handle) {
            t.state = TaskState::Runnable;
        }
    }
}

pub fn exit_current_thread(code: i32) -> ! {
    let (tid, pid, ppid, clear_tid_ptr, any_sibling_left) = {
        let mut st = SCHED.lock();
        let idx = st.current_idx;
        let tid = st.tasks[idx].tid;
        let pid = st.tasks[idx].pid;
        let ppid = st.tasks[idx].ppid;
        let clear_tid = st.tasks[idx].clear_child_tid;
        st.tasks[idx].state = TaskState::Zombie(code);
        let siblings = st
            .tasks
            .iter()
            .any(|t| t.pid == pid && t.tid != tid && !matches!(t.state, TaskState::Zombie(_)));
        (tid, pid, ppid, clear_tid, siblings)
    };

    if clear_tid_ptr != 0 {
        let _ = crate::usercopy::write_user_val(clear_tid_ptr, &0u32);
        let _ = wake_futex(clear_tid_ptr, 1, 0xFFFF_FFFF);
    }

    if !any_sibling_left {
        wake_sync(tid);
        wake_sync(pid);
        let mut st = SCHED.lock();
        let mut woke_parent = false;
        for t in &mut st.tasks {
            if t.pid == ppid {
                if let TaskState::BlockedWait { target_pid } = t.state {
                    if target_pid == -1 || target_pid == 0 || target_pid == pid as i64 {
                        t.wait_result = Some((pid, code));
                        t.state = TaskState::Runnable;
                        woke_parent = true;
                    }
                }
            }
        }
        let has_other_alive = st
            .tasks
            .iter()
            .any(|t| !matches!(t.state, TaskState::Zombie(_)));
        drop(st);

        if !has_other_alive && !woke_parent {
            crate::vfs::emit_exports();
            crate::serial_println!(
                "[ranel] guest exited with status {} (elapsed {} ms, ram {} KiB)",
                code,
                crate::timer::elapsed_ms(),
                crate::sandbox::guest_used_kib()
            );
            let qemu_code = if code == 0 {
                crate::qemu::QemuExitCode::Success
            } else {
                crate::qemu::QemuExitCode::GuestFailed
            };
            crate::audit::emit_and_exit(
                if code == 0 { "ok" } else { "guest_error" },
                code as u32,
                None,
                qemu_code,
            );
        }
    } else {
        wake_sync(tid);
    }

    // Switch permanently to another runnable task
    loop {
        schedule_inner(Some(TaskState::Zombie(code)));
    }
}

pub fn exit_process_group(code: i32) -> ! {
    let cur_pid = current_pid();
    {
        let mut st = SCHED.lock();
        for t in &mut st.tasks {
            if t.pid == cur_pid && t.tid != CURRENT_TID.load(Ordering::Relaxed) {
                t.state = TaskState::Zombie(code);
            }
        }
    }
    exit_current_thread(code);
}

pub fn wait4(target_pid: i64, nohang: bool) -> Result<Option<(u64, i32)>, i64> {
    let cur_pid = current_pid();
    loop {
        {
            let mut st = SCHED.lock();
            let cur_idx = st.current_idx;
            if let Some(res) = st.tasks[cur_idx].wait_result.take() {
                // Reap zombie tasks for res.0
                st.tasks.retain(|t| !(t.pid == res.0 && matches!(t.state, TaskState::Zombie(_))));
                if let Some(pos) = st.tasks.iter().position(|t| t.tid == CURRENT_TID.load(Ordering::Relaxed)) {
                    st.current_idx = pos;
                }
                return Ok(Some(res));
            }

            let mut has_matching_child = false;
            let mut found_zombie = None;
            for (i, t) in st.tasks.iter().enumerate() {
                if t.ppid != cur_pid {
                    continue;
                }
                let matches_target = target_pid == -1
                    || target_pid == 0
                    || (target_pid > 0 && t.pid == target_pid as u64);
                if !matches_target {
                    continue;
                }
                has_matching_child = true;
                if let TaskState::Zombie(code) = t.state {
                    let all_dead = !st
                        .tasks
                        .iter()
                        .any(|s| s.pid == t.pid && !matches!(s.state, TaskState::Zombie(_)));
                    if all_dead {
                        found_zombie = Some((i, t.pid, code));
                        break;
                    }
                }
            }

            if let Some((_idx, zpid, code)) = found_zombie {
                st.tasks.retain(|t| t.pid != zpid);
                if let Some(pos) = st.tasks.iter().position(|t| t.tid == CURRENT_TID.load(Ordering::Relaxed)) {
                    st.current_idx = pos;
                }
                return Ok(Some((zpid, code)));
            }

            if !has_matching_child {
                return Err(-10); // ECHILD
            }
            if nohang {
                return Ok(None);
            }
        }
        schedule_inner(Some(TaskState::BlockedWait { target_pid }));
    }
}

pub fn is_thread_alive(tid_or_pid: u64) -> bool {
    let st = SCHED.lock();
    st.tasks
        .iter()
        .any(|t| (t.tid == tid_or_pid || t.pid == tid_or_pid) && !matches!(t.state, TaskState::Zombie(_)))
}
