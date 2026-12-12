use alloc::collections::VecDeque;
use core::mem::size_of;
use core::sync::atomic::{AtomicI32, Ordering};
use spin::Mutex;
use x86_64::instructions::port::Port;

static MAX_W: AtomicI32 = AtomicI32::new(1279);
static MAX_H: AtomicI32 = AtomicI32::new(719);

pub fn set_bounds(width: i32, height: i32) {
    MAX_W.store((width - 1).max(0), Ordering::Relaxed);
    MAX_H.store((height - 1).max(0), Ordering::Relaxed);
}

const EV_SYN: u16 = 0;
const EV_KEY: u16 = 1;
const EV_REL: u16 = 2;

const REL_X: u16 = 0;
const REL_Y: u16 = 1;
const BTN_LEFT: u16 = 272;
const BTN_RIGHT: u16 = 273;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct InputEvent {
    pub tv_sec: i64,
    pub tv_usec: i64,
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub enum GuiEvent {
    KeyDown(u16, u8),
    MouseMove(i32, i32),
    MouseDown(i32, i32, u8),
    MouseUp(i32, i32, u8),
}

struct InputState {
    evdev_queue: VecDeque<InputEvent>,
    gui_queue: VecDeque<GuiEvent>,
    mouse_packet: [u8; 3],
    mouse_phase: usize,
    mouse_x: i32,
    mouse_y: i32,
    prev_buttons: u8,
    extended_scancode: bool,
    shift_down: bool,
}

impl InputState {
    const fn new() -> Self {
        Self {
            evdev_queue: VecDeque::new(),
            gui_queue: VecDeque::new(),
            mouse_packet: [0; 3],
            mouse_phase: 0,
            mouse_x: 640,
            mouse_y: 360,
            prev_buttons: 0,
            extended_scancode: false,
            shift_down: false,
        }
    }
}

static STATE: Mutex<InputState> = Mutex::new(InputState::new());

unsafe fn ps2_wait_write() {
    let mut status = Port::<u8>::new(0x64);
    for _ in 0..1000 {
        if (unsafe { status.read() } & 0x02) == 0 {
            return;
        }
    }
}

unsafe fn ps2_wait_read() -> bool {
    let mut status = Port::<u8>::new(0x64);
    for _ in 0..1000 {
        if (unsafe { status.read() } & 0x01) != 0 {
            return true;
        }
    }
    false
}

pub fn init() {
    {
        let mut st = STATE.lock();
        st.evdev_queue.clear();
        st.gui_queue.clear();
        st.mouse_phase = 0;
        st.prev_buttons = 0;
        st.extended_scancode = false;
        st.shift_down = false;
        if let Some(fb) = crate::fb::info() {
            st.mouse_x = (fb.width as i32) / 2;
            st.mouse_y = (fb.height as i32) / 2;
        } else {
            st.mouse_x = 640;
            st.mouse_y = 360;
        }
    }

    unsafe {
        let mut cmd = Port::<u8>::new(0x64);
        let mut data = Port::<u8>::new(0x60);

        // Drain any stale bytes
        let mut status = Port::<u8>::new(0x64);
        for _ in 0..32 {
            if (status.read() & 0x01) == 0 {
                break;
            }
            let _ = data.read();
        }

        // Enable auxiliary (mouse) PS/2 device
        ps2_wait_write();
        cmd.write(0xA8);

        // Enable mouse data reporting (0xD4 -> 0xF4)
        ps2_wait_write();
        cmd.write(0xD4);
        ps2_wait_write();
        data.write(0xF4);
        if ps2_wait_read() {
            let _ = data.read();
        }
    }
}

fn scancode_to_ascii(sc: u8, shift: bool) -> u8 {
    match sc {
        0x02 => if shift { b'!' } else { b'1' },
        0x03 => if shift { b'@' } else { b'2' },
        0x04 => if shift { b'#' } else { b'3' },
        0x05 => if shift { b'$' } else { b'4' },
        0x06 => if shift { b'%' } else { b'5' },
        0x07 => if shift { b'^' } else { b'6' },
        0x08 => if shift { b'&' } else { b'7' },
        0x09 => if shift { b'*' } else { b'8' },
        0x0A => if shift { b'(' } else { b'9' },
        0x0B => if shift { b')' } else { b'0' },
        0x0C => if shift { b'_' } else { b'-' },
        0x0D => if shift { b'+' } else { b'=' },
        0x0E => 0x08, // Backspace
        0x0F => b'\t',
        0x10 => if shift { b'Q' } else { b'q' },
        0x11 => if shift { b'W' } else { b'w' },
        0x12 => if shift { b'E' } else { b'e' },
        0x13 => if shift { b'R' } else { b'r' },
        0x14 => if shift { b'T' } else { b't' },
        0x15 => if shift { b'Y' } else { b'y' },
        0x16 => if shift { b'U' } else { b'u' },
        0x17 => if shift { b'I' } else { b'i' },
        0x18 => if shift { b'O' } else { b'o' },
        0x19 => if shift { b'P' } else { b'p' },
        0x1C => b'\r',
        0x1E => if shift { b'A' } else { b'a' },
        0x1F => if shift { b'S' } else { b's' },
        0x20 => if shift { b'D' } else { b'd' },
        0x21 => if shift { b'F' } else { b'f' },
        0x22 => if shift { b'G' } else { b'g' },
        0x23 => if shift { b'H' } else { b'h' },
        0x24 => if shift { b'J' } else { b'j' },
        0x25 => if shift { b'K' } else { b'k' },
        0x26 => if shift { b'L' } else { b'l' },
        0x2C => if shift { b'Z' } else { b'z' },
        0x2D => if shift { b'X' } else { b'x' },
        0x2E => if shift { b'C' } else { b'c' },
        0x2F => if shift { b'V' } else { b'v' },
        0x30 => if shift { b'B' } else { b'b' },
        0x31 => if shift { b'N' } else { b'n' },
        0x32 => if shift { b'M' } else { b'm' },
        0x33 => if shift { b'<' } else { b',' },
        0x34 => if shift { b'>' } else { b'.' },
        0x35 => if shift { b'?' } else { b'/' },
        0x39 => b' ',
        _ => 0,
    }
}

fn push_evdev(st: &mut InputState, ev_type: u16, code: u16, value: i32, sec: i64, usec: i64) {
    if st.evdev_queue.len() >= 512 {
        st.evdev_queue.pop_front();
    }
    st.evdev_queue.push_back(InputEvent {
        tv_sec: sec,
        tv_usec: usec,
        ev_type,
        code,
        value,
    });
}

fn push_gui(st: &mut InputState, ev: GuiEvent) {
    if st.gui_queue.len() >= 256 {
        st.gui_queue.pop_front();
    }
    st.gui_queue.push_back(ev);
}

pub fn poll_ps2() {
    let mut status_port = Port::<u8>::new(0x64);
    let mut data_port = Port::<u8>::new(0x60);

    let Some(mut st) = STATE.try_lock() else {
        return;
    };

    let max_w = MAX_W.load(Ordering::Relaxed);
    let max_h = MAX_H.load(Ordering::Relaxed);
    let us = crate::timer::elapsed_us();
    let sec = (us / 1_000_000) as i64;
    let usec = (us % 1_000_000) as i64;

    for _ in 0..64 {
        let status = unsafe { status_port.read() };
        if (status & 0x01) == 0 {
            break;
        }
        let byte = unsafe { data_port.read() };
        let is_mouse = (status & 0x20) != 0;

        if is_mouse {
            if st.mouse_phase == 0 && (byte & 0x08) == 0 {
                continue;
            }
            let phase = st.mouse_phase;
            st.mouse_packet[phase] = byte;
            st.mouse_phase = (phase + 1) % 3;
            if st.mouse_phase != 0 {
                continue;
            }

            let flags = st.mouse_packet[0];
            let dx = (st.mouse_packet[1] as i8) as i32;
            let dy = -((st.mouse_packet[2] as i8) as i32);

            st.mouse_x = (st.mouse_x + dx).clamp(0, max_w);
            st.mouse_y = (st.mouse_y + dy).clamp(0, max_h);

            if dx != 0 {
                push_evdev(&mut st, EV_REL, REL_X, dx, sec, usec);
            }
            if dy != 0 {
                push_evdev(&mut st, EV_REL, REL_Y, dy, sec, usec);
            }
            if dx != 0 || dy != 0 {
                let (mx, my) = (st.mouse_x, st.mouse_y);
                push_gui(&mut st, GuiEvent::MouseMove(mx, my));
            }

            let buttons = flags & 0x07;
            let changed = buttons ^ st.prev_buttons;
            if (changed & 0x01) != 0 {
                let down = (buttons & 0x01) != 0;
                push_evdev(&mut st, EV_KEY, BTN_LEFT, i32::from(down), sec, usec);
                let (mx, my) = (st.mouse_x, st.mouse_y);
                push_gui(
                    &mut st,
                    if down {
                        GuiEvent::MouseDown(mx, my, 1)
                    } else {
                        GuiEvent::MouseUp(mx, my, 1)
                    },
                );
            }
            if (changed & 0x02) != 0 {
                let down = (buttons & 0x02) != 0;
                push_evdev(&mut st, EV_KEY, BTN_RIGHT, i32::from(down), sec, usec);
                let (mx, my) = (st.mouse_x, st.mouse_y);
                push_gui(
                    &mut st,
                    if down {
                        GuiEvent::MouseDown(mx, my, 2)
                    } else {
                        GuiEvent::MouseUp(mx, my, 2)
                    },
                );
            }
            st.prev_buttons = buttons;
            push_evdev(&mut st, EV_SYN, 0, 0, sec, usec);
        } else {
            if byte == 0xE0 {
                st.extended_scancode = true;
                continue;
            }
            let was_ext = st.extended_scancode;
            st.extended_scancode = false;
            let released = (byte & 0x80) != 0;
            let sc = byte & 0x7F;
            if sc == 0x2A || sc == 0x36 {
                st.shift_down = !released;
            }
            let code = if was_ext {
                0x100u16 + sc as u16
            } else {
                sc as u16
            };
            push_evdev(&mut st, EV_KEY, code, i32::from(!released), sec, usec);
            push_evdev(&mut st, EV_SYN, 0, 0, sec, usec);
            if !released && !was_ext {
                let ascii = scancode_to_ascii(sc, st.shift_down);
                push_gui(&mut st, GuiEvent::KeyDown(code, ascii));
            }
        }
    }
}

pub fn has_evdev_events() -> bool {
    !STATE.lock().evdev_queue.is_empty()
}

pub fn read_evdev_bytes(dst: &mut [u8]) -> usize {
    let ev_sz = size_of::<InputEvent>();
    let mut st = STATE.lock();
    let mut written = 0usize;
    while written + ev_sz <= dst.len() {
        let Some(ev) = st.evdev_queue.pop_front() else {
            break;
        };
        let bytes = unsafe {
            core::slice::from_raw_parts(&ev as *const InputEvent as *const u8, ev_sz)
        };
        dst[written..written + ev_sz].copy_from_slice(bytes);
        written += ev_sz;
    }
    written
}

pub fn pop_gui_event() -> Option<GuiEvent> {
    STATE.lock().gui_queue.pop_front()
}

#[allow(dead_code)]
pub fn cursor_pos() -> (i32, i32) {
    let st = STATE.lock();
    (st.mouse_x, st.mouse_y)
}
