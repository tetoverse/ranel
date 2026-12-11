use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

use crate::fb;
use crate::input::{self, GuiEvent};

pub const WM_DESTROY: u32 = 0x0002;
pub const WM_PAINT: u32 = 0x000F;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_QUIT: u32 = 0x0012;
pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_CHAR: u32 = 0x0102;
pub const WM_LBUTTONDOWN: u32 = 0x0201;
pub const WM_LBUTTONUP: u32 = 0x0202;

const TITLE_BAR_H: i32 = 30;
const BORDER_W: i32 = 2;

#[derive(Clone)]
struct Window {
    hwnd: u64,
    title: String,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    wndproc: u64,
    visible: bool,
    needs_paint: bool,
}

impl Window {
    fn client_rect(&self) -> (i32, i32, i32, i32) {
        (
            self.x + BORDER_W,
            self.y + TITLE_BAR_H,
            (self.w - BORDER_W * 2).max(1),
            (self.h - TITLE_BAR_H - BORDER_W).max(1),
        )
    }
}

#[derive(Clone, Copy)]
struct DcState {
    hwnd: u64,
    text_rgb: u32,
    bk_rgb: u32,
    brush_rgb: u32,
    pen_rgb: u32,
    cur_x: i32,
    cur_y: i32,
}

#[derive(Clone, Copy)]
struct QueuedMsg {
    hwnd: u64,
    msg: u32,
    wparam: u64,
    lparam: u64,
}

struct WinGuiState {
    classes: BTreeMap<String, u64>,
    windows: BTreeMap<u64, Window>,
    window_order: Vec<u64>,
    dcs: BTreeMap<u64, DcState>,
    brushes: BTreeMap<u64, u32>,
    messages: VecDeque<QueuedMsg>,
    quit_posted: Option<u64>,
    desktop_drawn: bool,
}

impl WinGuiState {
    const fn new() -> Self {
        Self {
            classes: BTreeMap::new(),
            windows: BTreeMap::new(),
            window_order: Vec::new(),
            dcs: BTreeMap::new(),
            brushes: BTreeMap::new(),
            messages: VecDeque::new(),
            quit_posted: None,
            desktop_drawn: false,
        }
    }
}

static STATE: Mutex<WinGuiState> = Mutex::new(WinGuiState::new());
static NEXT_HWND: AtomicU64 = AtomicU64::new(0x1001);
static NEXT_GDI: AtomicU64 = AtomicU64::new(0x5001);

pub fn colorref_to_rgb(colorref: u32) -> u32 {
    let r = colorref & 0xFF;
    let g = (colorref >> 8) & 0xFF;
    let b = (colorref >> 16) & 0xFF;
    (r << 16) | (g << 8) | b
}

pub fn init() {
    NEXT_HWND.store(0x1001, Ordering::Relaxed);
    NEXT_GDI.store(0x5001, Ordering::Relaxed);
    let mut st = STATE.lock();
    st.classes.clear();
    st.windows.clear();
    st.window_order.clear();
    st.dcs.clear();
    st.brushes.clear();
    st.messages.clear();
    st.quit_posted = None;
    st.desktop_drawn = false;
}

pub fn register_class(name: &str, wndproc: u64) {
    STATE
        .lock()
        .classes
        .insert(name.to_ascii_lowercase(), wndproc);
}

pub fn create_window(class_name: &str, title: &str, x: i32, y: i32, w: i32, h: i32) -> u64 {
    let mut st = STATE.lock();
    let wndproc = st
        .classes
        .get(&class_name.to_ascii_lowercase())
        .copied()
        .unwrap_or(0);
    let hwnd = NEXT_HWND.fetch_add(1, Ordering::Relaxed);
    let win_x = if x < 0 || x > 1100 { 160 } else { x };
    let win_y = if y < 0 || y > 600 { 90 } else { y };
    let win_w = if w <= 0 { 880 } else { w.clamp(160, 1200) };
    let win_h = if h <= 0 { 520 } else { h.clamp(120, 680) };

    st.windows.insert(
        hwnd,
        Window {
            hwnd,
            title: String::from(title),
            x: win_x,
            y: win_y,
            w: win_w,
            h: win_h,
            wndproc,
            visible: false,
            needs_paint: false,
        },
    );
    st.window_order.push(hwnd);
    hwnd
}

fn render_window_chrome(st: &mut WinGuiState, hwnd: u64) {
    if !st.desktop_drawn {
        if let Some(fb) = fb::info() {
            fb::fill_rect(0, 0, fb.width as i32, fb.height as i32, 0x0F172A);
            fb::draw_text(
                18,
                14,
                "ranel Win32 GUI Subsystem (Ring 3 + SMAP)",
                0x64748B,
                1,
            );
        }
        st.desktop_drawn = true;
    }
    let Some(win) = st.windows.get(&hwnd).cloned() else {
        return;
    };
    if !win.visible {
        return;
    }
    // Drop shadow
    fb::fill_rect(win.x + 6, win.y + 6, win.w, win.h, 0x050811);
    // Outer border
    fb::fill_rect(win.x, win.y, win.w, win.h, 0x334155);
    // Title bar
    fb::fill_rect(
        win.x + BORDER_W,
        win.y + BORDER_W,
        win.w - BORDER_W * 2,
        TITLE_BAR_H - BORDER_W,
        0x2563EB,
    );
    fb::draw_text(win.x + 12, win.y + 8, &win.title, 0xFFFFFF, 2);
    // Close [X] button
    let bx = win.x + win.w - 34;
    let by = win.y + 5;
    fb::fill_rect(bx, by, 28, 20, 0xDC2626);
    fb::draw_text(bx + 7, by + 3, "X", 0xFFFFFF, 2);

    // Client background
    let (cx, cy, cw, ch) = win.client_rect();
    fb::fill_rect(cx, cy, cw, ch, 0xF8FAFC);
}

pub fn show_window(hwnd: u64) {
    let mut st = STATE.lock();
    if let Some(w) = st.windows.get_mut(&hwnd) {
        w.visible = true;
        w.needs_paint = true;
    }
    render_window_chrome(&mut st, hwnd);
}

pub fn update_window(hwnd: u64) {
    let mut st = STATE.lock();
    if let Some(w) = st.windows.get_mut(&hwnd) {
        w.needs_paint = true;
    }
}

pub fn invalidate_rect(hwnd: u64) {
    let mut st = STATE.lock();
    if let Some(w) = st.windows.get_mut(&hwnd) {
        w.needs_paint = true;
    }
}

pub fn destroy_window(hwnd: u64) {
    let mut st = STATE.lock();
    st.windows.remove(&hwnd);
    st.window_order.retain(|&h| h != hwnd);
    st.messages.push_back(QueuedMsg {
        hwnd,
        msg: WM_DESTROY,
        wparam: 0,
        lparam: 0,
    });
}

pub fn post_quit(code: u64) {
    STATE.lock().quit_posted = Some(code);
}

pub fn wndproc_for_hwnd(hwnd: u64) -> u64 {
    STATE
        .lock()
        .windows
        .get(&hwnd)
        .map(|w| w.wndproc)
        .unwrap_or(0)
}

pub fn get_client_rect(hwnd: u64) -> Option<(i32, i32)> {
    let st = STATE.lock();
    let w = st.windows.get(&hwnd)?;
    let (_, _, cw, ch) = w.client_rect();
    Some((cw, ch))
}

fn pump_input_into_queue(st: &mut WinGuiState) {
    input::poll_ps2();
    while let Some(ev) = input::pop_gui_event() {
        let Some(&top_hwnd) = st.window_order.last() else {
            continue;
        };
        let Some(win) = st.windows.get(&top_hwnd).cloned() else {
            continue;
        };
        match ev {
            GuiEvent::KeyDown(code, ascii) => {
                st.messages.push_back(QueuedMsg {
                    hwnd: top_hwnd,
                    msg: WM_KEYDOWN,
                    wparam: code as u64,
                    lparam: 0,
                });
                if ascii != 0 {
                    st.messages.push_back(QueuedMsg {
                        hwnd: top_hwnd,
                        msg: WM_CHAR,
                        wparam: ascii as u64,
                        lparam: 0,
                    });
                }
            }
            GuiEvent::MouseDown(mx, my, 1) => {
                let bx = win.x + win.w - 34;
                let by = win.y + 5;
                if mx >= bx && mx <= bx + 28 && my >= by && my <= by + 20 {
                    st.messages.push_back(QueuedMsg {
                        hwnd: top_hwnd,
                        msg: WM_CLOSE,
                        wparam: 0,
                        lparam: 0,
                    });
                } else {
                    let (cx, cy, cw, ch) = win.client_rect();
                    if mx >= cx && mx < cx + cw && my >= cy && my < cy + ch {
                        let lx = (mx - cx) as u16 as u64;
                        let ly = (my - cy) as u16 as u64;
                        st.messages.push_back(QueuedMsg {
                            hwnd: top_hwnd,
                            msg: WM_LBUTTONDOWN,
                            wparam: 1,
                            lparam: (ly << 16) | lx,
                        });
                    }
                }
            }
            GuiEvent::MouseUp(mx, my, 1) => {
                let (cx, cy, _, _) = win.client_rect();
                let lx = (mx - cx).max(0) as u16 as u64;
                let ly = (my - cy).max(0) as u16 as u64;
                st.messages.push_back(QueuedMsg {
                    hwnd: top_hwnd,
                    msg: WM_LBUTTONUP,
                    wparam: 0,
                    lparam: (ly << 16) | lx,
                });
            }
            _ => {}
        }
    }
}

pub fn next_message(
    hwnd_filter: u64,
    remove: bool,
    blocking: bool,
) -> Option<([u64; 6], bool)> {
    loop {
        {
            let mut st = STATE.lock();
            pump_input_into_queue(&mut st);

            if let Some(code) = st.quit_posted {
                if remove {
                    st.quit_posted = None;
                }
                let msg = [0, WM_QUIT as u64, code, 0, 0, 0];
                return Some((msg, false));
            }

            if let Some(pos) = st
                .messages
                .iter()
                .position(|m| hwnd_filter == 0 || m.hwnd == hwnd_filter)
            {
                let m = if remove {
                    st.messages.remove(pos).unwrap()
                } else {
                    st.messages[pos]
                };
                let (mx, my) = input::cursor_pos();
                let packed = [
                    m.hwnd,
                    m.msg as u64,
                    m.wparam,
                    m.lparam,
                    crate::timer::elapsed_ms(),
                    ((my as u32 as u64) << 32) | (mx as u32 as u64),
                ];
                return Some((packed, true));
            }

            let paint_hwnd = st
                .window_order
                .iter()
                .copied()
                .find(|h| {
                    (hwnd_filter == 0 || *h == hwnd_filter)
                        && st.windows.get(h).is_some_and(|w| w.visible && w.needs_paint)
                });
            if let Some(h) = paint_hwnd {
                if remove {
                    if let Some(w) = st.windows.get_mut(&h) {
                        w.needs_paint = false;
                    }
                }
                let (mx, my) = input::cursor_pos();
                let packed = [
                    h,
                    WM_PAINT as u64,
                    0,
                    0,
                    crate::timer::elapsed_ms(),
                    ((my as u32 as u64) << 32) | (mx as u32 as u64),
                ];
                return Some((packed, true));
            }
        }

        if !blocking {
            return None;
        }
        x86_64::instructions::interrupts::enable_and_hlt();
        x86_64::instructions::interrupts::disable();
    }
}

pub fn begin_paint(hwnd: u64) -> u64 {
    let mut st = STATE.lock();
    if let Some(w) = st.windows.get_mut(&hwnd) {
        w.needs_paint = false;
    }
    let hdc = NEXT_GDI.fetch_add(1, Ordering::Relaxed);
    st.dcs.insert(
        hdc,
        DcState {
            hwnd,
            text_rgb: 0x0F172A,
            bk_rgb: 0xF8FAFC,
            brush_rgb: 0xFFFFFF,
            pen_rgb: 0x0F172A,
            cur_x: 0,
            cur_y: 0,
        },
    );
    hdc
}

pub fn get_dc(hwnd: u64) -> u64 {
    begin_paint(hwnd)
}

pub fn release_dc(hdc: u64) {
    STATE.lock().dcs.remove(&hdc);
}

pub fn create_solid_brush(colorref: u32) -> u64 {
    let hbrush = NEXT_GDI.fetch_add(1, Ordering::Relaxed);
    STATE
        .lock()
        .brushes
        .insert(hbrush, colorref_to_rgb(colorref));
    hbrush
}

pub fn get_stock_object(idx: i32) -> u64 {
    let rgb = match idx {
        0 => 0xFFFFFF, // WHITE_BRUSH
        1 => 0xCBD5E1, // LTGRAY_BRUSH
        2 => 0x94A3B8, // GRAY_BRUSH
        3 => 0x475569, // DKGRAY_BRUSH
        4 => 0x000000, // BLACK_BRUSH
        _ => 0xF8FAFC,
    };
    let hbrush = NEXT_GDI.fetch_add(1, Ordering::Relaxed);
    STATE.lock().brushes.insert(hbrush, rgb);
    hbrush
}

pub fn select_object(hdc: u64, obj: u64) -> u64 {
    let mut st = STATE.lock();
    if let Some(rgb) = st.brushes.get(&obj).copied() {
        if let Some(dc) = st.dcs.get_mut(&hdc) {
            dc.brush_rgb = rgb;
            return obj;
        }
    }
    0
}

pub fn delete_object(obj: u64) {
    STATE.lock().brushes.remove(&obj);
}

pub fn set_text_color(hdc: u64, colorref: u32) -> u32 {
    let mut st = STATE.lock();
    if let Some(dc) = st.dcs.get_mut(&hdc) {
        dc.text_rgb = colorref_to_rgb(colorref);
    }
    0
}

pub fn set_bk_color(hdc: u64, colorref: u32) -> u32 {
    let mut st = STATE.lock();
    if let Some(dc) = st.dcs.get_mut(&hdc) {
        dc.bk_rgb = colorref_to_rgb(colorref);
    }
    0
}

pub fn fill_rect(hdc: u64, l: i32, t: i32, r: i32, b: i32, hbrush: u64) {
    let st = STATE.lock();
    let Some(dc) = st.dcs.get(&hdc) else {
        return;
    };
    let Some(win) = st.windows.get(&dc.hwnd) else {
        return;
    };
    let (cx, cy, cw, ch) = win.client_rect();
    let rgb = st.brushes.get(&hbrush).copied().unwrap_or(dc.brush_rgb);
    let x0 = (cx + l).max(cx);
    let y0 = (cy + t).max(cy);
    let x1 = (cx + r).min(cx + cw);
    let y1 = (cy + b).min(cy + ch);
    fb::fill_rect(x0, y0, x1 - x0, y1 - y0, rgb);
}

pub fn rectangle(hdc: u64, l: i32, t: i32, r: i32, b: i32) {
    let st = STATE.lock();
    let Some(dc) = st.dcs.get(&hdc) else {
        return;
    };
    let Some(win) = st.windows.get(&dc.hwnd) else {
        return;
    };
    let (cx, cy, cw, ch) = win.client_rect();
    let x0 = (cx + l).max(cx);
    let y0 = (cy + t).max(cy);
    let x1 = (cx + r).min(cx + cw);
    let y1 = (cy + b).min(cy + ch);
    fb::fill_rect(x0, y0, x1 - x0, y1 - y0, dc.brush_rgb);
    fb::draw_rect_outline(x0, y0, x1 - x0, y1 - y0, dc.pen_rgb);
}

pub fn text_out(hdc: u64, x: i32, y: i32, text: &str) {
    let st = STATE.lock();
    let Some(dc) = st.dcs.get(&hdc) else {
        return;
    };
    let Some(win) = st.windows.get(&dc.hwnd) else {
        return;
    };
    let (cx, cy, _, _) = win.client_rect();
    fb::draw_text(cx + x, cy + y, text, dc.text_rgb, 2);
}

pub fn set_pixel(hdc: u64, x: i32, y: i32, colorref: u32) {
    let st = STATE.lock();
    let Some(dc) = st.dcs.get(&hdc) else {
        return;
    };
    let Some(win) = st.windows.get(&dc.hwnd) else {
        return;
    };
    let (cx, cy, cw, ch) = win.client_rect();
    if x >= 0 && y >= 0 && x < cw && y < ch {
        fb::put_pixel(cx + x, cy + y, colorref_to_rgb(colorref));
    }
}

pub fn move_to(hdc: u64, x: i32, y: i32) {
    if let Some(dc) = STATE.lock().dcs.get_mut(&hdc) {
        dc.cur_x = x;
        dc.cur_y = y;
    }
}

pub fn line_to(hdc: u64, x: i32, y: i32) {
    let mut st = STATE.lock();
    let Some(dc) = st.dcs.get_mut(&hdc) else {
        return;
    };
    let (ox, oy, pen_rgb, hwnd) = (dc.cur_x, dc.cur_y, dc.pen_rgb, dc.hwnd);
    dc.cur_x = x;
    dc.cur_y = y;
    if let Some(win) = st.windows.get(&hwnd) {
        let (cx, cy, _, _) = win.client_rect();
        fb::draw_line(cx + ox, cy + oy, cx + x, cy + y, pen_rgb);
    }
}

pub fn draw_message_box(title: &str, text: &str) {
    if fb::info().is_none() {
        return;
    }
    let bx = 340;
    let by = 240;
    let bw = 600;
    let bh = 200;
    fb::fill_rect(bx + 6, by + 6, bw, bh, 0x050811);
    fb::fill_rect(bx, by, bw, bh, 0x334155);
    fb::fill_rect(bx + 2, by + 2, bw - 4, 28, 0x2563EB);
    fb::draw_text(bx + 12, by + 8, title, 0xFFFFFF, 2);
    fb::fill_rect(bx + 2, by + 30, bw - 4, bh - 32, 0xF8FAFC);
    fb::draw_text(bx + 24, by + 64, text, 0x0F172A, 2);
    fb::fill_rect(bx + bw / 2 - 50, by + bh - 54, 100, 34, 0x2563EB);
    fb::draw_text(bx + bw / 2 - 16, by + bh - 45, "OK", 0xFFFFFF, 2);
}
