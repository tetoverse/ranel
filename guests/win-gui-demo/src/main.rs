use std::env;
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};

const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000F;
const WM_CLOSE: u32 = 0x0010;
const WM_KEYDOWN: u32 = 0x0100;
const WM_LBUTTONDOWN: u32 = 0x0201;

#[repr(C)]
struct WndClassExA {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: usize,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: usize,
    h_icon: usize,
    h_cursor: usize,
    hbr_background: usize,
    lpsz_menu_name: *const u8,
    lpsz_class_name: *const u8,
    h_icon_sm: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct PaintStruct {
    hdc: usize,
    f_erase: i32,
    rc_paint: Rect,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
#[derive(Default)]
struct Msg {
    hwnd: usize,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt_x: i32,
    pt_y: i32,
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassExA(wc: *const WndClassExA) -> u16;
    fn CreateWindowExA(
        ex_style: u32,
        class_name: *const u8,
        window_name: *const u8,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: usize,
        menu: usize,
        inst: usize,
        param: *mut c_void,
    ) -> usize;
    fn ShowWindow(hwnd: usize, cmd: i32) -> i32;
    fn UpdateWindow(hwnd: usize) -> i32;
    fn DestroyWindow(hwnd: usize) -> i32;
    fn GetMessageA(msg: *mut Msg, hwnd: usize, min: u32, max: u32) -> i32;
    fn PeekMessageA(msg: *mut Msg, hwnd: usize, min: u32, max: u32, remove: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageA(msg: *const Msg) -> isize;
    fn DefWindowProcA(hwnd: usize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn PostQuitMessage(code: i32);
    fn InvalidateRect(hwnd: usize, rect: *const Rect, erase: i32) -> i32;
    fn BeginPaint(hwnd: usize, ps: *mut PaintStruct) -> usize;
    fn EndPaint(hwnd: usize, ps: *const PaintStruct) -> i32;
    fn FillRect(hdc: usize, rect: *const Rect, hbr: usize) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateSolidBrush(colorref: u32) -> usize;
    fn SelectObject(hdc: usize, obj: usize) -> usize;
    fn DeleteObject(obj: usize) -> i32;
    fn SetTextColor(hdc: usize, colorref: u32) -> u32;
    fn TextOutA(hdc: usize, x: i32, y: i32, s: *const u8, len: i32) -> i32;
    fn Rectangle(hdc: usize, l: i32, t: i32, r: i32, b: i32) -> i32;
}

static CLICK_COUNT: AtomicU32 = AtomicU32::new(0);

unsafe extern "system" fn wnd_proc(
    hwnd: usize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    match msg {
        WM_PAINT => {
            let mut ps: PaintStruct = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);

            let bg_brush = CreateSolidBrush(0x00FAF5F0);
            FillRect(hdc, &ps.rc_paint, bg_brush);
            DeleteObject(bg_brush);

            let header_brush = CreateSolidBrush(0x00EB6325);
            let old = SelectObject(hdc, header_brush);
            Rectangle(hdc, 24, 20, 850, 100);
            SelectObject(hdc, old);
            DeleteObject(header_brush);

            SetTextColor(hdc, 0x00FFFFFF);
            let hdr = b"ranel Native Win32 GUI (user32 + gdi32)";
            TextOutA(hdc, 40, 50, hdr.as_ptr(), hdr.len() as i32);

            let card1 = CreateSolidBrush(0x0081B910);
            let r1 = Rect { left: 24, top: 128, right: 280, bottom: 260 };
            FillRect(hdc, &r1, card1);
            DeleteObject(card1);

            let card2 = CreateSolidBrush(0x000B9EF5);
            let r2 = Rect { left: 304, top: 128, right: 560, bottom: 260 };
            FillRect(hdc, &r2, card2);
            DeleteObject(card2);

            let card3 = CreateSolidBrush(0x00F65C8B);
            let r3 = Rect { left: 584, top: 128, right: 850, bottom: 260 };
            FillRect(hdc, &r3, card3);
            DeleteObject(card3);

            SetTextColor(hdc, 0x001E293B);
            let line1 = b"CreateWindowExA + DispatchMessageA + WndProc: OK";
            TextOutA(hdc, 24, 290, line1.as_ptr(), line1.len() as i32);

            let status = format!(
                "GDI32 BeginPaint/FillRect/TextOutA: OK (clicks={})",
                CLICK_COUNT.load(Ordering::Relaxed)
            );
            TextOutA(hdc, 24, 330, status.as_ptr(), status.len() as i32);

            let hint = b"Press ESC/Q or click [X] to exit interactive mode";
            TextOutA(hdc, 24, 370, hint.as_ptr(), hint.len() as i32);

            EndPaint(hwnd, &ps);
            0
        }
        WM_LBUTTONDOWN => {
            CLICK_COUNT.fetch_add(1, Ordering::Relaxed);
            InvalidateRect(hwnd, null(), 1);
            0
        }
        WM_KEYDOWN => {
            if wparam == 0x01 || wparam == 0x10 {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcA(hwnd, msg, wparam, lparam),
    }
}

fn main() {
    let interactive = env::args().any(|a| a == "--interactive");
    unsafe {
        let class_name = b"RanelWinGuiClass\0";
        let title = b"Ranel Native Win32 GUI\0";
        let wc = WndClassExA {
            cb_size: std::mem::size_of::<WndClassExA>() as u32,
            style: 3,
            lpfn_wnd_proc: wnd_proc as *const () as usize,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: 0,
            h_icon: 0,
            h_cursor: 0,
            hbr_background: 0,
            lpsz_menu_name: null(),
            lpsz_class_name: class_name.as_ptr(),
            h_icon_sm: 0,
        };
        assert_ne!(RegisterClassExA(&wc), 0);

        let hwnd = CreateWindowExA(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            0x10CF_0000,
            180,
            90,
            900,
            520,
            0,
            0,
            0,
            null_mut(),
        );
        assert_ne!(hwnd, 0);

        ShowWindow(hwnd, 5);
        UpdateWindow(hwnd);

        let mut msg = Msg::default();
        if !interactive {
            while PeekMessageA(&mut msg, 0, 0, 0, 1) != 0 {
                TranslateMessage(&msg);
                DispatchMessageA(&msg);
            }
            println!("win-gui-demo: ok");
            return;
        }

        while GetMessageA(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
    }
}
