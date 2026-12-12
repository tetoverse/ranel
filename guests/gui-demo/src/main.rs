use std::arch::asm;
use std::env;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::io::AsRawFd;

const FBIOGET_VSCREENINFO: u64 = 0x4600;
const FBIOGET_FSCREENINFO: u64 = 0x4602;
const SYS_MMAP: u64 = 9;
const SYS_IOCTL: u64 = 16;

#[repr(C)]
#[derive(Clone, Copy)]
struct InputEvent {
    tv_sec: i64,
    tv_usec: i64,
    ev_type: u16,
    code: u16,
    value: i32,
}

unsafe fn syscall3(num: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let ret: i64;
    asm!(
        "syscall",
        in("rax") num,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        lateout("rcx") _,
        lateout("r11") _,
        lateout("rax") ret,
    );
    ret
}

unsafe fn syscall6(num: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64) -> i64 {
    let ret: i64;
    asm!(
        "syscall",
        in("rax") num,
        in("rdi") a1,
        in("rsi") a2,
        in("rdx") a3,
        in("r10") a4,
        in("r8") a5,
        in("r9") a6,
        lateout("rcx") _,
        lateout("r11") _,
        lateout("rax") ret,
    );
    ret
}

struct Canvas {
    ptr: *mut u8,
    bg: Vec<u8>,
    len: usize,
    w: i32,
    h: i32,
    bpp: usize,
    stride_bytes: usize,
    is_bgr: bool,
}

impl Canvas {
    #[inline]
    fn encode_pixel(&self, rgb: u32) -> [u8; 4] {
        let r = ((rgb >> 16) & 0xFF) as u8;
        let g = ((rgb >> 8) & 0xFF) as u8;
        let b = (rgb & 0xFF) as u8;
        if self.is_bgr {
            [b, g, r, 0xFF]
        } else {
            [r, g, b, 0xFF]
        }
    }

    fn fill_rect_buf(&mut self, to_bg: bool, x: i32, y: i32, w: i32, h: i32, rgb: u32) {
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = (x + w).min(self.w);
        let y1 = (y + h).min(self.h);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let pix = self.encode_pixel(rgb);
        let bpp = self.bpp;
        let stride = self.stride_bytes;
        let row_bytes = ((x1 - x0) as usize) * bpp;
        let x_off = (x0 as usize) * bpp;
        let first_off = (y0 as usize) * stride + x_off;
        if first_off + row_bytes > self.len {
            return;
        }

        if to_bg {
            for px in 0..(x1 - x0) as usize {
                let o = first_off + px * bpp;
                self.bg[o..o + bpp].copy_from_slice(&pix[..bpp]);
            }
            for py in (y0 + 1)..y1 {
                let dst_off = (py as usize) * stride + x_off;
                if dst_off + row_bytes <= self.len {
                    self.bg.copy_within(first_off..first_off + row_bytes, dst_off);
                }
            }
        } else {
            let cols = (x1 - x0) as usize;
            let mut row_buf = [0u8; 4096];
            if row_bytes <= row_buf.len() {
                for px in 0..cols {
                    let o = px * bpp;
                    row_buf[o..o + bpp].copy_from_slice(&pix[..bpp]);
                }
                for py in y0..y1 {
                    let dst_off = (py as usize) * stride + x_off;
                    if dst_off + row_bytes <= self.len {
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                row_buf.as_ptr(),
                                self.ptr.add(dst_off),
                                row_bytes,
                            );
                        }
                    }
                }
            } else {
                unsafe {
                    let base = self.ptr;
                    for py in y0..y1 {
                        let dst_off = (py as usize) * stride + x_off;
                        if dst_off + row_bytes <= self.len {
                            for px in 0..cols {
                                core::ptr::copy_nonoverlapping(
                                    pix.as_ptr(),
                                    base.add(dst_off + px * bpp),
                                    bpp,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    fn blit_full_bg(&self) {
        unsafe {
            core::ptr::copy_nonoverlapping(self.bg.as_ptr(), self.ptr, self.len);
        }
    }

    fn restore_bg_rect(&self, x: i32, y: i32, w: i32, h: i32) {
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = (x + w).min(self.w);
        let y1 = (y + h).min(self.h);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let row_bytes = ((x1 - x0) as usize) * self.bpp;
        let x_off = (x0 as usize) * self.bpp;
        for py in y0..y1 {
            let off = (py as usize) * self.stride_bytes + x_off;
            if off + row_bytes <= self.len {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.bg.as_ptr().add(off),
                        self.ptr.add(off),
                        row_bytes,
                    );
                }
            }
        }
    }

    fn draw_cursor(&mut self, cx: i32, cy: i32) {
        self.fill_rect_buf(false, cx - 10, cy - 1, 21, 3, 0xFFFFFF);
        self.fill_rect_buf(false, cx - 1, cy - 10, 3, 21, 0xFFFFFF);
        self.fill_rect_buf(false, cx - 3, cy - 3, 7, 7, 0xF59E0B);
    }
}

fn draw_scene_bg(c: &mut Canvas, accent: u32) {
    // Sky/slate background gradient bands
    for row in 0..c.h {
        let t = (row * 40 / c.h.max(1)) as u32;
        let col = ((0x0F + t / 2) << 16) | ((0x17 + t / 2) << 8) | (0x2A + t);
        c.fill_rect_buf(true, 0, row, c.w, 1, col);
    }

    // Main sandbox window panel
    let (wx, wy, ww, wh) = (120, 70, c.w - 240, c.h - 140);
    c.fill_rect_buf(true, wx + 8, wy + 8, ww, wh, 0x050811);
    c.fill_rect_buf(true, wx, wy, ww, wh, 0x334155);
    c.fill_rect_buf(true, wx + 2, wy + 2, ww - 4, 38, accent);
    c.fill_rect_buf(true, wx + ww - 42, wy + 8, 30, 24, 0xEF4444);
    c.fill_rect_buf(true, wx + 2, wy + 40, ww - 4, wh - 42, 0x1E293B);

    // Color swatch cards & live telemetry bars
    c.fill_rect_buf(true, wx + 32, wy + 70, 280, 140, 0x2563EB);
    c.fill_rect_buf(true, wx + 332, wy + 70, 280, 140, 0x10B981);
    c.fill_rect_buf(true, wx + 632, wy + 70, 280, 140, 0xF59E0B);

    // Simulated waveform bars
    for i in 0..24 {
        let bh = 30 + ((i * 37) % 160);
        c.fill_rect_buf(true, wx + 36 + i * 38, wy + wh - 40 - bh, 24, bh, 0x38BDF8);
    }
}

fn main() {
    let interactive = env::args().any(|a| a == "--interactive");
    let fb_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fb0")
        .expect("failed to open /dev/fb0");
    let fb_fd = fb_file.as_raw_fd() as u64;

    let mut vinfo = [0u8; 160];
    let mut finfo = [0u8; 68];
    unsafe {
        assert_eq!(
            syscall3(SYS_IOCTL, fb_fd, FBIOGET_VSCREENINFO, vinfo.as_mut_ptr() as u64),
            0
        );
        assert_eq!(
            syscall3(SYS_IOCTL, fb_fd, FBIOGET_FSCREENINFO, finfo.as_mut_ptr() as u64),
            0
        );
    }

    let w = u32::from_le_bytes(vinfo[0..4].try_into().unwrap()) as i32;
    let h = u32::from_le_bytes(vinfo[4..8].try_into().unwrap()) as i32;
    let bits = u32::from_le_bytes(vinfo[24..28].try_into().unwrap()) as usize;
    let r_off = u32::from_le_bytes(vinfo[32..36].try_into().unwrap());
    let smem_len = u32::from_le_bytes(finfo[24..28].try_into().unwrap()) as usize;
    let line_len = u32::from_le_bytes(finfo[48..52].try_into().unwrap()) as usize;

    let mapped = unsafe { syscall6(SYS_MMAP, 0, smem_len as u64, 3, 1, fb_fd, 0) };
    assert!(mapped > 0, "fb mmap failed: {}", mapped);

    let mut canvas = Canvas {
        ptr: mapped as *mut u8,
        bg: vec![0u8; smem_len],
        len: smem_len,
        w,
        h,
        bpp: bits / 8,
        stride_bytes: line_len,
        is_bgr: r_off == 16,
    };

    let mut cx = w / 2;
    let mut cy = h / 2;
    let mut accent = 0x2563EBu32;
    draw_scene_bg(&mut canvas, accent);
    canvas.blit_full_bg();
    canvas.draw_cursor(cx, cy);
    println!("linux /dev/fb0 rendered {}x{} ({} bpp)", w, h, bits);

    if !interactive {
        println!("gui-demo: ok");
        return;
    }

    let mut ev_file = OpenOptions::new()
        .read(true)
        .open("/dev/input/event0")
        .expect("failed to open /dev/input/event0");
    let mut buf = [0u8; 24 * 16];
    loop {
        match ev_file.read(&mut buf) {
            Ok(n) if n >= 24 => {
                let prev_cx = cx;
                let prev_cy = cy;
                let mut cursor_dirty = false;
                let mut scene_dirty = false;
                for chunk in buf[..n].chunks_exact(24) {
                    let ev = unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const InputEvent) };
                    if ev.ev_type == 2 && ev.code == 0 {
                        cx = (cx + ev.value).clamp(0, w - 1);
                        cursor_dirty = true;
                    } else if ev.ev_type == 2 && ev.code == 1 {
                        cy = (cy + ev.value).clamp(0, h - 1);
                        cursor_dirty = true;
                    } else if ev.ev_type == 1 && ev.value == 1 {
                        if ev.code == 0x01 || ev.code == 0x10 {
                            return; // ESC or Q
                        }
                        if ev.code == 272 {
                            accent = if accent == 0x2563EB { 0x10B981 } else { 0x2563EB };
                            scene_dirty = true;
                        }
                    }
                }
                if scene_dirty {
                    let (wx, wy, ww) = (120, 70, canvas.w - 240);
                    canvas.fill_rect_buf(true, wx + 2, wy + 2, ww - 4, 38, accent);
                    canvas.fill_rect_buf(true, wx + ww - 42, wy + 8, 30, 24, 0xEF4444);
                    canvas.restore_bg_rect(prev_cx - 11, prev_cy - 11, 23, 23);
                    canvas.restore_bg_rect(wx + 2, wy + 2, ww - 4, 38);
                    canvas.draw_cursor(cx, cy);
                } else if cursor_dirty {
                    canvas.restore_bg_rect(prev_cx - 11, prev_cy - 11, 23, 23);
                    canvas.draw_cursor(cx, cy);
                }
            }
            _ => std::hint::spin_loop(),
        }
    }
}
