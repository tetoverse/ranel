use alloc::string::String;
use alloc::vec::Vec;
use core::arch::global_asm;
use core::mem::MaybeUninit;

use crate::hardening;
use crate::syscall::{USER_ADDR_MAX, USER_ADDR_MIN};

const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENAMETOOLONG: i64 = -36;

global_asm!(
    r#"
.global raw_usercopy_bytes
.global usercopy_fault_start
.global usercopy_fault_end
.global usercopy_fault_resume
raw_usercopy_bytes:
    test rcx, rcx
    jz 2f
    stac
2:
    xor rax, rax
    test rdx, rdx
    jz 3f
    xor r8, r8
usercopy_fault_start:
1:
    mov r9b, byte ptr [rsi + r8]
    mov byte ptr [rdi + r8], r9b
    inc r8
    cmp r8, rdx
    jb 1b
usercopy_fault_end:
3:
    test rcx, rcx
    jz 4f
    clac
4:
    ret
usercopy_fault_resume:
    test rcx, rcx
    jz 5f
    clac
5:
    mov rax, 1
    ret
"#
);

unsafe extern "C" {
    fn raw_usercopy_bytes(dst: *mut u8, src: *const u8, len: usize, smap_flag: u64) -> usize;
    fn usercopy_fault_start();
    fn usercopy_fault_end();
    fn usercopy_fault_resume();
}

pub fn fixup_rip(fault_rip: u64) -> Option<u64> {
    let start = usercopy_fault_start as *const () as u64;
    let end = usercopy_fault_end as *const () as u64;
    if fault_rip >= start && fault_rip < end {
        Some(usercopy_fault_resume as *const () as u64)
    } else {
        None
    }
}

pub fn valid_user_range(ptr: u64, len: u64) -> bool {
    if len == 0 {
        return true;
    }
    let Some(end) = ptr.checked_add(len) else {
        return false;
    };
    ptr >= USER_ADDR_MIN && end <= USER_ADDR_MAX
}

pub fn copy_from_user(dst: &mut [u8], user_src: u64) -> Result<(), i64> {
    if dst.is_empty() {
        return Ok(());
    }
    if !valid_user_range(user_src, dst.len() as u64) {
        return Err(EFAULT);
    }
    let smap = hardening::smap_enabled() as u64;
    let err = unsafe {
        raw_usercopy_bytes(dst.as_mut_ptr(), user_src as *const u8, dst.len(), smap)
    };
    if err == 0 {
        Ok(())
    } else {
        Err(EFAULT)
    }
}

pub fn copy_to_user(user_dst: u64, src: &[u8]) -> Result<(), i64> {
    if src.is_empty() {
        return Ok(());
    }
    if !valid_user_range(user_dst, src.len() as u64) {
        return Err(EFAULT);
    }
    let smap = hardening::smap_enabled() as u64;
    let err = unsafe {
        raw_usercopy_bytes(user_dst as *mut u8, src.as_ptr(), src.len(), smap)
    };
    if err == 0 {
        Ok(())
    } else {
        Err(EFAULT)
    }
}

pub fn read_user_val<T: Copy>(user_ptr: u64) -> Result<T, i64> {
    let mut val = MaybeUninit::<T>::uninit();
    let dst = unsafe {
        core::slice::from_raw_parts_mut(val.as_mut_ptr() as *mut u8, core::mem::size_of::<T>())
    };
    copy_from_user(dst, user_ptr)?;
    Ok(unsafe { val.assume_init() })
}

pub fn write_user_val<T: Copy>(user_ptr: u64, val: &T) -> Result<(), i64> {
    let src = unsafe {
        core::slice::from_raw_parts(val as *const T as *const u8, core::mem::size_of::<T>())
    };
    copy_to_user(user_ptr, src)
}

pub fn read_user_cstr(user_ptr: u64, max_len: usize) -> Result<String, i64> {
    if !(USER_ADDR_MIN..USER_ADDR_MAX).contains(&user_ptr) {
        return Err(EFAULT);
    }
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    for i in 0..max_len {
        let addr = user_ptr.checked_add(i as u64).ok_or(EFAULT)?;
        copy_from_user(&mut byte, addr)?;
        if byte[0] == 0 {
            return String::from_utf8(bytes).map_err(|_| EINVAL);
        }
        bytes.push(byte[0]);
    }
    Err(ENAMETOOLONG)
}

pub fn read_user_utf16(user_ptr: u64, max_chars: usize) -> Result<String, i64> {
    if !(USER_ADDR_MIN..USER_ADDR_MAX).contains(&user_ptr) {
        return Err(EFAULT);
    }
    let mut units = Vec::new();
    for i in 0..max_chars {
        let addr = user_ptr.checked_add((i as u64) * 2).ok_or(EFAULT)?;
        let unit = read_user_val::<u16>(addr)?;
        if unit == 0 {
            let decoded: String = char::decode_utf16(units.into_iter())
                .map(|r| r.unwrap_or('\u{FFFD}'))
                .collect();
            return Ok(decoded);
        }
        units.push(unit);
    }
    Err(ENAMETOOLONG)
}

pub fn write_user_utf16(user_ptr: u64, max_chars: usize, s: &str) -> Result<usize, i64> {
    if max_chars == 0 {
        return Err(EINVAL);
    }
    let units: Vec<u16> = s.encode_utf16().take(max_chars - 1).collect();
    let written = units.len();
    let mut bytes = Vec::with_capacity((written + 1) * 2);
    for u in units {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    copy_to_user(user_ptr, &bytes)?;
    Ok(written)
}

pub fn write_user_cstr(user_ptr: u64, max_bytes: usize, s: &str) -> Result<usize, i64> {
    if max_bytes == 0 {
        return Err(EINVAL);
    }
    let raw = s.as_bytes();
    let n = raw.len().min(max_bytes - 1);
    let mut bytes = Vec::with_capacity(n + 1);
    bytes.extend_from_slice(&raw[..n]);
    bytes.push(0);
    copy_to_user(user_ptr, &bytes)?;
    Ok(n)
}
