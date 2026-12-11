use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;

use crate::qemu::{exit_qemu, QemuExitCode};
use crate::serial_println;

const O_ACCMODE: u64 = 3;
const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_TRUNC: u64 = 0o1000;
const O_APPEND: u64 = 0o2000;

const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;
const SEEK_END: u64 = 2;

const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const EINVAL: i64 = -22;

struct OpenFile {
    path: String,
    offset: usize,
    readable: bool,
    writable: bool,
    append: bool,
}

struct VfsState {
    files: BTreeMap<String, Vec<u8>>,
    fds: BTreeMap<u64, OpenFile>,
    next_fd: u64,
    total_file_bytes: u64,
    ram_limit_bytes: u64,
}

impl VfsState {
    const fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            fds: BTreeMap::new(),
            next_fd: 3,
            total_file_bytes: 0,
            ram_limit_bytes: 16 * 1024 * 1024,
        }
    }
}

static VFS: Mutex<VfsState> = Mutex::new(VfsState::new());

pub fn init(ram_limit_bytes: u64) {
    let mut vfs = VFS.lock();
    vfs.files.clear();
    vfs.fds.clear();
    vfs.next_fd = 3;
    vfs.total_file_bytes = 0;
    vfs.ram_limit_bytes = ram_limit_bytes;
}

fn normalize_path(raw: &str) -> Result<String, i64> {
    if raw.is_empty() {
        return Err(ENOENT);
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return Err(EACCES),
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Ok(String::from("/"));
    }
    let mut out = String::new();
    for part in parts {
        out.push('/');
        out.push_str(part);
    }
    Ok(out)
}

pub fn open(raw_path: &str, flags: u64) -> i64 {
    let path = match normalize_path(raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };

    let accmode = flags & O_ACCMODE;
    let readable = accmode == O_RDONLY || accmode == O_RDWR;
    let writable = accmode == O_WRONLY || accmode == O_RDWR;
    let create = (flags & O_CREAT) != 0;
    let excl = (flags & O_EXCL) != 0;
    let trunc = (flags & O_TRUNC) != 0;
    let append = (flags & O_APPEND) != 0;

    let mut vfs = VFS.lock();
    let exists = vfs.files.contains_key(&path);

    if exists && create && excl {
        return EEXIST;
    }
    if !exists {
        if !create {
            return ENOENT;
        }
        vfs.files.insert(path.clone(), Vec::new());
    } else if trunc && writable {
        if let Some(buf) = vfs.files.get_mut(&path) {
            let old_len = buf.len() as u64;
            buf.clear();
            vfs.total_file_bytes = vfs.total_file_bytes.saturating_sub(old_len);
        }
    }

    let fd = vfs.next_fd;
    vfs.next_fd += 1;
    vfs.fds.insert(
        fd,
        OpenFile {
            path,
            offset: 0,
            readable,
            writable,
            append,
        },
    );
    fd as i64
}

pub fn close(fd: u64) -> i64 {
    if fd <= 2 {
        return 0;
    }
    let mut vfs = VFS.lock();
    if vfs.fds.remove(&fd).is_some() {
        0
    } else {
        EBADF
    }
}

pub fn read(fd: u64, dst: &mut [u8]) -> i64 {
    if fd == 0 {
        return 0;
    }
    if fd <= 2 {
        return EBADF;
    }
    let mut vfs = VFS.lock();
    let Some(open_file) = vfs.fds.get(&fd) else {
        return EBADF;
    };
    if !open_file.readable {
        return EBADF;
    }
    let path = open_file.path.clone();
    let offset = open_file.offset;
    let Some(content) = vfs.files.get(&path) else {
        return ENOENT;
    };
    if offset >= content.len() {
        return 0;
    }
    let avail = content.len() - offset;
    let count = avail.min(dst.len());
    dst[..count].copy_from_slice(&content[offset..offset + count]);
    if let Some(open_file_mut) = vfs.fds.get_mut(&fd) {
        open_file_mut.offset = offset + count;
    }
    count as i64
}

pub fn write(fd: u64, src: &[u8]) -> i64 {
    if fd == 1 || fd == 2 {
        crate::serial::write_bytes(src);
        return src.len() as i64;
    }
    if fd == 0 {
        return EBADF;
    }

    let mut vfs = VFS.lock();
    let Some(open_file) = vfs.fds.get(&fd) else {
        return EBADF;
    };
    if !open_file.writable {
        return EBADF;
    }
    let path = open_file.path.clone();
    let mut offset = open_file.offset;
    let append = open_file.append;

    let current_len = vfs.files.get(&path).map(|v| v.len()).unwrap_or(0);
    if append {
        offset = current_len;
    }
    let Some(new_end) = offset.checked_add(src.len()) else {
        return EINVAL;
    };
    let growth = new_end.saturating_sub(current_len) as u64;
    let new_total = vfs.total_file_bytes.saturating_add(growth);
    if new_total > vfs.ram_limit_bytes {
        serial_println!(
            "[ranel] SANDBOX KILLED: Out of Memory (tmpfs limit {} KiB exceeded)",
            vfs.ram_limit_bytes / 1024
        );
        drop(vfs);
        exit_qemu(QemuExitCode::OutOfMemory);
    }

    let Some(content) = vfs.files.get_mut(&path) else {
        return ENOENT;
    };
    if new_end > content.len() {
        content.resize(new_end, 0);
    }
    content[offset..new_end].copy_from_slice(src);
    vfs.total_file_bytes = new_total;

    if let Some(open_file_mut) = vfs.fds.get_mut(&fd) {
        open_file_mut.offset = new_end;
    }
    src.len() as i64
}

pub fn lseek(fd: u64, offset: i64, whence: u64) -> i64 {
    if fd <= 2 {
        return -29; // ESPIPE
    }
    let mut vfs = VFS.lock();
    let Some(open_file) = vfs.fds.get(&fd) else {
        return EBADF;
    };
    let path = open_file.path.clone();
    let cur = open_file.offset as i64;
    let file_len = vfs.files.get(&path).map(|v| v.len() as i64).unwrap_or(0);

    let target = match whence {
        SEEK_SET => Some(offset),
        SEEK_CUR => cur.checked_add(offset),
        SEEK_END => file_len.checked_add(offset),
        _ => return EINVAL,
    };

    let Some(new_pos) = target else {
        return EINVAL;
    };
    if new_pos < 0 {
        return EINVAL;
    }
    if let Some(open_file_mut) = vfs.fds.get_mut(&fd) {
        open_file_mut.offset = new_pos as usize;
    }
    new_pos
}

pub fn unlink(raw_path: &str) -> i64 {
    let path = match normalize_path(raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mut vfs = VFS.lock();
    match vfs.files.remove(&path) {
        Some(buf) => {
            vfs.total_file_bytes = vfs.total_file_bytes.saturating_sub(buf.len() as u64);
            0
        }
        None => ENOENT,
    }
}

pub fn stat_fd(fd: u64) -> Result<(u32, u64), i64> {
    if fd <= 2 {
        return Ok((0o020666, 0));
    }
    let vfs = VFS.lock();
    let open_file = vfs.fds.get(&fd).ok_or(EBADF)?;
    let content = vfs.files.get(&open_file.path).ok_or(ENOENT)?;
    Ok((0o100644, content.len() as u64))
}

pub fn stat_path(raw_path: &str) -> Result<(u32, u64), i64> {
    let path = normalize_path(raw_path)?;
    if path == "/" || path == "/tmp" {
        return Ok((0o040755, 0));
    }
    let vfs = VFS.lock();
    let content = vfs.files.get(&path).ok_or(ENOENT)?;
    Ok((0o100644, content.len() as u64))
}
