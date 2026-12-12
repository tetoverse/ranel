use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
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
const O_NONBLOCK: u64 = 0o4000;
const O_DIRECTORY: u64 = 0o200000;
const O_CLOEXEC: u64 = 0o2000000;

const AT_FDCWD: i32 = -100;
const AT_REMOVEDIR: u64 = 0x200;

const SEEK_SET: u64 = 0;
const SEEK_CUR: u64 = 1;
const SEEK_END: u64 = 2;

pub const POLLIN: u32 = 0x0001;
pub const POLLOUT: u32 = 0x0004;
pub const POLLERR: u32 = 0x0008;
pub const POLLHUP: u32 = 0x0010;

pub const EPOLL_CTL_ADD: u64 = 1;
pub const EPOLL_CTL_DEL: u64 = 2;
pub const EPOLL_CTL_MOD: u64 = 3;

const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EINVAL: i64 = -22;
const ESPIPE: i64 = -29;
const EROFS: i64 = -30;
const EPIPE: i64 = -32;
const ENOTEMPTY: i64 = -39;

struct VfsFile {
    data: Vec<u8>,
    readonly: bool,
}

struct PipeState {
    buf: VecDeque<u8>,
    readers: usize,
    writers: usize,
}

enum HandleKind {
    Stdin,
    Stdout,
    Stderr,
    RegularFile {
        path: String,
        offset: usize,
        readable: bool,
        writable: bool,
        append: bool,
    },
    Directory {
        path: String,
        entries: Vec<(String, bool)>,
        cursor: usize,
    },
    PipeRead {
        pipe_id: u64,
    },
    PipeWrite {
        pipe_id: u64,
    },
    EventFd {
        counter: u64,
        nonblock: bool,
    },
    Epoll {
        interests: BTreeMap<u64, (u32, u64)>,
    },
    Framebuffer,
    InputEvent {
        nonblock: bool,
    },
    MemFd {
        shm_id: u64,
        offset: usize,
    },
    TimerFd {
        interval_ms: u64,
        next_expire_ms: u64,
        nonblock: bool,
    },
    SignalFd {
        _mask: u64,
        _nonblock: bool,
    },
    UnixSocket {
        sock_id: u64,
        nonblock: bool,
    },
}

struct Handle {
    refcount: usize,
    kind: HandleKind,
}

struct VfsState {
    files: BTreeMap<String, VfsFile>,
    dirs: BTreeSet<String>,
    cwd: String,
    handles: BTreeMap<u64, Handle>,
    fds_by_pid: BTreeMap<u64, BTreeMap<u64, u64>>,
    cloexec_by_pid: BTreeMap<u64, BTreeSet<u64>>,
    pipes: BTreeMap<u64, PipeState>,
    next_handle_id: u64,
    next_pipe_id: u64,
    total_file_bytes: u64,
    bytes_written_total: u64,
    ram_limit_bytes: u64,
    stdin_buf: Vec<u8>,
    stdin_offset: usize,
    export_paths: Vec<String>,
}

impl VfsState {
    const fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            dirs: BTreeSet::new(),
            cwd: String::new(),
            handles: BTreeMap::new(),
            fds_by_pid: BTreeMap::new(),
            cloexec_by_pid: BTreeMap::new(),
            pipes: BTreeMap::new(),
            next_handle_id: 3,
            next_pipe_id: 1,
            total_file_bytes: 0,
            bytes_written_total: 0,
            ram_limit_bytes: 16 * 1024 * 1024,
            stdin_buf: Vec::new(),
            stdin_offset: 0,
            export_paths: Vec::new(),
        }
    }

    fn cur_hid(&self, fd: u64) -> Option<u64> {
        let pid = crate::sched::current_pid();
        self.fds_by_pid.get(&pid).and_then(|m| m.get(&fd).copied())
    }

    fn cur_fds_contains(&self, fd: u64) -> bool {
        let pid = crate::sched::current_pid();
        self.fds_by_pid
            .get(&pid)
            .map(|m| m.contains_key(&fd))
            .unwrap_or(false)
    }

    fn insert_fd(&mut self, fd: u64, hid: u64) {
        let pid = crate::sched::current_pid();
        self.fds_by_pid.entry(pid).or_default().insert(fd, hid);
    }

    fn alloc_handle(&mut self, kind: HandleKind) -> u64 {
        let id = self.next_handle_id;
        self.next_handle_id += 1;
        self.handles.insert(id, Handle { refcount: 1, kind });
        id
    }

    fn alloc_fd(&mut self, handle_id: u64, min_fd: u64) -> u64 {
        let pid = crate::sched::current_pid();
        let table = self.fds_by_pid.entry(pid).or_default();
        let mut fd = min_fd;
        while table.contains_key(&fd) {
            fd += 1;
        }
        table.insert(fd, handle_id);
        fd
    }

    fn close_fd_for_pid(&mut self, pid: u64, fd: u64) -> i64 {
        let Some(handle_id) = self.fds_by_pid.get_mut(&pid).and_then(|m| m.remove(&fd)) else {
            return EBADF;
        };
        let remove_handle = if let Some(h) = self.handles.get_mut(&handle_id) {
            h.refcount = h.refcount.saturating_sub(1);
            h.refcount == 0
        } else {
            false
        };
        if remove_handle {
            if let Some(h) = self.handles.remove(&handle_id) {
                match h.kind {
                    HandleKind::PipeRead { pipe_id } => {
                        let drop_pipe = if let Some(p) = self.pipes.get_mut(&pipe_id) {
                            p.readers = p.readers.saturating_sub(1);
                            p.readers == 0 && p.writers == 0
                        } else {
                            false
                        };
                        if drop_pipe {
                            if let Some(p) = self.pipes.remove(&pipe_id) {
                                self.total_file_bytes =
                                    self.total_file_bytes.saturating_sub(p.buf.len() as u64);
                            }
                        }
                    }
                    HandleKind::PipeWrite { pipe_id } => {
                        let drop_pipe = if let Some(p) = self.pipes.get_mut(&pipe_id) {
                            p.writers = p.writers.saturating_sub(1);
                            p.readers == 0 && p.writers == 0
                        } else {
                            false
                        };
                        if drop_pipe {
                            if let Some(p) = self.pipes.remove(&pipe_id) {
                                self.total_file_bytes =
                                    self.total_file_bytes.saturating_sub(p.buf.len() as u64);
                            }
                        }
                    }
                    HandleKind::UnixSocket { sock_id, .. } => {
                        crate::ipc::unix_close(sock_id);
                    }
                    _ => {}
                }
            }
        }
        0
    }

    fn ensure_ancestors(&mut self, path: &str) {
        let mut cur = String::new();
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() <= 1 {
            return;
        }
        for part in &parts[..parts.len() - 1] {
            cur.push('/');
            cur.push_str(part);
            self.dirs.insert(cur.clone());
        }
    }

    fn dir_children(&self, dir_path: &str) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        out.push((String::from("."), true));
        out.push((String::from(".."), true));

        let prefix = if dir_path == "/" {
            String::from("/")
        } else {
            format!("{}/", dir_path)
        };

        for d in &self.dirs {
            if d == dir_path {
                continue;
            }
            if let Some(rest) = d.strip_prefix(&prefix) {
                if !rest.is_empty() && !rest.contains('/') {
                    out.push((String::from(rest), true));
                }
            }
        }
        for f in self.files.keys() {
            if let Some(rest) = f.strip_prefix(&prefix) {
                if !rest.is_empty() && !rest.contains('/') {
                    out.push((String::from(rest), false));
                }
            }
        }
        out
    }

    fn check_ram_growth(&self, growth: u64) {
        let new_total = self.total_file_bytes.saturating_add(growth);
        if new_total > self.ram_limit_bytes {
            serial_println!(
                "[ranel] SANDBOX KILLED: Out of Memory (tmpfs limit {} KiB exceeded)",
                self.ram_limit_bytes / 1024
            );
            exit_qemu(QemuExitCode::OutOfMemory);
        }
    }

    fn close_fd_inner(&mut self, fd: u64) -> i64 {
        let pid = crate::sched::current_pid();
        self.close_fd_for_pid(pid, fd)
    }

    fn resolve_path(&self, dirfd: i32, raw_path: &str) -> Result<String, i64> {
        if raw_path.is_empty() {
            return Err(ENOENT);
        }
        let base = if raw_path.starts_with('/') {
            String::from("/")
        } else if dirfd == AT_FDCWD {
            if self.cwd.is_empty() {
                String::from("/")
            } else {
                self.cwd.clone()
            }
        } else if dirfd < 0 {
            return Err(EBADF);
        } else {
            let hid = self.cur_hid(dirfd as u64).ok_or(EBADF)?;
            let h = self.handles.get(&hid).ok_or(EBADF)?;
            match &h.kind {
                HandleKind::Directory { path, .. } => path.clone(),
                _ => return Err(ENOTDIR),
            }
        };

        let mut parts: Vec<&str> = base.split('/').filter(|s| !s.is_empty()).collect();
        for seg in raw_path.split('/') {
            match seg {
                "" | "." => continue,
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        if parts.is_empty() {
            Ok(String::from("/"))
        } else {
            Ok(format!("/{}", parts.join("/")))
        }
    }

    fn parent_dir(path: &str) -> &str {
        match path.rfind('/') {
            Some(0) | None => "/",
            Some(idx) => &path[..idx],
        }
    }

    fn has_children(&self, dir_path: &str) -> bool {
        let prefix = if dir_path == "/" {
            String::from("/")
        } else {
            format!("{}/", dir_path)
        };
        self.dirs.iter().any(|d| d != dir_path && d.starts_with(&prefix))
            || self.files.keys().any(|f| f.starts_with(&prefix))
    }

    fn readiness_for_fd(&self, fd: u64) -> Option<u32> {
        let hid = self.cur_hid(fd)?;
        let h = self.handles.get(&hid)?;
        let mask = match &h.kind {
            HandleKind::Stdin => {
                if self.stdin_offset < self.stdin_buf.len() {
                    POLLIN
                } else {
                    POLLHUP
                }
            }
            HandleKind::Stdout | HandleKind::Stderr => POLLOUT,
            HandleKind::RegularFile { .. } | HandleKind::Directory { .. } => POLLIN | POLLOUT,
            HandleKind::PipeRead { pipe_id } => {
                let p = self.pipes.get(pipe_id)?;
                let mut m = 0u32;
                if !p.buf.is_empty() {
                    m |= POLLIN;
                }
                if p.writers == 0 {
                    m |= POLLHUP;
                }
                m
            }
            HandleKind::PipeWrite { pipe_id } => {
                let p = self.pipes.get(pipe_id)?;
                if p.readers == 0 {
                    POLLERR | POLLHUP
                } else {
                    POLLOUT
                }
            }
            HandleKind::EventFd { counter, .. } => {
                let mut m = POLLOUT;
                if *counter > 0 {
                    m |= POLLIN;
                }
                m
            }
            HandleKind::Epoll { .. } => 0,
            HandleKind::Framebuffer => POLLIN | POLLOUT,
            HandleKind::InputEvent { .. } => {
                crate::input::poll_ps2();
                if crate::input::has_evdev_events() {
                    POLLIN
                } else {
                    0
                }
            }
            HandleKind::MemFd { .. } => POLLIN | POLLOUT,
            HandleKind::TimerFd { next_expire_ms, .. } => {
                if *next_expire_ms > 0 && crate::timer::elapsed_ms() >= *next_expire_ms {
                    POLLIN
                } else {
                    0
                }
            }
            HandleKind::SignalFd { .. } => 0,
            HandleKind::UnixSocket { sock_id, .. } => {
                let (r, w) = crate::ipc::unix_poll_ready(*sock_id);
                let mut m = 0;
                if r {
                    m |= POLLIN;
                }
                if w {
                    m |= POLLOUT;
                }
                m
            }
        };
        Some(mask)
    }
}

static VFS: Mutex<VfsState> = Mutex::new(VfsState::new());

pub fn init(ram_limit_bytes: u64) {
    let mut vfs = VFS.lock();
    vfs.files.clear();
    vfs.dirs.clear();
    vfs.dirs.insert(String::from("/"));
    vfs.dirs.insert(String::from("/tmp"));
    vfs.dirs.insert(String::from("/dev"));
    vfs.dirs.insert(String::from("/dev/shm"));
    vfs.dirs.insert(String::from("/dev/input"));
    vfs.cwd = String::from("/");
    vfs.handles.clear();
    vfs.fds_by_pid.clear();
    vfs.cloexec_by_pid.clear();
    let mut init_fds = BTreeMap::new();
    init_fds.insert(0, 0);
    init_fds.insert(1, 1);
    init_fds.insert(2, 2);
    vfs.fds_by_pid.insert(1, init_fds);
    vfs.pipes.clear();
    vfs.handles.insert(
        0,
        Handle {
            refcount: 1,
            kind: HandleKind::Stdin,
        },
    );
    vfs.handles.insert(
        1,
        Handle {
            refcount: 1,
            kind: HandleKind::Stdout,
        },
    );
    vfs.handles.insert(
        2,
        Handle {
            refcount: 1,
            kind: HandleKind::Stderr,
        },
    );
    vfs.next_handle_id = 3;
    vfs.next_pipe_id = 1;
    vfs.total_file_bytes = 0;
    vfs.bytes_written_total = 0;
    vfs.ram_limit_bytes = ram_limit_bytes;
    vfs.stdin_buf.clear();
    vfs.stdin_offset = 0;
    vfs.export_paths.clear();
}

pub fn total_bytes_written() -> u64 {
    VFS.lock().bytes_written_total
}

pub fn set_stdin(data: &[u8]) {
    let mut vfs = VFS.lock();
    vfs.stdin_buf.clear();
    vfs.stdin_buf.extend_from_slice(data);
    vfs.stdin_offset = 0;
}

pub fn mount_file(raw_path: &str, data: &[u8], readonly: bool) {
    let mut vfs = VFS.lock();
    let Ok(path) = vfs.resolve_path(AT_FDCWD, raw_path) else {
        return;
    };
    vfs.ensure_ancestors(&path);
    if let Some(old) = vfs.files.remove(&path) {
        if !old.readonly {
            vfs.total_file_bytes = vfs.total_file_bytes.saturating_sub(old.data.len() as u64);
        }
    }
    if !readonly {
        vfs.total_file_bytes = vfs.total_file_bytes.saturating_add(data.len() as u64);
    }
    vfs.files.insert(
        path,
        VfsFile {
            data: data.to_vec(),
            readonly,
        },
    );
}

pub fn set_exports(paths: &[String]) {
    let mut vfs = VFS.lock();
    vfs.export_paths.clear();
    let mut resolved = Vec::with_capacity(paths.len());
    for raw in paths {
        if let Ok(norm) = vfs.resolve_path(AT_FDCWD, raw) {
            resolved.push(norm);
        }
    }
    vfs.export_paths = resolved;
}

pub fn read_file_bytes_ci(candidates: &[String]) -> Option<(String, Vec<u8>)> {
    let vfs = VFS.lock();
    for cand in candidates {
        if let Some((path, file)) = vfs
            .files
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(cand))
        {
            return Some((path.clone(), file.data.clone()));
        }
    }
    None
}

pub fn getcwd() -> String {
    let vfs = VFS.lock();
    if vfs.cwd.is_empty() {
        String::from("/")
    } else {
        vfs.cwd.clone()
    }
}

pub fn chdir(raw_path: &str) -> i64 {
    let mut vfs = VFS.lock();
    let path = match vfs.resolve_path(AT_FDCWD, raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !vfs.dirs.contains(&path) {
        if vfs.files.contains_key(&path) {
            return ENOTDIR;
        }
        return ENOENT;
    }
    vfs.cwd = path;
    0
}

pub fn fchdir(fd: u64) -> i64 {
    let mut vfs = VFS.lock();
    let Some(hid) = vfs.cur_hid(fd) else {
        return EBADF;
    };
    let Some(h) = vfs.handles.get(&hid) else {
        return EBADF;
    };
    match &h.kind {
        HandleKind::Directory { path, .. } => {
            vfs.cwd = path.clone();
            0
        }
        _ => ENOTDIR,
    }
}

pub fn mkdir_at(dirfd: i32, raw_path: &str) -> i64 {
    if !crate::hardening::allows_fs_write() {
        crate::audit::record_policy_denial();
        return EROFS;
    }
    let mut vfs = VFS.lock();
    let path = match vfs.resolve_path(dirfd, raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if vfs.dirs.contains(&path) || vfs.files.contains_key(&path) {
        return EEXIST;
    }
    let parent = VfsState::parent_dir(&path);
    if !vfs.dirs.contains(parent) {
        return ENOENT;
    }
    vfs.dirs.insert(path);
    0
}

pub fn rmdir_at(dirfd: i32, raw_path: &str) -> i64 {
    if !crate::hardening::allows_fs_write() {
        crate::audit::record_policy_denial();
        return EROFS;
    }
    let mut vfs = VFS.lock();
    let path = match vfs.resolve_path(dirfd, raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if path == "/" {
        return EINVAL;
    }
    if !vfs.dirs.contains(&path) {
        if vfs.files.contains_key(&path) {
            return ENOTDIR;
        }
        return ENOENT;
    }
    if vfs.has_children(&path) {
        return ENOTEMPTY;
    }
    vfs.dirs.remove(&path);
    0
}

pub fn open_at(dirfd: i32, raw_path: &str, flags: u64) -> i64 {
    let mut vfs = VFS.lock();
    let path = match vfs.resolve_path(dirfd, raw_path) {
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
    let want_dir = (flags & O_DIRECTORY) != 0;

    if path == "/dev/fb0" {
        if crate::fb::info().is_none() {
            return ENOENT;
        }
        let hid = vfs.alloc_handle(HandleKind::Framebuffer);
        return vfs.alloc_fd(hid, 3) as i64;
    }
    if path == "/dev/input/event0" {
        let hid = vfs.alloc_handle(HandleKind::InputEvent {
            nonblock: (flags & O_NONBLOCK) != 0,
        });
        return vfs.alloc_fd(hid, 3) as i64;
    }

    if (writable || trunc || create) && !crate::hardening::allows_fs_write() && !vfs.dirs.contains(&path) {
        crate::audit::record_policy_denial();
        return EROFS;
    }

    if vfs.dirs.contains(&path) {
        if writable || trunc || create {
            return EISDIR;
        }
        let entries = vfs.dir_children(&path);
        let hid = vfs.alloc_handle(HandleKind::Directory {
            path,
            entries,
            cursor: 0,
        });
        return vfs.alloc_fd(hid, 3) as i64;
    }

    if want_dir {
        if vfs.files.contains_key(&path) {
            return ENOTDIR;
        }
        return ENOENT;
    }

    if let Some(file) = vfs.files.get(&path) {
        if create && excl {
            return EEXIST;
        }
        if file.readonly && (writable || trunc) {
            return EROFS;
        }
        if trunc && writable {
            if let Some(file_mut) = vfs.files.get_mut(&path) {
                let old_len = file_mut.data.len() as u64;
                file_mut.data.clear();
                vfs.total_file_bytes = vfs.total_file_bytes.saturating_sub(old_len);
            }
        }
    } else {
        if !create {
            return ENOENT;
        }
        let parent = VfsState::parent_dir(&path);
        if !vfs.dirs.contains(parent) {
            return ENOENT;
        }
        vfs.files.insert(
            path.clone(),
            VfsFile {
                data: Vec::new(),
                readonly: false,
            },
        );
    }

    let hid = vfs.alloc_handle(HandleKind::RegularFile {
        path,
        offset: 0,
        readable,
        writable,
        append,
    });
    let fd = vfs.alloc_fd(hid, 3);
    if (flags & O_CLOEXEC) != 0 {
        let pid = crate::sched::current_pid();
        vfs.cloexec_by_pid.entry(pid).or_default().insert(fd);
    }
    fd as i64
}

pub fn close(fd: u64) -> i64 {
    VFS.lock().close_fd_inner(fd)
}

pub fn dup(oldfd: u64) -> i64 {
    dup_min(oldfd, 0)
}

pub fn dup_min(oldfd: u64, min_fd: u64) -> i64 {
    let mut vfs = VFS.lock();
    let Some(hid) = vfs.cur_hid(oldfd) else {
        return EBADF;
    };
    if let Some(h) = vfs.handles.get_mut(&hid) {
        h.refcount += 1;
    }
    vfs.alloc_fd(hid, min_fd) as i64
}

pub fn dup2(oldfd: u64, newfd: u64, reject_equal: bool) -> i64 {
    if oldfd == newfd {
        if reject_equal {
            return EINVAL;
        }
        let vfs = VFS.lock();
        return if vfs.cur_fds_contains(oldfd) {
            newfd as i64
        } else {
            EBADF
        };
    }
    let mut vfs = VFS.lock();
    let Some(hid) = vfs.cur_hid(oldfd) else {
        return EBADF;
    };
    if vfs.cur_fds_contains(newfd) {
        vfs.close_fd_inner(newfd);
    }
    if let Some(h) = vfs.handles.get_mut(&hid) {
        h.refcount += 1;
    }
    vfs.insert_fd(newfd, hid);
    let pid = crate::sched::current_pid();
    if let Some(set) = vfs.cloexec_by_pid.get_mut(&pid) {
        set.remove(&newfd);
    }
    newfd as i64
}

pub fn pipe2(flags: u64) -> Result<(u64, u64), i64> {
    let mut vfs = VFS.lock();
    let pipe_id = vfs.next_pipe_id;
    vfs.next_pipe_id += 1;
    vfs.pipes.insert(
        pipe_id,
        PipeState {
            buf: VecDeque::new(),
            readers: 1,
            writers: 1,
        },
    );
    let r_hid = vfs.alloc_handle(HandleKind::PipeRead { pipe_id });
    let w_hid = vfs.alloc_handle(HandleKind::PipeWrite { pipe_id });
    let r_fd = vfs.alloc_fd(r_hid, 3);
    let w_fd = vfs.alloc_fd(w_hid, 3);
    if (flags & O_CLOEXEC) != 0 {
        let pid = crate::sched::current_pid();
        let set = vfs.cloexec_by_pid.entry(pid).or_default();
        set.insert(r_fd);
        set.insert(w_fd);
    }
    Ok((r_fd, w_fd))
}

pub fn eventfd2(initval: u64, flags: u64) -> i64 {
    const EFD_NONBLOCK: u64 = 0o4000;
    let mut vfs = VFS.lock();
    let hid = vfs.alloc_handle(HandleKind::EventFd {
        counter: initval,
        nonblock: (flags & EFD_NONBLOCK) != 0,
    });
    let fd = vfs.alloc_fd(hid, 3);
    if (flags & O_CLOEXEC) != 0 {
        let pid = crate::sched::current_pid();
        vfs.cloexec_by_pid.entry(pid).or_default().insert(fd);
    }
    fd as i64
}

pub fn read(fd: u64, dst: &mut [u8]) -> i64 {
    let mut vfs = VFS.lock();
    let Some(hid) = vfs.cur_hid(fd) else {
        return EBADF;
    };

    enum ReadAction {
        Stdin,
        File(String, usize, bool),
        Pipe(u64),
        EventFd(u64, bool),
        InputEvent { nonblock: bool },
        MemFd(u64, usize),
        TimerFd(u64, u64, bool),
        SignalFd,
        UnixSocket(u64, bool),
        IsDir,
        Invalid,
    }

    let action = match vfs.handles.get(&hid).map(|h| &h.kind) {
        Some(HandleKind::Stdin) => ReadAction::Stdin,
        Some(HandleKind::RegularFile {
            path,
            offset,
            readable,
            ..
        }) => ReadAction::File(path.clone(), *offset, *readable),
        Some(HandleKind::PipeRead { pipe_id }) => ReadAction::Pipe(*pipe_id),
        Some(HandleKind::EventFd { counter, nonblock }) => ReadAction::EventFd(*counter, *nonblock),
        Some(HandleKind::InputEvent { nonblock }) => ReadAction::InputEvent {
            nonblock: *nonblock,
        },
        Some(HandleKind::MemFd { shm_id, offset }) => ReadAction::MemFd(*shm_id, *offset),
        Some(HandleKind::TimerFd {
            interval_ms,
            next_expire_ms,
            nonblock,
        }) => ReadAction::TimerFd(*interval_ms, *next_expire_ms, *nonblock),
        Some(HandleKind::SignalFd { .. }) => ReadAction::SignalFd,
        Some(HandleKind::UnixSocket { sock_id, nonblock }) => {
            ReadAction::UnixSocket(*sock_id, *nonblock)
        }
        Some(HandleKind::Directory { .. }) => ReadAction::IsDir,
        _ => ReadAction::Invalid,
    };

    match action {
        ReadAction::Stdin => {
            if vfs.stdin_offset >= vfs.stdin_buf.len() {
                return 0;
            }
            let avail = vfs.stdin_buf.len() - vfs.stdin_offset;
            let count = avail.min(dst.len());
            let start = vfs.stdin_offset;
            dst[..count].copy_from_slice(&vfs.stdin_buf[start..start + count]);
            vfs.stdin_offset += count;
            count as i64
        }
        ReadAction::File(path, offset, readable) => {
            if !readable {
                return EBADF;
            }
            let Some(file) = vfs.files.get(&path) else {
                return ENOENT;
            };
            if offset >= file.data.len() {
                return 0;
            }
            let avail = file.data.len() - offset;
            let count = avail.min(dst.len());
            dst[..count].copy_from_slice(&file.data[offset..offset + count]);
            if let Some(h) = vfs.handles.get_mut(&hid) {
                if let HandleKind::RegularFile { offset: ref mut off, .. } = h.kind {
                    *off = offset + count;
                }
            }
            count as i64
        }
        ReadAction::Pipe(pipe_id) => {
            drop(vfs);
            loop {
                let mut vfs2 = VFS.lock();
                let Some(pipe) = vfs2.pipes.get_mut(&pipe_id) else {
                    return EBADF;
                };
                if pipe.buf.is_empty() {
                    if pipe.writers == 0 {
                        return 0;
                    }
                    drop(vfs2);
                    crate::sched::yield_with_irq();
                    continue;
                }
                let count = pipe.buf.len().min(dst.len());
                for byte in dst[..count].iter_mut() {
                    *byte = pipe.buf.pop_front().unwrap();
                }
                vfs2.total_file_bytes = vfs2.total_file_bytes.saturating_sub(count as u64);
                return count as i64;
            }
        }
        ReadAction::EventFd(counter, nonblock) => {
            if dst.len() < 8 {
                return EINVAL;
            }
            if counter == 0 {
                return if nonblock { EAGAIN } else { EAGAIN };
            }
            dst[..8].copy_from_slice(&counter.to_le_bytes());
            if let Some(h) = vfs.handles.get_mut(&hid) {
                if let HandleKind::EventFd {
                    counter: ref mut c, ..
                } = h.kind
                {
                    *c = 0;
                }
            }
            8
        }
        ReadAction::IsDir => EISDIR,
        ReadAction::InputEvent { nonblock } => {
            drop(vfs);
            loop {
                crate::input::poll_ps2();
                let n = crate::input::read_evdev_bytes(dst);
                if n > 0 {
                    return n as i64;
                }
                if nonblock {
                    return EAGAIN;
                }
                x86_64::instructions::interrupts::enable_and_hlt();
                x86_64::instructions::interrupts::disable();
            }
        }
        ReadAction::MemFd(shm_id, offset) => {
            let n = crate::ipc::shm_read(shm_id, offset, dst);
            if let Some(h) = vfs.handles.get_mut(&hid) {
                if let HandleKind::MemFd { offset: ref mut off, .. } = h.kind {
                    *off += n;
                }
            }
            n as i64
        }
        ReadAction::TimerFd(interval_ms, next_expire_ms, nonblock) => {
            if dst.len() < 8 {
                return EINVAL;
            }
            if next_expire_ms == 0 {
                return EAGAIN;
            }
            let now = crate::timer::elapsed_ms();
            if now < next_expire_ms {
                if nonblock {
                    return EAGAIN;
                }
                drop(vfs);
                crate::sched::sleep_ticks(next_expire_ms - now);
                let mut vfs2 = VFS.lock();
                if let Some(h) = vfs2.handles.get_mut(&hid) {
                    if let HandleKind::TimerFd {
                        interval_ms: iv,
                        next_expire_ms: ref mut ne,
                        ..
                    } = h.kind
                    {
                        *ne = if iv > 0 {
                            crate::timer::elapsed_ms().saturating_add(iv)
                        } else {
                            0
                        };
                    }
                }
                dst[..8].copy_from_slice(&1u64.to_le_bytes());
                return 8;
            }
            let expirations = if interval_ms > 0 {
                1 + (now - next_expire_ms) / interval_ms
            } else {
                1
            };
            if let Some(h) = vfs.handles.get_mut(&hid) {
                if let HandleKind::TimerFd {
                    interval_ms: iv,
                    next_expire_ms: ref mut ne,
                    ..
                } = h.kind
                {
                    *ne = if iv > 0 {
                        now.saturating_add(iv)
                    } else {
                        0
                    };
                }
            }
            dst[..8].copy_from_slice(&expirations.to_le_bytes());
            8
        }
        ReadAction::SignalFd => EAGAIN,
        ReadAction::UnixSocket(sock_id, nonblock) => {
            drop(vfs);
            loop {
                match crate::ipc::unix_try_recv(sock_id, dst.len()) {
                    Ok(Some(msg)) => {
                        let n = msg.data.len().min(dst.len());
                        dst[..n].copy_from_slice(&msg.data[..n]);
                        return n as i64;
                    }
                    Ok(None) => {
                        if nonblock {
                            return EAGAIN;
                        }
                        crate::sched::yield_now();
                    }
                    Err(e) => return e,
                }
            }
        }
        ReadAction::Invalid => EBADF,
    }
}

pub fn write(fd: u64, src: &[u8]) -> i64 {
    let mut vfs = VFS.lock();
    let Some(hid) = vfs.cur_hid(fd) else {
        return EBADF;
    };

    enum WriteAction {
        Serial,
        File(String, usize, bool, bool),
        Pipe(u64),
        EventFd,
        MemFd(u64, usize),
        UnixSocket(u64),
        Invalid,
    }

    let action = match vfs.handles.get(&hid).map(|h| &h.kind) {
        Some(HandleKind::Stdout | HandleKind::Stderr) => WriteAction::Serial,
        Some(HandleKind::RegularFile {
            path,
            offset,
            writable,
            append,
            ..
        }) => WriteAction::File(path.clone(), *offset, *writable, *append),
        Some(HandleKind::PipeWrite { pipe_id }) => WriteAction::Pipe(*pipe_id),
        Some(HandleKind::EventFd { .. }) => WriteAction::EventFd,
        Some(HandleKind::MemFd { shm_id, offset }) => WriteAction::MemFd(*shm_id, *offset),
        Some(HandleKind::UnixSocket { sock_id, .. }) => WriteAction::UnixSocket(*sock_id),
        _ => WriteAction::Invalid,
    };

    match action {
        WriteAction::Serial => {
            drop(vfs);
            crate::serial::write_bytes(src);
            src.len() as i64
        }
        WriteAction::File(path, mut offset, writable, append) => {
            if !writable {
                return EBADF;
            }
            if !crate::hardening::allows_fs_write() {
                crate::audit::record_policy_denial();
                return EROFS;
            }
            let Some(existing) = vfs.files.get(&path) else {
                return ENOENT;
            };
            if existing.readonly {
                return EROFS;
            }
            let current_len = existing.data.len();
            if append {
                offset = current_len;
            }
            let Some(new_end) = offset.checked_add(src.len()) else {
                return EINVAL;
            };
            let growth = new_end.saturating_sub(current_len) as u64;
            vfs.check_ram_growth(growth);

            let Some(file_mut) = vfs.files.get_mut(&path) else {
                return ENOENT;
            };
            if new_end > file_mut.data.len() {
                file_mut.data.resize(new_end, 0);
            }
            file_mut.data[offset..new_end].copy_from_slice(src);
            vfs.total_file_bytes = vfs.total_file_bytes.saturating_add(growth);
            vfs.bytes_written_total = vfs.bytes_written_total.saturating_add(src.len() as u64);
            if let Some(h) = vfs.handles.get_mut(&hid) {
                if let HandleKind::RegularFile { offset: ref mut off, .. } = h.kind {
                    *off = new_end;
                }
            }
            src.len() as i64
        }
        WriteAction::Pipe(pipe_id) => {
            let readers = vfs.pipes.get(&pipe_id).map(|p| p.readers).unwrap_or(0);
            if readers == 0 {
                return EPIPE;
            }
            vfs.check_ram_growth(src.len() as u64);
            let Some(pipe) = vfs.pipes.get_mut(&pipe_id) else {
                return EBADF;
            };
            pipe.buf.extend(src);
            vfs.total_file_bytes = vfs.total_file_bytes.saturating_add(src.len() as u64);
            src.len() as i64
        }
        WriteAction::EventFd => {
            if src.len() < 8 {
                return EINVAL;
            }
            let val = u64::from_le_bytes([
                src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
            ]);
            if val == u64::MAX {
                return EINVAL;
            }
            if let Some(h) = vfs.handles.get_mut(&hid) {
                if let HandleKind::EventFd {
                    counter: ref mut c, ..
                } = h.kind
                {
                    *c = c.saturating_add(val);
                }
            }
            8
        }
        WriteAction::MemFd(shm_id, offset) => {
            let n = crate::ipc::shm_write(shm_id, offset, src);
            if let Some(h) = vfs.handles.get_mut(&hid) {
                if let HandleKind::MemFd { offset: ref mut off, .. } = h.kind {
                    *off += n;
                }
            }
            n as i64
        }
        WriteAction::UnixSocket(sock_id) => {
            drop(vfs);
            crate::ipc::unix_send(sock_id, src, Vec::new())
        }
        WriteAction::Invalid => EBADF,
    }
}

pub fn pread(fd: u64, offset: usize, dst: &mut [u8]) -> i64 {
    let vfs = VFS.lock();
    let Some(hid) = vfs.cur_hid(fd) else {
        return EBADF;
    };
    let Some(h) = vfs.handles.get(&hid) else {
        return EBADF;
    };
    let HandleKind::RegularFile { path, readable, .. } = &h.kind else {
        return ESPIPE;
    };
    if !*readable {
        return EBADF;
    }
    let Some(file) = vfs.files.get(path) else {
        return ENOENT;
    };
    if offset >= file.data.len() {
        return 0;
    }
    let avail = file.data.len() - offset;
    let count = avail.min(dst.len());
    dst[..count].copy_from_slice(&file.data[offset..offset + count]);
    count as i64
}

pub fn pwrite(fd: u64, offset: usize, src: &[u8]) -> i64 {
    if !crate::hardening::allows_fs_write() {
        crate::audit::record_policy_denial();
        return EROFS;
    }
    let mut vfs = VFS.lock();
    let Some(hid) = vfs.cur_hid(fd) else {
        return EBADF;
    };
    let (path, writable) = match vfs.handles.get(&hid).map(|h| &h.kind) {
        Some(HandleKind::RegularFile { path, writable, .. }) => (path.clone(), *writable),
        _ => return ESPIPE,
    };
    if !writable {
        return EBADF;
    }
    let Some(existing) = vfs.files.get(&path) else {
        return ENOENT;
    };
    if existing.readonly {
        return EROFS;
    }
    let current_len = existing.data.len();
    let Some(new_end) = offset.checked_add(src.len()) else {
        return EINVAL;
    };
    let growth = new_end.saturating_sub(current_len) as u64;
    vfs.check_ram_growth(growth);

    let Some(file_mut) = vfs.files.get_mut(&path) else {
        return ENOENT;
    };
    if new_end > file_mut.data.len() {
        file_mut.data.resize(new_end, 0);
    }
    file_mut.data[offset..new_end].copy_from_slice(src);
    vfs.total_file_bytes = vfs.total_file_bytes.saturating_add(growth);
    vfs.bytes_written_total = vfs.bytes_written_total.saturating_add(src.len() as u64);
    src.len() as i64
}

pub fn read_file_region(fd: u64, offset: usize, len: usize) -> Result<Vec<u8>, i64> {
    let vfs = VFS.lock();
    let hid = vfs.cur_hid(fd).ok_or(EBADF)?;
    let h = vfs.handles.get(&hid).ok_or(EBADF)?;
    let HandleKind::RegularFile { path, readable, .. } = &h.kind else {
        return Err(EBADF);
    };
    if !*readable {
        return Err(EACCES);
    }
    let file = vfs.files.get(path).ok_or(ENOENT)?;
    if offset >= file.data.len() || len == 0 {
        return Ok(Vec::new());
    }
    let end = offset.saturating_add(len).min(file.data.len());
    Ok(file.data[offset..end].to_vec())
}

pub fn ftruncate(fd: u64, new_len: u64) -> i64 {
    if !crate::hardening::allows_fs_write() {
        crate::audit::record_policy_denial();
        return EROFS;
    }
    let mut vfs = VFS.lock();
    let Some(hid) = vfs.cur_hid(fd) else {
        return EBADF;
    };
    match vfs.handles.get(&hid).map(|h| &h.kind) {
        Some(HandleKind::MemFd { shm_id, .. }) => {
            let shm_id = *shm_id;
            drop(vfs);
            crate::ipc::shm_resize(shm_id, new_len as usize);
            return 0;
        }
        Some(HandleKind::RegularFile { .. }) => {}
        _ => return EINVAL,
    }
    let (path, writable) = match vfs.handles.get(&hid).map(|h| &h.kind) {
        Some(HandleKind::RegularFile { path, writable, .. }) => (path.clone(), *writable),
        _ => return EINVAL,
    };
    if !writable {
        return EINVAL;
    }
    let Some(existing) = vfs.files.get(&path) else {
        return ENOENT;
    };
    if existing.readonly {
        return EROFS;
    }
    let cur_len = existing.data.len() as u64;
    if new_len > cur_len {
        vfs.check_ram_growth(new_len - cur_len);
    }
    let Some(file_mut) = vfs.files.get_mut(&path) else {
        return ENOENT;
    };
    file_mut.data.resize(new_len as usize, 0);
    if new_len >= cur_len {
        vfs.total_file_bytes = vfs.total_file_bytes.saturating_add(new_len - cur_len);
    } else {
        vfs.total_file_bytes = vfs.total_file_bytes.saturating_sub(cur_len - new_len);
    }
    0
}

pub fn lseek(fd: u64, offset: i64, whence: u64) -> i64 {
    let mut vfs = VFS.lock();
    let Some(hid) = vfs.cur_hid(fd) else {
        return EBADF;
    };
    if let Some(HandleKind::MemFd { shm_id, offset: cur_off }) = vfs.handles.get(&hid).map(|h| &h.kind) {
        let shm_id = *shm_id;
        let cur = *cur_off as i64;
        let file_len = crate::ipc::shm_size(shm_id) as i64;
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
        if let Some(h) = vfs.handles.get_mut(&hid) {
            if let HandleKind::MemFd { offset: ref mut off, .. } = h.kind {
                *off = new_pos as usize;
            }
        }
        return new_pos;
    }
    let (path, cur) = match vfs.handles.get(&hid).map(|h| &h.kind) {
        Some(HandleKind::RegularFile { path, offset, .. }) => (path.clone(), *offset as i64),
        _ => return ESPIPE,
    };
    let file_len = vfs.files.get(&path).map(|f| f.data.len() as i64).unwrap_or(0);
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
    if let Some(h) = vfs.handles.get_mut(&hid) {
        if let HandleKind::RegularFile { offset: ref mut off, .. } = h.kind {
            *off = new_pos as usize;
        }
    }
    new_pos
}

pub fn unlink_at(dirfd: i32, raw_path: &str, flags: u64) -> i64 {
    if (flags & AT_REMOVEDIR) != 0 {
        return rmdir_at(dirfd, raw_path);
    }
    if !crate::hardening::allows_fs_write() {
        crate::audit::record_policy_denial();
        return EROFS;
    }
    let mut vfs = VFS.lock();
    let path = match vfs.resolve_path(dirfd, raw_path) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if vfs.dirs.contains(&path) {
        return EISDIR;
    }
    if let Some(existing) = vfs.files.get(&path) {
        if existing.readonly {
            return EROFS;
        }
    } else {
        return ENOENT;
    }
    if let Some(removed) = vfs.files.remove(&path) {
        if !removed.readonly {
            vfs.total_file_bytes = vfs.total_file_bytes.saturating_sub(removed.data.len() as u64);
        }
    }
    0
}

pub fn rename_at(old_dirfd: i32, old_raw: &str, new_dirfd: i32, new_raw: &str) -> i64 {
    if !crate::hardening::allows_fs_write() {
        crate::audit::record_policy_denial();
        return EROFS;
    }
    let mut vfs = VFS.lock();
    let old_path = match vfs.resolve_path(old_dirfd, old_raw) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let new_path = match vfs.resolve_path(new_dirfd, new_raw) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if old_path == new_path {
        return 0;
    }
    let new_parent = VfsState::parent_dir(&new_path);
    if !vfs.dirs.contains(new_parent) {
        return ENOENT;
    }

    if let Some(old_file) = vfs.files.get(&old_path) {
        if old_file.readonly {
            return EROFS;
        }
        if let Some(dst_file) = vfs.files.get(&new_path) {
            if dst_file.readonly {
                return EROFS;
            }
        }
        let moved = vfs.files.remove(&old_path).unwrap();
        if let Some(replaced) = vfs.files.insert(new_path, moved) {
            if !replaced.readonly {
                vfs.total_file_bytes = vfs.total_file_bytes.saturating_sub(replaced.data.len() as u64);
            }
        }
        return 0;
    }

    if vfs.dirs.contains(&old_path) {
        if vfs.files.contains_key(&new_path) {
            return ENOTDIR;
        }
        let old_prefix = format!("{}/", old_path);
        let child_dirs: Vec<String> = vfs
            .dirs
            .iter()
            .filter(|d| *d == &old_path || d.starts_with(&old_prefix))
            .cloned()
            .collect();
        for d in child_dirs {
            vfs.dirs.remove(&d);
            let suffix = &d[old_path.len()..];
            vfs.dirs.insert(format!("{}{}", new_path, suffix));
        }
        let child_files: Vec<String> = vfs
            .files
            .keys()
            .filter(|f| f.starts_with(&old_prefix))
            .cloned()
            .collect();
        for f in child_files {
            if let Some(v) = vfs.files.remove(&f) {
                let suffix = &f[old_path.len()..];
                vfs.files.insert(format!("{}{}", new_path, suffix), v);
            }
        }
        return 0;
    }

    ENOENT
}

pub fn getdents64(fd: u64, dst: &mut [u8]) -> i64 {
    let mut vfs = VFS.lock();
    let Some(hid) = vfs.cur_hid(fd) else {
        return EBADF;
    };
    let Some(h) = vfs.handles.get_mut(&hid) else {
        return EBADF;
    };
    let HandleKind::Directory { entries, cursor, .. } = &mut h.kind else {
        return ENOTDIR;
    };

    let mut written = 0usize;
    while *cursor < entries.len() {
        let (name, is_dir) = &entries[*cursor];
        let name_bytes = name.as_bytes();
        let raw_len = 19 + name_bytes.len() + 1;
        let reclen = (raw_len + 7) & !7;
        if written + reclen > dst.len() {
            if written == 0 {
                return EINVAL;
            }
            break;
        }

        let rec = &mut dst[written..written + reclen];
        rec.fill(0);
        let d_ino: u64 = (*cursor as u64) + 1;
        let d_off: i64 = (*cursor as i64) + 1;
        let d_type: u8 = if *is_dir { 4 } else { 8 };

        rec[0..8].copy_from_slice(&d_ino.to_le_bytes());
        rec[8..16].copy_from_slice(&d_off.to_le_bytes());
        rec[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
        rec[18] = d_type;
        rec[19..19 + name_bytes.len()].copy_from_slice(name_bytes);
        rec[19 + name_bytes.len()] = 0;

        written += reclen;
        *cursor += 1;
    }
    written as i64
}

pub fn stat_fd(fd: u64) -> Result<(u32, u64), i64> {
    let vfs = VFS.lock();
    let hid = vfs.cur_hid(fd).ok_or(EBADF)?;
    let h = vfs.handles.get(&hid).ok_or(EBADF)?;
    match &h.kind {
        HandleKind::Stdin | HandleKind::Stdout | HandleKind::Stderr => Ok((0o020666, 0)),
        HandleKind::Framebuffer | HandleKind::InputEvent { .. } => Ok((0o020666, 0)),
        HandleKind::Directory { .. } => Ok((0o040755, 0)),
        HandleKind::PipeRead { .. } | HandleKind::PipeWrite { .. } => Ok((0o010600, 0)),
        HandleKind::EventFd { .. }
        | HandleKind::Epoll { .. }
        | HandleKind::TimerFd { .. }
        | HandleKind::SignalFd { .. }
        | HandleKind::UnixSocket { .. } => Ok((0o100600, 0)),
        HandleKind::MemFd { shm_id, .. } => Ok((0o100600, crate::ipc::shm_size(*shm_id) as u64)),
        HandleKind::RegularFile { path, .. } => {
            let file = vfs.files.get(path).ok_or(ENOENT)?;
            let mode = if file.readonly { 0o100444 } else { 0o100644 };
            Ok((mode, file.data.len() as u64))
        }
    }
}

pub fn stat_path_at(dirfd: i32, raw_path: &str) -> Result<(u32, u64), i64> {
    let vfs = VFS.lock();
    let path = vfs.resolve_path(dirfd, raw_path)?;
    if path == "/dev/fb0" || path == "/dev/input/event0" {
        return Ok((0o020666, 0));
    }
    if vfs.dirs.contains(&path) {
        return Ok((0o040755, 0));
    }
    if let Some(file) = vfs.files.get(&path) {
        let mode = if file.readonly { 0o100444 } else { 0o100644 };
        return Ok((mode, file.data.len() as u64));
    }
    Err(ENOENT)
}

pub fn fd_readiness(fd: u64) -> Option<u32> {
    VFS.lock().readiness_for_fd(fd)
}

pub fn is_framebuffer_fd(fd: u64) -> bool {
    let vfs = VFS.lock();
    let Some(hid) = vfs.cur_hid(fd) else {
        return false;
    };
    matches!(
        vfs.handles.get(&hid).map(|h| &h.kind),
        Some(HandleKind::Framebuffer)
    )
}

pub fn is_input_fd(fd: u64) -> bool {
    let vfs = VFS.lock();
    let Some(hid) = vfs.cur_hid(fd) else {
        return false;
    };
    matches!(
        vfs.handles.get(&hid).map(|h| &h.kind),
        Some(HandleKind::InputEvent { .. })
    )
}

pub fn epoll_create1() -> i64 {
    let mut vfs = VFS.lock();
    let hid = vfs.alloc_handle(HandleKind::Epoll {
        interests: BTreeMap::new(),
    });
    vfs.alloc_fd(hid, 3) as i64
}

pub fn epoll_ctl(epfd: u64, op: u64, target_fd: u64, events: u32, data: u64) -> i64 {
    if epfd == target_fd {
        return EINVAL;
    }
    let mut vfs = VFS.lock();
    if !vfs.cur_fds_contains(target_fd) {
        return EBADF;
    }
    let Some(hid) = vfs.cur_hid(epfd) else {
        return EBADF;
    };
    let Some(h) = vfs.handles.get_mut(&hid) else {
        return EBADF;
    };
    let HandleKind::Epoll { interests } = &mut h.kind else {
        return EINVAL;
    };

    match op {
        EPOLL_CTL_ADD => {
            if interests.contains_key(&target_fd) {
                return EEXIST;
            }
            interests.insert(target_fd, (events, data));
            0
        }
        EPOLL_CTL_MOD => {
            if !interests.contains_key(&target_fd) {
                return ENOENT;
            }
            interests.insert(target_fd, (events, data));
            0
        }
        EPOLL_CTL_DEL => {
            if interests.remove(&target_fd).is_none() {
                return ENOENT;
            }
            0
        }
        _ => EINVAL,
    }
}

pub fn epoll_wait(epfd: u64, max_events: usize) -> Result<Vec<(u32, u64)>, i64> {
    let vfs = VFS.lock();
    let hid = vfs.cur_hid(epfd).ok_or(EBADF)?;
    let h = vfs.handles.get(&hid).ok_or(EBADF)?;
    let HandleKind::Epoll { interests } = &h.kind else {
        return Err(EINVAL);
    };

    let mut ready = Vec::new();
    for (&fd, &(mask, data)) in interests {
        if ready.len() >= max_events {
            break;
        }
        if let Some(revents) = vfs.readiness_for_fd(fd) {
            let matched = revents & (mask | POLLERR | POLLHUP);
            if matched != 0 {
                ready.push((matched, data));
            }
        }
    }
    Ok(ready)
}

pub fn emit_exports() {
    let exports: Vec<(String, Option<Vec<u8>>)> = {
        let vfs = VFS.lock();
        if vfs.export_paths.is_empty() {
            return;
        }
        vfs.export_paths
            .iter()
            .map(|p| (p.clone(), vfs.files.get(p).map(|f| f.data.clone())))
            .collect()
    };

    const HEX: &[u8; 16] = b"0123456789abcdef";
    serial_println!();
    for (path, maybe_data) in exports {
        match maybe_data {
            Some(data) => {
                serial_println!("---RANEL-EXPORT-BEGIN {} {}---", path, data.len());
                for chunk in data.chunks(128) {
                    let mut hex_str = String::with_capacity(chunk.len() * 2);
                    for &b in chunk {
                        hex_str.push(HEX[(b >> 4) as usize] as char);
                        hex_str.push(HEX[(b & 0x0F) as usize] as char);
                    }
                    serial_println!("---RANEL-EXPORT-DATA {}---", hex_str);
                }
                serial_println!("---RANEL-EXPORT-END---");
            }
            None => {
                serial_println!("---RANEL-EXPORT-MISSING {}---", path);
            }
        }
    }
}

pub fn open_memfd(size: usize) -> i64 {
    let shm_id = crate::ipc::create_shm(None, size);
    let mut vfs = VFS.lock();
    let hid = vfs.alloc_handle(HandleKind::MemFd { shm_id, offset: 0 });
    vfs.alloc_fd(hid, 3) as i64
}

pub fn memfd_shm_id_for_fd(fd: u64) -> Option<u64> {
    let vfs = VFS.lock();
    let hid = vfs.cur_hid(fd)?;
    match vfs.handles.get(&hid).map(|h| &h.kind) {
        Some(HandleKind::MemFd { shm_id, .. }) => Some(*shm_id),
        _ => None,
    }
}

pub fn open_timerfd(nonblock: bool) -> i64 {
    let mut vfs = VFS.lock();
    let hid = vfs.alloc_handle(HandleKind::TimerFd {
        interval_ms: 0,
        next_expire_ms: 0,
        nonblock,
    });
    vfs.alloc_fd(hid, 3) as i64
}

pub fn set_timerfd(fd: u64, interval_ms: u64, initial_ms: u64) -> i64 {
    let mut vfs = VFS.lock();
    let Some(hid) = vfs.cur_hid(fd) else {
        return EBADF;
    };
    let Some(h) = vfs.handles.get_mut(&hid) else {
        return EBADF;
    };
    let HandleKind::TimerFd {
        interval_ms: ref mut iv,
        next_expire_ms: ref mut ne,
        ..
    } = h.kind
    else {
        return EINVAL;
    };
    *iv = interval_ms;
    *ne = if initial_ms > 0 {
        crate::timer::elapsed_ms().saturating_add(initial_ms)
    } else {
        0
    };
    0
}

pub fn get_timerfd(fd: u64) -> Option<(u64, u64)> {
    let vfs = VFS.lock();
    let hid = vfs.cur_hid(fd)?;
    match vfs.handles.get(&hid).map(|h| &h.kind) {
        Some(HandleKind::TimerFd {
            interval_ms,
            next_expire_ms,
            ..
        }) => {
            let now = crate::timer::elapsed_ms();
            let rem = next_expire_ms.saturating_sub(now);
            Some((*interval_ms, rem))
        }
        _ => None,
    }
}

pub fn open_signalfd(mask: u64, nonblock: bool) -> i64 {
    let mut vfs = VFS.lock();
    let hid = vfs.alloc_handle(HandleKind::SignalFd {
        _mask: mask,
        _nonblock: nonblock,
    });
    vfs.alloc_fd(hid, 3) as i64
}

pub fn open_unix_socket(sock_id: u64, nonblock: bool) -> i64 {
    let mut vfs = VFS.lock();
    let hid = vfs.alloc_handle(HandleKind::UnixSocket { sock_id, nonblock });
    vfs.alloc_fd(hid, 3) as i64
}

pub fn unix_sock_id_for_fd(fd: u64) -> Option<(u64, bool)> {
    let vfs = VFS.lock();
    let hid = vfs.cur_hid(fd)?;
    match vfs.handles.get(&hid).map(|h| &h.kind) {
        Some(HandleKind::UnixSocket { sock_id, nonblock }) => Some((*sock_id, *nonblock)),
        _ => None,
    }
}

pub fn export_handle_for_fd(fd: u64) -> Option<u64> {
    let mut vfs = VFS.lock();
    let hid = vfs.cur_hid(fd)?;
    if let Some(h) = vfs.handles.get_mut(&hid) {
        h.refcount += 1;
        Some(hid)
    } else {
        None
    }
}

pub fn install_handle_as_fd(hid: u64) -> i64 {
    let mut vfs = VFS.lock();
    if !vfs.handles.contains_key(&hid) {
        return EBADF;
    }
    vfs.alloc_fd(hid, 3) as i64
}

pub fn fork_fds(parent_pid: u64, child_pid: u64) {
    let mut vfs = VFS.lock();
    let cloned = vfs
        .fds_by_pid
        .get(&parent_pid)
        .cloned()
        .unwrap_or_default();
    for &hid in cloned.values() {
        if let Some(h) = vfs.handles.get_mut(&hid) {
            h.refcount += 1;
        }
    }
    vfs.fds_by_pid.insert(child_pid, cloned);
    if let Some(cset) = vfs.cloexec_by_pid.get(&parent_pid).cloned() {
        vfs.cloexec_by_pid.insert(child_pid, cset);
    }
}

pub fn set_cloexec(fd: u64, enabled: bool) {
    let mut vfs = VFS.lock();
    if !vfs.cur_fds_contains(fd) {
        return;
    }
    let pid = crate::sched::current_pid();
    if enabled {
        vfs.cloexec_by_pid.entry(pid).or_default().insert(fd);
    } else if let Some(set) = vfs.cloexec_by_pid.get_mut(&pid) {
        set.remove(&fd);
    }
}

pub fn get_cloexec(fd: u64) -> i64 {
    let vfs = VFS.lock();
    if !vfs.cur_fds_contains(fd) {
        return EBADF;
    }
    let pid = crate::sched::current_pid();
    let is_set = vfs
        .cloexec_by_pid
        .get(&pid)
        .map(|s| s.contains(&fd))
        .unwrap_or(false);
    i64::from(is_set)
}

pub fn close_cloexec_fds() {
    let mut vfs = VFS.lock();
    let pid = crate::sched::current_pid();
    let to_close: Vec<u64> = vfs
        .cloexec_by_pid
        .remove(&pid)
        .map(|s| s.into_iter().collect())
        .unwrap_or_default();
    for fd in to_close {
        vfs.close_fd_for_pid(pid, fd);
    }
}

pub fn close_process_fds(pid: u64) {
    let mut vfs = VFS.lock();
    vfs.cloexec_by_pid.remove(&pid);
    let fds_to_close: Vec<u64> = vfs
        .fds_by_pid
        .get(&pid)
        .map(|m| m.keys().copied().collect())
        .unwrap_or_default();
    for fd in fds_to_close {
        vfs.close_fd_for_pid(pid, fd);
    }
    vfs.fds_by_pid.remove(&pid);
}
