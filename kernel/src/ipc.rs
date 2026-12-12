use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

#[derive(Clone)]
pub struct UnixMsg {
    pub data: Vec<u8>,
    pub rights_handles: Vec<u64>,
}

pub struct UnixSocketState {
    pub sock_type: u32, // 1=STREAM, 2=DGRAM, 5=SEQPACKET
    pub bound_addr: Option<String>,
    pub listening: bool,
    pub peer_id: Option<u64>,
    pub accept_queue: VecDeque<u64>,
    pub recv_queue: VecDeque<UnixMsg>,
    pub closed: bool,
}

struct IpcState {
    sockets: BTreeMap<u64, UnixSocketState>,
    bound_addrs: BTreeMap<String, u64>,
    shm_by_key: BTreeMap<i32, u64>,
    shm_data: BTreeMap<u64, Vec<u8>>,
    shm_frames: BTreeMap<u64, Vec<u64>>,
    shm_attached: BTreeMap<u64, u64>, // vaddr -> shm_id
}

impl IpcState {
    const fn new() -> Self {
        Self {
            sockets: BTreeMap::new(),
            bound_addrs: BTreeMap::new(),
            shm_by_key: BTreeMap::new(),
            shm_data: BTreeMap::new(),
            shm_frames: BTreeMap::new(),
            shm_attached: BTreeMap::new(),
        }
    }
}

static IPC: Mutex<IpcState> = Mutex::new(IpcState::new());
static NEXT_SOCK_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_SHM_ID: AtomicU64 = AtomicU64::new(1);

pub fn create_unix_socket(sock_type: u32) -> u64 {
    let id = NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed);
    IPC.lock().sockets.insert(
        id,
        UnixSocketState {
            sock_type: sock_type & 0xF,
            bound_addr: None,
            listening: false,
            peer_id: None,
            accept_queue: VecDeque::new(),
            recv_queue: VecDeque::new(),
            closed: false,
        },
    );
    id
}

pub fn create_unix_pair(sock_type: u32) -> (u64, u64) {
    let a = NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed);
    let b = NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed);
    let mut st = IPC.lock();
    st.sockets.insert(
        a,
        UnixSocketState {
            sock_type: sock_type & 0xF,
            bound_addr: None,
            listening: false,
            peer_id: Some(b),
            accept_queue: VecDeque::new(),
            recv_queue: VecDeque::new(),
            closed: false,
        },
    );
    st.sockets.insert(
        b,
        UnixSocketState {
            sock_type: sock_type & 0xF,
            bound_addr: None,
            listening: false,
            peer_id: Some(a),
            accept_queue: VecDeque::new(),
            recv_queue: VecDeque::new(),
            closed: false,
        },
    );
    (a, b)
}

pub fn unix_bind(sock_id: u64, addr: &str) -> i64 {
    let mut st = IPC.lock();
    if st.bound_addrs.contains_key(addr) {
        return -98; // EADDRINUSE
    }
    if let Some(s) = st.sockets.get_mut(&sock_id) {
        s.bound_addr = Some(String::from(addr));
        st.bound_addrs.insert(String::from(addr), sock_id);
        0
    } else {
        -88 // ENOTSOCK
    }
}

pub fn unix_listen(sock_id: u64) -> i64 {
    let mut st = IPC.lock();
    if let Some(s) = st.sockets.get_mut(&sock_id) {
        s.listening = true;
        0
    } else {
        -88
    }
}

pub fn unix_connect(sock_id: u64, addr: &str) -> i64 {
    let mut st = IPC.lock();
    let Some(&listener_id) = st.bound_addrs.get(addr) else {
        return -111; // ECONNREFUSED
    };
    let is_dgram = st
        .sockets
        .get(&sock_id)
        .map(|s| s.sock_type == 2)
        .unwrap_or(false);
    if is_dgram {
        if let Some(s) = st.sockets.get_mut(&sock_id) {
            s.peer_id = Some(listener_id);
        }
        return 0;
    }

    let is_listening = st
        .sockets
        .get(&listener_id)
        .map(|s| s.listening)
        .unwrap_or(false);
    if !is_listening {
        return -111;
    }

    let server_conn_id = NEXT_SOCK_ID.fetch_add(1, Ordering::Relaxed);
    let stype = st.sockets.get(&sock_id).map(|s| s.sock_type).unwrap_or(1);
    st.sockets.insert(
        server_conn_id,
        UnixSocketState {
            sock_type: stype,
            bound_addr: Some(String::from(addr)),
            listening: false,
            peer_id: Some(sock_id),
            accept_queue: VecDeque::new(),
            recv_queue: VecDeque::new(),
            closed: false,
        },
    );
    if let Some(client) = st.sockets.get_mut(&sock_id) {
        client.peer_id = Some(server_conn_id);
    }
    if let Some(listener) = st.sockets.get_mut(&listener_id) {
        listener.accept_queue.push_back(server_conn_id);
    }
    0
}

pub fn unix_try_accept(sock_id: u64) -> Result<Option<u64>, i64> {
    let mut st = IPC.lock();
    let Some(s) = st.sockets.get_mut(&sock_id) else {
        return Err(-88);
    };
    if !s.listening {
        return Err(-22);
    }
    Ok(s.accept_queue.pop_front())
}

pub fn unix_send(sock_id: u64, data: &[u8], rights: Vec<u64>) -> i64 {
    let mut st = IPC.lock();
    let peer = st.sockets.get(&sock_id).and_then(|s| s.peer_id);
    let Some(peer_id) = peer else {
        return -107; // ENOTCONN
    };
    let Some(peer_sock) = st.sockets.get_mut(&peer_id) else {
        return -32; // EPIPE
    };
    if peer_sock.closed {
        return -32;
    }
    peer_sock.recv_queue.push_back(UnixMsg {
        data: data.to_vec(),
        rights_handles: rights,
    });
    data.len() as i64
}

pub fn unix_try_recv(sock_id: u64, max_len: usize) -> Result<Option<UnixMsg>, i64> {
    let mut st = IPC.lock();
    let Some(s) = st.sockets.get_mut(&sock_id) else {
        return Err(-88);
    };
    let Some(mut msg) = s.recv_queue.pop_front() else {
        if s.closed {
            return Ok(Some(UnixMsg {
                data: Vec::new(),
                rights_handles: Vec::new(),
            }));
        }
        return Ok(None);
    };
    if s.sock_type == 1 && msg.data.len() > max_len {
        let remainder = msg.data.split_off(max_len);
        s.recv_queue.push_front(UnixMsg {
            data: remainder,
            rights_handles: Vec::new(),
        });
    } else if msg.data.len() > max_len {
        msg.data.truncate(max_len);
    }
    Ok(Some(msg))
}

pub fn unix_poll_ready(sock_id: u64) -> (bool, bool) {
    let st = IPC.lock();
    let Some(s) = st.sockets.get(&sock_id) else {
        return (false, false);
    };
    let readable = !s.recv_queue.is_empty() || !s.accept_queue.is_empty() || s.closed;
    let writable = s.peer_id.is_some();
    (readable, writable)
}

pub fn unix_close(sock_id: u64) {
    let mut st = IPC.lock();
    let addr_to_remove = if let Some(s) = st.sockets.get_mut(&sock_id) {
        s.closed = true;
        s.bound_addr.take()
    } else {
        None
    };
    if let Some(addr) = addr_to_remove {
        st.bound_addrs.remove(&addr);
    }
}

pub fn create_shm(key: Option<i32>, size: usize) -> u64 {
    let mut st = IPC.lock();
    if let Some(k) = key {
        if k != 0 {
            if let Some(&existing) = st.shm_by_key.get(&k) {
                return existing;
            }
        }
    }
    let id = NEXT_SHM_ID.fetch_add(1, Ordering::Relaxed);
    if let Some(k) = key {
        if k != 0 {
            st.shm_by_key.insert(k, id);
        }
    }
    st.shm_data.insert(id, vec![0u8; size]);
    id
}

pub fn shm_size(shm_id: u64) -> usize {
    IPC.lock().shm_data.get(&shm_id).map(|v| v.len()).unwrap_or(0)
}

pub fn shm_resize(shm_id: u64, new_size: usize) {
    if let Some(v) = IPC.lock().shm_data.get_mut(&shm_id) {
        v.resize(new_size, 0);
    }
}

pub fn shm_read(shm_id: u64, offset: usize, dst: &mut [u8]) -> usize {
    let st = IPC.lock();
    let Some(v) = st.shm_data.get(&shm_id) else {
        return 0;
    };
    if offset >= v.len() {
        return 0;
    }
    let n = (v.len() - offset).min(dst.len());
    dst[..n].copy_from_slice(&v[offset..offset + n]);
    n
}

pub fn shm_write(shm_id: u64, offset: usize, src: &[u8]) -> usize {
    let mut st = IPC.lock();
    let Some(v) = st.shm_data.get_mut(&shm_id) else {
        return 0;
    };
    let end = offset.saturating_add(src.len());
    if end > v.len() {
        v.resize(end, 0);
    }
    v[offset..end].copy_from_slice(src);
    src.len()
}

pub fn shm_get_or_init_frames<F>(shm_id: u64, page_count: usize, mut alloc_fn: F) -> Option<Vec<u64>>
where
    F: FnMut(Option<&[u8]>) -> Option<u64>,
{
    let mut st = IPC.lock();
    if let Some(frames) = st.shm_frames.get(&shm_id) {
        if frames.len() >= page_count {
            return Some(frames[..page_count].to_vec());
        }
    }
    let data_copy = st.shm_data.get(&shm_id).cloned().unwrap_or_default();
    let mut frames = st.shm_frames.get(&shm_id).cloned().unwrap_or_default();
    for idx in frames.len()..page_count {
        let start = idx * 4096;
        let slice = if start < data_copy.len() {
            let end = (start + 4096).min(data_copy.len());
            Some(&data_copy[start..end])
        } else {
            None
        };
        let phys = alloc_fn(slice)?;
        frames.push(phys);
    }
    st.shm_frames.insert(shm_id, frames.clone());
    Some(frames)
}

pub fn record_shm_attach(vaddr: u64, shm_id: u64) {
    IPC.lock().shm_attached.insert(vaddr, shm_id);
}

pub fn remove_shm_attach(vaddr: u64) -> Option<u64> {
    IPC.lock().shm_attached.remove(&vaddr)
}
