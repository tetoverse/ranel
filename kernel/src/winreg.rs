use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;

pub const HKEY_CLASSES_ROOT: u64 = 0x8000_0000;
pub const HKEY_CURRENT_USER: u64 = 0x8000_0001;
pub const HKEY_LOCAL_MACHINE: u64 = 0x8000_0002;
pub const HKEY_USERS: u64 = 0x8000_0003;

pub const ERROR_SUCCESS: u32 = 0;
pub const ERROR_FILE_NOT_FOUND: u32 = 2;
pub const ERROR_INVALID_HANDLE: u32 = 6;

const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;

#[derive(Clone)]
pub struct RegEntry {
    pub reg_type: u32,
    pub data: Vec<u8>,
}

struct WinRegState {
    keys: BTreeMap<String, BTreeMap<String, RegEntry>>,
    handles: BTreeMap<u64, String>,
}

impl WinRegState {
    const fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
            handles: BTreeMap::new(),
        }
    }
}

static STATE: Mutex<WinRegState> = Mutex::new(WinRegState::new());
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(0x9000_0001);

fn encode_utf16le_nul(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn root_name(hkey: u64) -> Option<&'static str> {
    match hkey {
        HKEY_CLASSES_ROOT => Some("HKCR"),
        HKEY_CURRENT_USER => Some("HKCU"),
        HKEY_LOCAL_MACHINE => Some("HKLM"),
        HKEY_USERS => Some("HKU"),
        _ => None,
    }
}

fn normalize_path(base: &str, subkey: &str) -> String {
    let clean = subkey.trim_matches('\\').to_ascii_uppercase();
    if clean.is_empty() {
        String::from(base)
    } else {
        format!("{}\\{}", base, clean)
    }
}

fn resolve_key(st: &WinRegState, hkey: u64) -> Option<String> {
    if let Some(root) = root_name(hkey) {
        return Some(String::from(root));
    }
    st.handles.get(&hkey).cloned()
}

pub fn init() {
    NEXT_HANDLE.store(0x9000_0001, Ordering::Relaxed);
    let mut st = STATE.lock();
    st.keys.clear();
    st.handles.clear();

    let mut nt_ver = BTreeMap::new();
    nt_ver.insert(
        String::from("PRODUCTNAME"),
        RegEntry {
            reg_type: REG_SZ,
            data: encode_utf16le_nul("Windows 11 Pro"),
        },
    );
    nt_ver.insert(
        String::from("CURRENTBUILD"),
        RegEntry {
            reg_type: REG_SZ,
            data: encode_utf16le_nul("22631"),
        },
    );
    nt_ver.insert(
        String::from("SYSTEMROOT"),
        RegEntry {
            reg_type: REG_SZ,
            data: encode_utf16le_nul("C:\\Windows"),
        },
    );
    st.keys.insert(
        String::from("HKLM\\SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION"),
        nt_ver,
    );

    let mut cpu = BTreeMap::new();
    cpu.insert(
        String::from("PROCESSORNAMESTRING"),
        RegEntry {
            reg_type: REG_SZ,
            data: encode_utf16le_nul("Intel(R) Core(TM) i7-12700K"),
        },
    );
    st.keys.insert(
        String::from("HKLM\\HARDWARE\\DESCRIPTION\\SYSTEM\\CENTRALPROCESSOR\\0"),
        cpu,
    );

    st.keys.insert(
        String::from("HKCU\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN"),
        BTreeMap::new(),
    );

    let mut env = BTreeMap::new();
    env.insert(
        String::from("TEMP"),
        RegEntry {
            reg_type: REG_EXPAND_SZ,
            data: encode_utf16le_nul("C:\\tmp"),
        },
    );
    st.keys.insert(String::from("HKCU\\ENVIRONMENT"), env);
}

pub fn open_key(hkey: u64, subkey: &str) -> Result<u64, u32> {
    let mut st = STATE.lock();
    let base = resolve_key(&st, hkey).ok_or(ERROR_INVALID_HANDLE)?;
    let full = normalize_path(&base, subkey);
    if !st.keys.contains_key(&full) {
        return Err(ERROR_FILE_NOT_FOUND);
    }
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    st.handles.insert(handle, full);
    Ok(handle)
}

pub fn create_key(hkey: u64, subkey: &str) -> Result<u64, u32> {
    let mut st = STATE.lock();
    let base = resolve_key(&st, hkey).ok_or(ERROR_INVALID_HANDLE)?;
    let full = normalize_path(&base, subkey);
    st.keys.entry(full.clone()).or_default();
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    st.handles.insert(handle, full);
    Ok(handle)
}

pub fn query_value(hkey: u64, name: &str) -> Option<(u32, Vec<u8>)> {
    let st = STATE.lock();
    let full = resolve_key(&st, hkey)?;
    let vals = st.keys.get(&full)?;
    let entry = vals.get(&name.to_ascii_uppercase())?;
    Some((entry.reg_type, entry.data.clone()))
}

fn format_preview(reg_type: u32, data: &[u8]) -> String {
    if (reg_type == REG_SZ || reg_type == REG_EXPAND_SZ)
        && data.len() >= 2
        && data.len() % 2 == 0
        && data[1] == 0
    {
        let mut units = Vec::new();
        for pair in data.chunks_exact(2) {
            let u = u16::from_le_bytes([pair[0], pair[1]]);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        if !units.is_empty() {
            return char::decode_utf16(units.into_iter())
                .map(|r| r.unwrap_or('\u{FFFD}'))
                .collect();
        }
    }
    if (reg_type == REG_SZ || reg_type == REG_EXPAND_SZ) && !data.is_empty() {
        let nul = data.iter().position(|&b| b == 0).unwrap_or(data.len());
        if let Ok(s) = core::str::from_utf8(&data[..nul]) {
            return String::from(s);
        }
    }
    if data.len() == 4 {
        let v = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        return format!("0x{:08x}", v);
    }
    format!("<{} bytes>", data.len())
}

pub fn set_value(hkey: u64, name: &str, reg_type: u32, data: &[u8]) -> u32 {
    let full = {
        let mut st = STATE.lock();
        let Some(full) = resolve_key(&st, hkey) else {
            return ERROR_INVALID_HANDLE;
        };
        let vals = st.keys.entry(full.clone()).or_default();
        vals.insert(
            name.to_ascii_uppercase(),
            RegEntry {
                reg_type,
                data: data.to_vec(),
            },
        );
        full
    };
    let preview = format_preview(reg_type, data);
    crate::inspect::record_registry_write(&full, name, &preview);
    ERROR_SUCCESS
}

pub fn delete_value(hkey: u64, name: &str) -> u32 {
    let mut st = STATE.lock();
    let Some(full) = resolve_key(&st, hkey) else {
        return ERROR_INVALID_HANDLE;
    };
    let Some(vals) = st.keys.get_mut(&full) else {
        return ERROR_FILE_NOT_FOUND;
    };
    if vals.remove(&name.to_ascii_uppercase()).is_some() {
        ERROR_SUCCESS
    } else {
        ERROR_FILE_NOT_FOUND
    }
}

pub fn close_key(hkey: u64) -> u32 {
    if root_name(hkey).is_some() {
        return ERROR_SUCCESS;
    }
    let mut st = STATE.lock();
    if st.handles.remove(&hkey).is_some() {
        ERROR_SUCCESS
    } else {
        ERROR_INVALID_HANDLE
    }
}
