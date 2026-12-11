use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;

use crate::serial_println;

static ENABLED: AtomicBool = AtomicBool::new(false);
static ALLOW_UNKNOWN_APIS: AtomicBool = AtomicBool::new(false);
static STEALTH: AtomicBool = AtomicBool::new(false);

struct AlertEntry {
    category: &'static str,
    severity: u32,
    api: &'static str,
    detail: String,
}

struct InspectState {
    alerts: Vec<AlertEntry>,
    registry_writes: Vec<String>,
    network_targets: Vec<String>,
    spawned_commands: Vec<String>,
    dropped_files: Vec<(String, usize)>,
    unknown_apis: Vec<String>,
    risk_score: u32,
}

impl InspectState {
    const fn new() -> Self {
        Self {
            alerts: Vec::new(),
            registry_writes: Vec::new(),
            network_targets: Vec::new(),
            spawned_commands: Vec::new(),
            dropped_files: Vec::new(),
            unknown_apis: Vec::new(),
            risk_score: 0,
        }
    }
}

static STATE: Mutex<InspectState> = Mutex::new(InspectState::new());

pub fn init(enabled: bool, allow_unknown_apis: bool, stealth: bool) {
    ENABLED.store(enabled, Ordering::Relaxed);
    ALLOW_UNKNOWN_APIS.store(allow_unknown_apis, Ordering::Relaxed);
    STEALTH.store(stealth, Ordering::Relaxed);

    let mut st = STATE.lock();
    st.alerts.clear();
    st.registry_writes.clear();
    st.network_targets.clear();
    st.spawned_commands.clear();
    st.dropped_files.clear();
    st.unknown_apis.clear();
    st.risk_score = 0;
}

pub fn is_enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

pub fn allow_unknown_apis() -> bool {
    ALLOW_UNKNOWN_APIS.load(Ordering::Relaxed)
}

pub fn stealth_enabled() -> bool {
    STEALTH.load(Ordering::Relaxed)
}

pub fn record_alert(category: &'static str, severity: u32, api: &'static str, detail: String) {
    if is_enabled() {
        serial_println!(
            "[ranel] [ALERT: {} +{}] {}: {}",
            category,
            severity,
            api,
            detail
        );
    }
    let mut st = STATE.lock();
    st.risk_score = st.risk_score.saturating_add(severity).min(100);
    if st.alerts.len() < 128 {
        st.alerts.push(AlertEntry {
            category,
            severity,
            api,
            detail,
        });
    }
}

pub fn record_registry_write(key: &str, value_name: &str, data: &str) {
    let entry = format!("{}\\{} = {}", key, value_name, data);
    {
        let mut st = STATE.lock();
        if st.registry_writes.len() < 128 {
            st.registry_writes.push(entry.clone());
        }
    }
    let upper = key.to_ascii_uppercase();
    if upper.contains("\\RUN")
        || upper.contains("\\RUNONCE")
        || upper.contains("\\SERVICES")
        || upper.contains("\\WINLOGON")
        || upper.contains("\\IMAGE FILE EXECUTION OPTIONS")
    {
        record_alert("PERSISTENCE", 30, "RegSetValueEx", entry);
    }
}

pub fn record_network(api: &'static str, target: &str) {
    {
        let mut st = STATE.lock();
        if st.network_targets.len() < 128 && !st.network_targets.iter().any(|t| t == target) {
            st.network_targets.push(String::from(target));
        }
    }
    record_alert("NETWORK_C2", 25, api, String::from(target));
}

pub fn record_process_spawn(api: &'static str, cmd: &str) {
    {
        let mut st = STATE.lock();
        if st.spawned_commands.len() < 64 {
            st.spawned_commands.push(String::from(cmd));
        }
    }
    let lower = cmd.to_ascii_lowercase();
    let sev = if lower.contains("powershell")
        || lower.contains("cmd.exe")
        || lower.contains("cmd ")
        || lower.contains("wscript")
        || lower.contains("mshta")
        || lower.contains("schtasks")
        || lower.contains("vssadmin")
        || lower.contains("certutil")
        || lower.contains("bitsadmin")
        || lower.contains("-enc")
    {
        40
    } else {
        25
    };
    record_alert("PROCESS_SPAWN", sev, api, String::from(cmd));
}

pub fn record_injection(api: &'static str, detail: String) {
    record_alert("INJECTION", 35, api, detail);
}

pub fn record_rwx(api: &'static str, size: u64) {
    record_alert("RWX_MEMORY", 20, api, format!("size={} bytes", size));
}

pub fn record_anti_analysis(api: &'static str, detail: &str) {
    record_alert("ANTI_ANALYSIS", 15, api, String::from(detail));
}

pub fn record_file_drop(path: &str, size: usize) {
    let mut fire_drop = false;
    let mut fire_ransom = false;
    let distinct_count;
    {
        let mut st = STATE.lock();
        if let Some(existing) = st.dropped_files.iter_mut().find(|(p, _)| p == path) {
            existing.1 = size;
            distinct_count = st.dropped_files.len();
        } else {
            if st.dropped_files.len() < 128 {
                st.dropped_files.push((String::from(path), size));
            }
            distinct_count = st.dropped_files.len();
            let lower = path.to_ascii_lowercase();
            if lower.ends_with(".exe")
                || lower.ends_with(".dll")
                || lower.ends_with(".bat")
                || lower.ends_with(".ps1")
                || lower.ends_with(".vbs")
                || lower.ends_with(".scr")
            {
                fire_drop = true;
            }
            if distinct_count == 5 {
                fire_ransom = true;
            }
        }
    }
    if fire_drop {
        record_alert("FILE_DROP", 10, "WriteFile", format!("{} ({} B)", path, size));
    }
    if fire_ransom {
        record_alert(
            "RANSOMWARE_HEURISTIC",
            25,
            "WriteFile",
            format!("{} distinct files written", distinct_count),
        );
    }
}

pub fn record_unknown_api(dll: &str, func: &str) {
    let entry = format!("{}!{}", dll, func);
    let mut st = STATE.lock();
    if st.unknown_apis.len() < 256 && !st.unknown_apis.iter().any(|s| s == &entry) {
        st.unknown_apis.push(entry);
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn emit_report() {
    let st = STATE.lock();
    if !is_enabled() && st.risk_score == 0 {
        return;
    }

    let verdict = if st.risk_score >= 50 {
        "MALICIOUS"
    } else if st.risk_score >= 20 {
        "SUSPICIOUS"
    } else {
        "BENIGN"
    };

    let alerts_json: Vec<String> = st
        .alerts
        .iter()
        .map(|a| {
            format!(
                "{{\"category\":\"{}\",\"severity\":{},\"api\":\"{}\",\"detail\":\"{}\"}}",
                json_escape(a.category),
                a.severity,
                json_escape(a.api),
                json_escape(&a.detail)
            )
        })
        .collect();

    let str_list = |items: &[String]| -> String {
        let joined: Vec<String> = items
            .iter()
            .map(|s| format!("\"{}\"", json_escape(s)))
            .collect();
        format!("[{}]", joined.join(","))
    };

    let dropped_json: Vec<String> = st
        .dropped_files
        .iter()
        .map(|(p, sz)| format!("{{\"path\":\"{}\",\"size\":{}}}", json_escape(p), sz))
        .collect();

    serial_println!(
        "---RANEL-INSPECT-JSON {{\"risk_score\":{},\"verdict\":\"{}\",\"alerts\":[{}],\"registry_writes\":{},\"network_targets\":{},\"spawned_commands\":{},\"dropped_files\":[{}],\"unknown_apis\":{}}}---",
        st.risk_score,
        verdict,
        alerts_json.join(","),
        str_list(&st.registry_writes),
        str_list(&st.network_targets),
        str_list(&st.spawned_commands),
        dropped_json.join(","),
        str_list(&st.unknown_apis)
    );
}
