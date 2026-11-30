//! In-memory state mirroring server.js module-level Maps/sets; persistence via kv.rs.
use crate::config::{Flags, ADMIN_LOG_MAX};
use once_cell::sync::Lazy;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

pub struct AppState {
    pub banned: HashMap<String, Value>,
    pub devices: HashMap<String, Value>,
    pub perma_devices: HashSet<String>,
    pub real_devices: HashMap<String, Value>,
    pub real_ips: HashSet<String>,
    pub recent_ua: HashMap<String, String>,
    pub olm_bans: HashMap<String, Value>,
    pub answer_bank: HashMap<String, Value>,
    pub bank_tomb: HashMap<String, u64>,
    pub locked: HashMap<String, Value>,
    pub admin_log: Vec<Value>,
    pub admin_lock: HashMap<String, Value>,
    pub admin_sessions: HashSet<String>,
    pub key_usage: HashMap<String, Value>,
    pub fire_usage: HashMap<String, Vec<u64>>,
    pub key_activity: HashMap<String, Value>,
    pub device_activity: HashMap<String, Value>,
    pub used_nonces: HashMap<String, u64>,
    pub geo_cache: HashMap<String, Value>,
    pub verify_cache: HashMap<String, Value>,
    pub blocked_ips: HashSet<String>,
    pub banned_keys: HashSet<String>,
    pub rate: HashMap<String, Value>,
    pub lookup_cache: HashMap<String, Value>,
    pub share_detect: u64,
    pub fake_req: u64,
    pub fire_attack: u64,
    pub flags: Flags,
    pub announce: Value,
    pub admin_hash: String,
    pub admin_user: String,
    pub started_at: u64,
    pub kv_loaded: bool,
}

pub static ST: Lazy<Mutex<AppState>> = Lazy::new(|| {
    let admin_user = std::env::var("ADMIN_USER").unwrap_or_else(|_| "Adminn".to_string());
    let admin_hash = std::env::var("ADMIN_PASS_HASH").unwrap_or_else(|_| {
        crate::crypto::hash_pass(&std::env::var("ADMIN_PASS").unwrap_or_else(|_| "120510@".to_string()))
    });
    Mutex::new(AppState {
        banned: HashMap::new(),
        devices: HashMap::new(),
        perma_devices: HashSet::new(),
        real_devices: HashMap::new(),
        real_ips: HashSet::new(),
        recent_ua: HashMap::new(),
        olm_bans: HashMap::new(),
        answer_bank: HashMap::new(),
        bank_tomb: HashMap::new(),
        locked: HashMap::new(),
        admin_log: Vec::new(),
        admin_lock: HashMap::new(),
        admin_sessions: HashSet::new(),
        key_usage: HashMap::new(),
        fire_usage: HashMap::new(),
        key_activity: HashMap::new(),
        device_activity: HashMap::new(),
        used_nonces: HashMap::new(),
        geo_cache: HashMap::new(),
        verify_cache: HashMap::new(),
        blocked_ips: HashSet::new(),
        banned_keys: HashSet::new(),
        rate: HashMap::new(),
        lookup_cache: HashMap::new(),
        share_detect: 0,
        fake_req: 0,
        fire_attack: 0,
        flags: Flags::default(),
        announce: json!({"enabled": false, "level": "info", "title": "", "message": "", "updatedAt": 0}),
        admin_hash,
        admin_user,
        started_at: crate::crypto::now_ms(),
        kv_loaded: false,
    })
});

pub fn admin_log(action: &str, extra: Value) {
    let mut st = ST.lock().unwrap();
    let mut e = Map::new();
    e.insert("t".into(), json!(crate::crypto::now_ms()));
    e.insert("action".into(), json!(action));
    if let Value::Object(m) = extra {
        for (k, v) in m { e.insert(k, v); }
    }
    st.admin_log.push(Value::Object(e));
    let n = st.admin_log.len();
    if n > ADMIN_LOG_MAX {
        st.admin_log.drain(0..n - ADMIN_LOG_MAX);
    }
}

pub fn norm_olm(u: &str) -> String { u.trim().to_lowercase() }

/// getBanRecord(ip, hwid): dev:hwid first, then ip:ip; admin ban wins over auto.
pub fn get_ban_record(ip: &str, hwid: &str) -> Option<Value> {
    let st = ST.lock().unwrap();
    let dev_key = format!("dev:{}", hwid.trim());
    let ip_key = format!("ip:{}", ip.trim());
    let d = st.banned.get(&dev_key);
    let i = st.banned.get(&ip_key);
    match (d, i) {
        (Some(a), Some(b)) => Some(if a.get("by").and_then(|v| v.as_str()) == Some("admin") { a.clone() } else { b.clone() }),
        (Some(a), None) => Some(a.clone()),
        (None, Some(b)) => Some(b.clone()),
        _ => None,
    }
}

pub fn is_admin_ban(rec: Option<&Value>) -> bool {
    rec.and_then(|v| v.get("by")).and_then(|v| v.as_str()) == Some("admin")
}

pub fn remove_ban(key: &str) {
    ST.lock().unwrap().banned.remove(key);
    crate::kv::save_state();
}

/// addBan(ip, hwid, reason, device_name, origin)
pub fn add_ban(ip: &str, hwid: &str, reason: &str, device_name: &str, origin: &str) {
    let by = if origin == "admin" { "admin" } else { "auto" };
    let mut st = ST.lock().unwrap();
    if by == "auto" && st.flags.smart_ban {
        // real-mobile skip heuristic handled by caller (needs UA/IP); log marker here.
    }
    let now = crate::crypto::now_ms();
    let ip_t = ip.trim();
    if !ip_t.is_empty() {
        let k = format!("ip:{}", ip_t);
        if !(by == "auto" && is_admin_ban(st.banned.get(&k))) {
            st.banned.insert(k, json!({"reason": reason, "device": device_name, "t": now, "by": by, "revokedAt": now}));
        }
    }
    let h_t = hwid.trim();
    if !h_t.is_empty() {
        let k = format!("dev:{}", h_t);
        if !(by == "auto" && is_admin_ban(st.banned.get(&k))) {
            st.banned.insert(k, json!({"reason": reason, "device": device_name, "t": now, "by": by, "ip": ip, "revokedAt": now}));
        }
    }
    drop(st);
    crate::kv::save_state();
    admin_log("ban", json!({"ip": ip, "hwid": hwid, "reason": reason, "device": device_name, "by": by}));
}

pub fn ban_device_perma(hwid: &str, reason: &str, device_name: &str) {
    let mut st = ST.lock().unwrap();
    st.perma_devices.insert(hwid.to_string());
    let ips: Vec<String> = st.devices.get(hwid).and_then(|d| d.get("ips")).and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    drop(st);
    add_ban("", hwid, reason, device_name, "admin");
    for ip in ips { add_ban(&ip, hwid, reason, device_name, "admin"); }
}

pub fn known_ips_of_hwid(hwid: &str) -> Vec<String> {
    let st = ST.lock().unwrap();
    st.devices.get(hwid).and_then(|d| d.get("ips")).and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

pub fn device_name_of(hwid: &str) -> String {
    let st = ST.lock().unwrap();
    st.devices.get(hwid).and_then(|d| d.get("name")).and_then(|v| v.as_str()).unwrap_or_default().to_string()
}

pub fn add_olm_ban(olm: &str, minutes: i64, reason: &str, by: &str) -> bool {
    let k = norm_olm(olm);
    if k.is_empty() { return false; }
    let until = if minutes <= 0 { None } else { Some(crate::crypto::now_ms() + (minutes.max(1) as u64) * 60_000) };
    let mut st = ST.lock().unwrap();
    st.olm_bans.insert(k.clone(), json!({"reason": reason.chars().take(200).collect::<String>(), "until": until, "t": crate::crypto::now_ms(), "by": by}));
    drop(st);
    crate::kv::save_state();
    true
}

pub fn remove_olm_ban(olm: &str) -> bool {
    let k = norm_olm(olm);
    let had = ST.lock().unwrap().olm_bans.remove(&k).is_some();
    if had { crate::kv::save_state(); }
    had
}

pub fn check_olm_ban(olm: &str) -> Option<Value> {
    let k = norm_olm(olm);
    if k.is_empty() { return None; }
    let mut st = ST.lock().unwrap();
    let b = st.olm_bans.get(&k)?.clone();
    let until = b.get("until").and_then(|v| v.as_u64());
    if let Some(u) = until {
        if u < crate::crypto::now_ms() {
            st.olm_bans.remove(&k);
            drop(st);
            crate::kv::save_state();
            return None;
        }
        let ms = u as i64 - crate::crypto::now_ms() as i64;
        let d = ms / 86_400_000;
        let h = (ms % 86_400_000) / 3_600_000;
        let m = ((ms % 3_600_000) / 60_000).max(0);
        let remain = format!("{}{}{}p", if d > 0 { format!("{} ngay ", d) } else { "".into() }, if h > 0 { format!("{}h ", h) } else { "".into() }, m);
        drop(st);
        Some(json!({"banned": true, "reason": b.get("reason").cloned().unwrap_or(Value::Null), "until": until, "permanent": false, "remain": remain, "t": b.get("t").cloned().unwrap_or(Value::Null), "by": b.get("by").cloned().unwrap_or(Value::Null)}))
    } else {
        drop(st);
        Some(json!({"banned": true, "reason": b.get("reason").cloned().unwrap_or(Value::Null), "until": Value::Null, "permanent": true, "remain": "", "t": b.get("t").cloned().unwrap_or(Value::Null), "by": b.get("by").cloned().unwrap_or(Value::Null)}))
    }
}

pub fn announce_payload() -> Value {
    let st = ST.lock().unwrap();
    let a = &st.announce;
    json!({
        "enabled": a.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
        "level": a.get("level").and_then(|v| v.as_str()).unwrap_or("info"),
        "title": a.get("title").cloned().unwrap_or(Value::Null),
        "message": a.get("message").cloned().unwrap_or(Value::Null),
        "ts": a.get("updatedAt").cloned().unwrap_or(Value::Null),
        "dismissible": true
    })
}

pub fn track_device(hwid: &str, data: Value) {
    if hwid.is_empty() { return; }
    let mut st = ST.lock().unwrap();
    let ex = st.device_activity.entry(hwid.to_string()).or_insert_with(|| json!({}));
    if let Value::Object(m) = ex {
        if let Value::Object(dm) = data { for (k, v) in dm { m.insert(k, v); } }
        m.insert("lastSeen".into(), json!(crate::crypto::now_ms()));
    }
}

/// rateLimit(key, max, windowMs) sliding count; returns allowed.
pub fn rate_allowed(key: &str, max: u32, window_ms: u64) -> bool {
    let now = crate::crypto::now_ms();
    let mut st = ST.lock().unwrap();
    let e = st.rate.entry(key.to_string()).or_insert_with(|| json!({"count": 0, "reset": now + window_ms}));
    if e.get("reset").and_then(|v| v.as_u64()).unwrap_or(0) < now {
        *e = json!({"count": 0, "reset": now + window_ms});
    }
    let c = e.get("count").and_then(|v| v.as_u64()).unwrap_or(0) + 1;
    e["count"] = json!(c);
    c <= max as u64
}
