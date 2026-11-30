//! Upstash REST KV persistence + KeyVault (keyvault-vn.onrender.com) integration.
use crate::state::ST;
use crate::config;
use once_cell::sync::Lazy;
use serde_json::{json, Value};

pub(crate) static HTTP: Lazy<reqwest::Client> = Lazy::new(|| {
    reqwest::Client::builder().timeout(std::time::Duration::from_secs(6)).build().unwrap_or_else(|_| reqwest::Client::new())
});

const KV_STATE_KEY: &str = "godmode:state:v1";
const KV_BANK_KEY: &str = "godmode:bank:v1";
const KV_LOG_KEY: &str = "godmode:logs:v1";

fn kv_base() -> Option<(String, String)> {
    let cfg = config::CFG.lock().unwrap();
    if !cfg.kv_enabled { return None; }
    Some((cfg.kv_url.trim_end_matches('/').to_string(), cfg.kv_token.clone()))
}

async fn kv_get(key: &str) -> Option<Value> {
    let (base, token) = kv_base()?;
    let url = format!("{}/get/{}", base, key);
    let resp = HTTP.get(&url).bearer_auth(&token).send().await.ok()?;
    let v: Value = resp.json().await.ok()?;
    let result = v.get("result")?.as_str()?;
    let bytes = crate::crypto::b64_decode(result);
    serde_json::from_slice(&bytes).ok()
}

async fn kv_set(key: &str, val: &Value) -> bool {
    let (base, token) = match kv_base() { Some(x) => x, None => return false };
    let raw = serde_json::to_vec(val).unwrap_or_default();
    let b64 = crate::crypto::b64(&raw);
    let url = format!("{}/set/{}?value={}", base, key, urlencoded(&b64));
    HTTP.get(&url).bearer_auth(&token).send().await.ok().map(|r| r.status().is_success()).unwrap_or(false)
}

fn urlencoded(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Best-effort snapshot persist (fire-and-forget tokio task).
pub fn save_state() {
    if !config::kv_enabled() { return; }
    let snap = {
        let st = ST.lock().unwrap();
        json!({
            "banned": st.banned,
            "devices": st.devices,
            "permaDevices": Vec::from_iter(st.perma_devices.iter().cloned()),
            "bannedKeys": Vec::from_iter(st.banned_keys.iter().cloned()),
            "olmBans": st.olm_bans,
            "answerBank": st.answer_bank,
            "bankTombstones": st.bank_tomb,
            "lockedScripts": st.locked,
            "flags": {
                "autoBan": st.flags.auto_ban,
                "mobileOnly": st.flags.mobile_only,
                "banDesktop": st.flags.ban_desktop,
                "blockVmScript": st.flags.block_vm,
                "blockModule10": st.flags.block_module10,
                "hardDcBan": st.flags.hard_dc_ban,
                "safeMode": st.flags.safe_mode,
                "smartBan": st.flags.smart_ban,
                "dumperGuard": st.flags.dump_guard,
                "moduleWatermark": st.flags.watermark
            },
            "adminHash": st.admin_hash,
            "adminUser": st.admin_user,
            "announce": st.announce,
            "savedAt": crate::crypto::now_ms()
        })
    };
    tokio::spawn(async move { let _ = kv_set(KV_STATE_KEY, &snap).await; });
}

pub fn save_logs() {
    if !config::kv_enabled() { return; }
    let logs: Value = { ST.lock().unwrap().admin_log.clone().into() };
    tokio::spawn(async move { let _ = kv_set(KV_LOG_KEY, &logs).await; });
}

pub async fn load_logs(_force: bool) {
    if let Some(logs) = kv_get(KV_LOG_KEY).await {
        if let Some(arr) = logs.as_array() {
            let mut st = ST.lock().unwrap();
            for item in arr.iter().rev().take(35).cloned() { st.admin_log.push(item); }
        }
    }
}

/// Load merged snapshot on cold start.
pub async fn load_state() {
    if !config::kv_enabled() { return; }
    if let Some(stored) = kv_get(KV_STATE_KEY).await {
        let mut st = ST.lock().unwrap();
        if let Some(b) = stored.get("banned").and_then(|v| v.as_object()) {
            for (k, v) in b { st.banned.insert(k.clone(), v.clone()); }
        }
        if let Some(d) = stored.get("devices").and_then(|v| v.as_object()) {
            for (k, v) in d { st.devices.insert(k.clone(), v.clone()); }
        }
        if let Some(p) = stored.get("permaDevices").and_then(|v| v.as_array()) {
            for x in p.iter().filter_map(|x| x.as_str()) { st.perma_devices.insert(x.to_string()); }
        }
        if let Some(bk) = stored.get("bannedKeys").and_then(|v| v.as_array()) {
            for x in bk.iter().filter_map(|x| x.as_str()) { st.banned_keys.insert(x.to_string()); }
        }
        if let Some(o) = stored.get("olmBans").and_then(|v| v.as_object()) {
            for (k, v) in o { st.olm_bans.insert(k.clone(), v.clone()); }
        }
        if let Some(bk) = stored.get("answerBank").and_then(|v| v.as_object()) {
            for (k, v) in bk { st.answer_bank.insert(k.clone(), v.clone()); }
        }
        if let Some(t) = stored.get("bankTombstones").and_then(|v| v.as_object()) {
            for (k, v) in t { if let Some(ts) = v.as_u64() { st.bank_tomb.insert(k.clone(), ts); } }
        }
        if let Some(l) = stored.get("lockedScripts").and_then(|v| v.as_object()) {
            for (k, v) in l { st.locked.insert(k.clone(), v.clone()); }
        }
        if let Some(f) = stored.get("flags").and_then(|v| v.as_object()) {
            let fl = &mut st.flags;
            if let Some(v) = f.get("autoBan").and_then(|v| v.as_bool()) { fl.auto_ban = v; }
            if let Some(v) = f.get("mobileOnly").and_then(|v| v.as_bool()) { fl.mobile_only = v; }
            if let Some(v) = f.get("banDesktop").and_then(|v| v.as_bool()) { fl.ban_desktop = v; }
            if let Some(v) = f.get("blockVmScript").and_then(|v| v.as_bool()) { fl.block_vm = v; }
            if let Some(v) = f.get("blockModule10").and_then(|v| v.as_bool()) { fl.block_module10 = v; }
            if let Some(v) = f.get("hardDcBan").and_then(|v| v.as_bool()) { fl.hard_dc_ban = v; }
            if let Some(v) = f.get("safeMode").and_then(|v| v.as_bool()) { fl.safe_mode = v; }
            if let Some(v) = f.get("smartBan").and_then(|v| v.as_bool()) { fl.smart_ban = v; }
            if let Some(v) = f.get("dumperGuard").and_then(|v| v.as_bool()) { fl.dump_guard = v; }
            if let Some(v) = f.get("moduleWatermark").and_then(|v| v.as_bool()) { fl.watermark = v; }
        }
        if let Some(h) = stored.get("adminHash").and_then(|v| v.as_str()) { st.admin_hash = h.to_string(); }
        if let Some(u) = stored.get("adminUser").and_then(|v| v.as_str()) { st.admin_user = u.to_string(); }
        if let Some(a) = stored.get("announce") { st.announce = a.clone(); }
        st.kv_loaded = true;
    }
    let _ = KV_BANK_KEY;
}

// ---------------- KeyVault ----------------
pub fn report_device(data: Value) {
    tokio::spawn(async move {
        let mut body = json!({"app": crate::config::APP_ID, "ts": crate::crypto::now_ms()});
        if let (Some(b), Some(d)) = (body.as_object_mut(), data.as_object()) {
            b.extend(d.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        let _ = HTTP.post("https://keyvault-vn.onrender.com/api/device-report").json(&body).send().await;
    });
}

pub async fn proxy_verify(key: &str, hwid: &str, olm_user: &str, meta: Value) -> Value {
    let ck = format!("{}|{}|{}", key, hwid, olm_user);
    let now = crate::crypto::now_ms();
    let fresh = meta.get("fresh").and_then(|v| v.as_bool()).unwrap_or(false)
        || meta.get("route").and_then(|v| v.as_str()) == Some("verify");
    {
        let st = ST.lock().unwrap();
        if !fresh {
            if let Some(hit) = st.verify_cache.get(&ck) {
                if hit.get("exp").and_then(|v| v.as_u64()).unwrap_or(0) > now {
                    if hit.get("res").and_then(|r| r.get("success")).and_then(|v| v.as_bool()).unwrap_or(false) {
                        return hit.get("res").cloned().unwrap_or(json!({"success": false}));
                    }
                }
            }
        }
    }
    let mut body = json!({"key": key, "app": crate::config::APP_ID, "device": hwid, "olm_user": olm_user});
    if let (Some(b), Some(m)) = (body.as_object_mut(), meta.as_object()) {
        b.extend(m.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    let res = match HTTP.post("https://keyvault-vn.onrender.com/api/verify").json(&body).send().await {
        Ok(r) => {
            let status = r.status();
            let raw = r.text().await.unwrap_or_default();
            if !status.is_success() {
                json!({"success": false, "infraError": true, "message": format!("KeyVault lỗi HTTP {}: {}", status, raw.chars().take(120).collect::<String>())})
            } else {
                let kv: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
                let success = kv.get("success").map(|v| v.as_bool().unwrap_or(false)).unwrap_or_else(|| kv.get("valid").and_then(|v| v.as_bool()).unwrap_or(false));
                json!({
                    "success": success,
                    "infraError": false,
                    "message": kv.get("message").or_else(|| kv.get("reason")).cloned().unwrap_or(Value::Null),
                    "type": kv.get("type").or_else(|| kv.get("plan")).or_else(|| kv.get("level")).cloned().unwrap_or(Value::Null),
                    "expires_at": kv.get("expires_at").or_else(|| kv.get("exp")).or_else(|| kv.get("expire")).cloned().unwrap_or(Value::Null)
                })
            }
        }
        Err(e) => json!({"success": false, "infraError": true, "message": format!("Lỗi kết nối KeyVault: {}", e)}),
    };
    let ttl = if res.get("infraError").and_then(|v| v.as_bool()).unwrap_or(false) { 15_000 }
              else if res.get("success").and_then(|v| v.as_bool()).unwrap_or(false) { 120_000 } else { 15_000 };
    let mut st = ST.lock().unwrap();
    st.verify_cache.insert(ck, json!({"res": res.clone(), "exp": now + ttl, "savedAt": now}));
    res
}

pub fn kv_expired(kv: Option<&Value>) -> bool {
    let Some(kv) = kv else { return false };
    let Some(e) = kv.get("expires_at") else { return false };
    let n = if let Some(n) = e.as_u64() { n as i64 }
            else if let Some(s) = e.as_str() { chrono_parse(s).unwrap_or(0) } else { return false };
    if n <= 0 { return false; }
    let nms = if n < 1_000_000_000_000 { n * 1000 } else { n };
    nms < crate::crypto::now_ms() as i64
}

fn chrono_parse(s: &str) -> Option<i64> {
    // ISO string "2026-12-31T23:59:59.000Z" -> epoch ms
    let s = s.strip_suffix('Z').unwrap_or(s);
    let (date, time) = s.split_once('T')?;
    let (y, m, d) = {
        let p: Vec<&str> = date.split('-').collect();
        (p[0].parse::<i32>().ok()?, p[1].parse::<u32>().ok()?, p[2].parse::<u32>().ok()?)
    };
    let t: Vec<&str> = time.split('.').next().unwrap_or("").split(':').collect();
    let hh: u32 = t.get(0).and_then(|x| x.parse().ok()).unwrap_or(0);
    let mm: u32 = t.get(1).and_then(|x| x.parse().ok()).unwrap_or(0);
    let ss: u32 = t.get(2).and_then(|x| x.parse().ok()).unwrap_or(0);
    let days = days_from_civil(y, m as i64, d as i64);
    Some((days as i64 * 86400 + hh as i64 * 3600 + mm as i64 * 60 + ss as i64) * 1000)
}
fn days_from_civil(y: i32, m: i64, d: i64) -> i64 {
    let y = y as i64 - if m <= 2 { 1 } else { 0 };
    let era = (if y >= 0 { y } else { y - 36524 }) / 146097;
    let yoe = y - era * 146097;
    let mp = if m <= 2 { m + 9 } else { m - 3 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
