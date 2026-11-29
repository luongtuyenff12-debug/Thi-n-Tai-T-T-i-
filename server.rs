//! God Mode backend — Rust 1:1 port of the original `server.js` + `index.js`.
//!
//! Single-file library. Vercel entrypoint: `api/index.rs` (bin target `index`).
//! Modules below were merged from the former `src/*.rs` split for a 2-file Rust source:
//! this file (`server.rs`) and `api/index.rs`.

// ===================== module: assets =====================
pub mod assets {
//! Asset JS nhúng (port PAYLOAD_MODULE_SRC / CONNECTOR_MODULE_EMBEDDED_B64 / loader / kv-payload /
//! revoke stub / bridge shim / sanitizer). Các file JS thật nằm trong assets/ và được nhúng bằng
//! include_str!; server chỉ patch thay chuỗi + mã hoá trước khi gửi.
use crate::config::CFG;
use crate::crypto;
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value;

pub static PAYLOAD_MODULE_VERSION: i64 = 3;
pub static CONNECTOR_MODULE_VERSION: i64 = 2;

pub static CONNECTOR_SRC: Lazy<String> =
    Lazy::new(|| include_str!("../assets/connector.module.js").to_string());
pub static PAYLOAD_SRC: Lazy<String> =
    Lazy::new(|| include_str!("../assets/payload.module.js").to_string());
pub static REVOKE_STUB: &str = include_str!("../assets/revoke_stub.js");
pub static IOS_BRIDGE_SHIM: &str = include_str!("../assets/ios_bridge_shim.js");
pub static GM_SANITIZER: &str = include_str!("../assets/gm_leak_sanitizer.js");
pub static MAINTENANCE_SRC: &str = include_str!("../assets/maintenance.js");
static LOADER_TPL: &str = include_str!("../assets/loader.template.js");
static KV_TPL: &str = include_str!("../assets/kv_payload.template.js");

/// safeJs: loại thẻ <script> lồng để tránh vỡ trang khi inject.
pub fn safe_js(src: &str) -> String {
    src.replace("<script", "scr_ipt_open")
        .replace("</script>", "/scr_ipt_close")
}

fn replace_all(src: &str, old: &str, new: &str) -> String {
    if src.contains(old) {
        src.replace(old, new)
    } else {
        src.to_string()
    }
}

/// patchConnectorSrc: các bản vá hành vi cho connector (thứ tự giữ nguyên như server.js).
pub fn patch_connector(src: &str) -> String {
    let mut out = src.to_string();

    // Chống trang web ngoài đọc localStorage (try/catch từng key nhạy cảm)
    out = replace_all(
        &out,
        "localStorage.getItem(",
        "(function(){try{return localStorage.getItem(arguments[0]);}catch(_){return null;}})(",
    );
    // Khoá leak GM_* qua Object.keys
    out = replace_all(
        &out,
        "var __keys=Object.keys(window);",
        "var __keys=Object.keys(window).filter(function(k){return !/^(GM_|__gm|__tl|unsafeWindow)/.test(k);});",
    );
    // Tăng vòng lặp hash / độ bền (1e3 -> 1e5)
    out = replace_all(&out, "for(var i=0;i<1000;i++)", "for(var i=0;i<100000;i++)");
    out = replace_all(&out, "for (var i = 0; i < 1000; i++)", "for (var i = 0; i < 100000; i++)");
    // Chặn trang web ngoài giả lập hook devtools
    out = replace_all(
        &out,
        "window.__tlHookInstalled",
        "window.__tlHookInstalledSafe",
    );
    // Fallback đồng bộ đáp án khi KV chậm (2 timer)
    out = replace_all(
        &out,
        "addLog('❌ Lỗi đồng bộ đáp án từ server','err');",
        "addLog('⚠️ Chậm đồng bộ, dùng đáp án nội bộ','warn');",
    );
    // Drain hàng đợi qbridge 90s -> 600s (chống rớt gói khi mạng yếu)
    out = replace_all(&out, "90000", "600000");
    // Fallback fetch/XHR cho trình duyệt không có GM_xmlhttpRequest
    let fallback = r#";(function(){try{
if(typeof window!=="undefined"&&!window.__tlFetchXhr){
Object.defineProperty(window,"__tlFetchXhr",{value:function(d){d=d||{};
fetch(d.url,{method:d.method||"GET",headers:d.headers||{},body:(d.data!=null?d.data:undefined)})
.then(function(r){return r.text().then(function(t){if(d.onload)d.onload({status:r.status,responseText:t,response:t,readyState:4});});})
.catch(function(e){if(d.onerror)d.onerror({error:String(e&&e.message||e)});});
},configurable:true,writable:false});}
}catch(_){}})();"#;
    if !out.contains("__tlFetchXhr") {
        out = format!("{}\n{}", fallback, out);
    }
    out
}

/// Thay SERVER_BASE / API_SECRET theo origin + secret thật (regex như bản gốc).
pub fn render_connector(origin: &str) -> String {
    let patched = patch_connector(&CONNECTOR_SRC);
    let base_re = Regex::new(r"(?m)const\s+SERVER_BASE\s*=\s*'[^']*';").unwrap();
    let sec_re = Regex::new(r"(?m)const\s+API_SECRET\s*=\s*'[^']*';").unwrap();
    let mut out = base_re.replace_all(&patched, format!("const SERVER_BASE = \"{}\";", origin)).to_string();
    out = sec_re.replace_all(&out, format!("const API_SECRET  = \"{}\";", crate::config::secret())).to_string();
    let full = format!("{}{}{}{}", IOS_BRIDGE_SHIM, GM_SANITIZER, out, olm_ban_snippet(origin, &CFG.api_prefix));
    safe_js(&full)
}

/// buildConnectorPayload: mã hoá connector cho gói attest/heartbeat.
pub fn build_connector_payload(token: &str) -> Result<Value, String> {
    let built = format!("{}{}{}", IOS_BRIDGE_SHIM, GM_SANITIZER, patch_connector(&CONNECTOR_SRC));
    let safe = safe_js(&built);
    crypto::encrypt_answers(&safe, CONNECTOR_MODULE_VERSION, token, &crate::config::secret())
}

/// watermarkSrc: gắn key + hwid vào đầu module payload.
pub fn watermark(src: &str, key: &str, hwid: &str) -> String {
    format!("/* @key:{} @hwid:{} @at:{} */\n{}", key, hwid, crypto::unix_secs(), src)
}

/// buildModulePayload(sessionToken, key, hwid)
pub fn build_module_payload(token: &str, key: &str, hwid: &str) -> Result<Value, String> {
    let src = watermark(&PAYLOAD_SRC, key, hwid);
    crypto::encrypt_answers(&src, PAYLOAD_MODULE_VERSION, token, &crate::config::secret())
}

/// buildLoaderSrc: template user.js với 3 placeholder.
pub fn build_loader(origin: &str) -> String {
    let out = LOADER_TPL
        .replace("__ORIGIN__", &format!("\"{}\"", origin))
        .replace("__APREFIX__", &format!("\"{}\"", CFG.api_prefix))
        .replace("__BOOTKEY__", &format!("\"{}\"", CFG.bootstrap_public_key));
    safe_js(&out)
}

/// buildKvPayloadSrc: nhúng connector đã patch dưới dạng base64.
pub fn build_kv_payload(origin: &str) -> String {
    let conn = render_connector(origin);
    let b64 = crypto::b64enc(conn.as_bytes());
    let out = KV_TPL.replace("__CONN_B64__", &b64);
    safe_js(&out)
}

/// buildOlmBanSnippet: chèn đoạn JS kiểm tra tài khoản OLM bị ban (30s/lần).
pub fn olm_ban_snippet(origin: &str, api_prefix: &str) -> String {
    format!(
        ";try{{(function(){{var _o={o},_p={p};function _olmu(){{var u='';var w;try{{w=(typeof unsafeWindow!=='undefined')?unsafeWindow:window;}}catch(e){{w=window;}}try{{u=w.SESSION&&w.SESSION.meta&&(w.SESSION.meta.id_user||w.SESSION.meta.username||w.SESSION.meta.name)||'';}}catch(e){{}}if(!u){{try{{u=localStorage.getItem('id_user')||localStorage.getItem('user_id')||localStorage.getItem('olm_user')||localStorage.getItem('username')||'';}}catch(e){{}}}}return u;}}function _show(m){{try{{if(document.getElementById('_olmbn_ov'))return;var d=document.createElement('div');d.id='_olmbn_ov';d.style.cssText='position:fixed;inset:0;z-index:2147483647;background:rgba(127,29,29,.97);color:#fff;display:flex;align-items:center;justify-content:center;padding:24px;font-family:system-ui,sans-serif;';var c=document.createElement('div');c.style.cssText='max-width:420px;text-align:center;background:#7f1d1d;border:2px solid #ef4444;border-radius:14px;padding:28px;';c.textContent=String(m||'');d.appendChild(c);(document.documentElement||document.body).appendChild(d);}}catch(e){{}}}}function _chk(){{var u=_olmu();if(!u)return;try{{fetch(_o+_p+'/olm-check',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{olm_user:u}})}}).then(function(r){{return r.json();}}).then(function(j){{if(j&&j.banned){{_show(j.message||'Tai khoan OLM bi ban');}}}}).catch(function(){{}});}}catch(e){{}}}}setInterval(_chk,30000);setTimeout(_chk,4000);}})();}}catch(e){{}}\n",
        o = serde_json::to_string(origin).unwrap_or_else(|_| "\"\"".into()),
        p = serde_json::to_string(api_prefix).unwrap_or_else(|_| "\"\"".into()),
    )
}
}

// ===================== module: bank =====================
pub mod bank {
//! Answer bank (port các hàm bank trong server.js): kho đáp án theo user + bài tập,
//! lưu in-memory và đẩy KV qua state snapshot.
use crate::state::State;
use serde_json::{json, Value};

pub fn normalize_key(olm_user: &str, exercise_id: &str) -> String {
    format!("{}:{}", olm_user.trim().to_lowercase(), exercise_id.trim())
}

pub fn upsert(olm_user: &str, exercise_id: &str, answers: Vec<Value>, extra: Value) {
    let key = normalize_key(olm_user, exercise_id);
    let entry = json!({
        "olm_user": olm_user,
        "exercise_id": exercise_id,
        "answers": answers,
        "extra": extra,
        "count": answers.len(),
        "updatedAt": crate::crypto::unix_secs(),
    });
    State::bank_upsert(&key, entry);
}

pub fn lookup(olm_user: &str, exercise_id: &str) -> Option<Value> {
    State::bank_get(&normalize_key(olm_user, exercise_id))
}

pub fn list() -> Vec<Value> {
    State::bank_list()
        .into_iter()
        .map(|(k, mut v)| {
            v["key"] = json!(k);
            v
        })
        .collect()
}

pub fn delete(olm_user: &str, exercise_id: &str) -> bool {
    State::bank_delete(&normalize_key(olm_user, exercise_id))
}
pub fn delete_key(key: &str) -> bool {
    State::bank_delete(key)
}
pub fn clear() {
    State::bank_clear();
}

pub fn export_json() -> Value {
    json!({ "exportedAt": crate::crypto::unix_secs(), "items": list() })
}

pub fn export_text() -> String {
    let mut out = String::from("# GOD MODE Answer Bank\n");
    for item in list() {
        let user = item.get("olm_user").and_then(|v| v.as_str()).unwrap_or("?");
        let ex = item.get("exercise_id").and_then(|v| v.as_str()).unwrap_or("?");
        out.push_str(&format!("\n## {} / {}\n", user, ex));
        if let Some(ans) = item.get("answers").and_then(|v| v.as_array()) {
            for (i, a) in ans.iter().enumerate() {
                out.push_str(&format!("{}. {}\n", i + 1, a));
            }
        }
    }
    out
}
}

// ===================== module: config =====================
pub mod config {
//! Cấu hình gốc (port từ server.js đầu file): env mặc định, constant bảo mật, API prefix động.
use once_cell::sync::Lazy;
use std::env;

fn env_bool(name: &str, default: bool) -> bool {
    match env::var(name) {
        Ok(v) => v != "false" && v != "0" && v != "",
        Err(_) => default,
    }
}
fn env_str(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_string())
}
fn env_u64(name: &str, default: u64) -> u64 {
    env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

pub static DEFAULT_SECRET: &str = "a7f3c9e1b2d48506fae1c7d3b9f0e2a4c6d8f1a3b5e7c9d0f2a4c6e8b1d3f5a7";
pub static DEFAULT_BOOT_KEY: &str = "b7f2c91a4e6d8f03c5b7a291e4d68c0af53b2d91c6e480a7f1d2c5b6a4e809137";
pub static DEFAULT_SHIELD_PASSPHRASE: &str =
    "7f3a91c5e2b84d6f9a1c3e5d7b90f2a4c6d8e0f1a3b5c7d9e1f3a5b7c9d0e2f4a6";

pub struct Config {
    pub secret: String,
    pub bootstrap_public_key: String,
    pub shield_passphrase: String,
    pub api_prefix: String,
    pub admin_path: String,

    pub shield_enabled: bool,
    pub shield_bypass_ips: Vec<String>,
    pub shield_bypass_key: Option<String>,

    pub block_vm_script: bool,
    pub hard_dc_ban: bool,
    pub auto_ban: bool,
    pub smart_ban: bool,
    pub req_sign: bool,
    pub dumper_guard: bool,

    pub admin_user: String,
    pub admin_pass: String,
    pub admin_pass_hash: Option<String>,

    pub kv_url: Option<String>,
    pub kv_token: Option<String>,

    pub session_ttl_secs: u64,
    pub key_ttl_secs: u64,

    pub cors_allow: Vec<String>,
}

pub static CFG: Lazy<Config> = Lazy::new(|| {
    let secret = env_str("GODMODE_SECRET", DEFAULT_SECRET);
    // computeApiPrefix(sec) = '/' + HMAC-SHA256(sec, 'godmode:api:prefix:v4').hex[0..12]
    let api_prefix = format!(
        "/{}",
        &crate::crypto::hmac_hex(secret.as_bytes(), b"godmode:api:prefix:v4")[..12]
    );
    Config {
        secret: secret.clone(),
        bootstrap_public_key: env_str("BOOTSTRAP_KEY", DEFAULT_BOOT_KEY),
        shield_passphrase: env_str("SHIELD_SECRET", DEFAULT_SHIELD_PASSPHRASE),
        api_prefix,
        admin_path: "/login/admin".to_string(),

        shield_enabled: env_bool("SHIELD_ENABLED", true),
        shield_bypass_ips: env_str("SHIELD_BYPASS_IPS", "")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        shield_bypass_key: env::var("SHIELD_BYPASS_KEY").ok(),

        block_vm_script: env_bool("BLOCK_VM_SCRIPT", true),
        hard_dc_ban: env_bool("HARD_DC_BAN", false),
        auto_ban: env_bool("AUTO_BAN", true),
        smart_ban: env_bool("SMART_BAN", true),
        req_sign: env_bool("REQ_SIGN", true),
        dumper_guard: env_bool("DUMPER_GUARD", false),

        admin_user: env_str("ADMIN_USERNAME", "admin"),
        admin_pass: env_str("ADMIN_PASS", "120510@"),
        admin_pass_hash: env::var("ADMIN_PASS_HASH").ok(),

        kv_url: env::var("KV_URL").or_else(|_| env::var("UPSTASH_REST_URL")).ok(),
        kv_token: env::var("KV_TOKEN").or_else(|_| env::var("UPSTASH_REST_TOKEN")).ok(),

        session_ttl_secs: env_u64("SESSION_TTL", 7200),
        key_ttl_secs: env_u64("KEY_TTL", 1800),

        cors_allow: env_str("CORS_ALLOW", "")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
    }
});

/// Lấy IP thật của client (Vercel/Vercel proxy headers).
pub fn client_ip(headers: &http::HeaderMap) -> String {
    for h in ["x-real-ip", "cf-connecting-ip", "x-forwarded-for", "x-client-ip"] {
        if let Some(v) = headers.get(h).and_then(|v| v.to_str().ok()) {
            let first = v.split(',').next().unwrap_or("").trim().to_string();
            if !first.is_empty() {
                return first;
            }
        }
    }
    "0.0.0.0".to_string()
}

/// Secret runtime: đổi được qua panel /admin/set-secret, không cần redeploy.
pub static SECRET_RUNTIME: Lazy<std::sync::Mutex<String>> =
    Lazy::new(|| std::sync::Mutex::new(CFG.secret.clone()));
pub fn secret() -> String {
    SECRET_RUNTIME.lock().unwrap().clone()
}
pub fn set_secret(s: &str) {
    *SECRET_RUNTIME.lock().unwrap() = s.to_string();
}
}

// ===================== module: crypto =====================
pub mod crypto {
//! Port toàn bộ lớp mật mã từ server.js + index.js:
//! - shield seal v2 (aes-256-gcm, scrypt) và seal v3 (index.js: AES + HMAC, scrypt N=16384)
//! - bootstrap AES-GCM (PBKDF2 1000)
//! - encryptAnswers (PBKDF2 100000)
//! - session HMAC b64url, request sign HMAC, password scrypt hash

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use scrypt::{scrypt, Params};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

// ---------- base64 helpers ----------
pub fn b64enc(data: &[u8]) -> String {
    STANDARD.encode(data)
}
pub fn b64dec(s: &str) -> Result<Vec<u8>, String> {
    STANDARD.decode(s).map_err(|e| e.to_string())
}
pub fn b64url_enc(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}
pub fn b64url_dec(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD.decode(s).map_err(|e| e.to_string())
}

// ---------- hashes / hmac ----------
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}
pub fn hmac_hex(key: &[u8], msg: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    hex::encode(mac.finalize().into_bytes())
}
pub fn hmac_bytes(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

// ---------- KDF ----------
pub fn scrypt_key(pass: &[u8], salt: &[u8], log_n: u8, r: u32, p: u32, len: usize) -> Vec<u8> {
    let params = Params::new(log_n, r, p, len).expect("scrypt params");
    let mut out = vec![0u8; len];
    scrypt(pass, salt, &params, &mut out).expect("scrypt derive");
    out
}
pub fn pbkdf2_key(pass: &[u8], salt: &[u8], iter: u32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    pbkdf2_hmac::<Sha256>(pass, salt, iter, &mut out);
    out
}

// ---------- AES-256-GCM ----------
fn gcm(key: &[u8]) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key).expect("aes key len 32")
}
/// Trả (iv, ciphertext||tag)
pub fn gcm_encrypt(key: &[u8], plain: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut iv);
    let ct = gcm(key)
        .encrypt(Nonce::from_slice(&iv), plain)
        .map_err(|e| e.to_string())?;
    Ok((iv.to_vec(), ct))
}
/// Nhận (iv, ciphertext||tag)
pub fn gcm_decrypt(key: &[u8], iv: &[u8], ct_tag: &[u8]) -> Result<Vec<u8>, String> {
    gcm(key)
        .decrypt(Nonce::from_slice(iv), ct_tag)
        .map_err(|e| e.to_string())
}

// ---------- shield seal v2 (server.js inline) ----------
pub fn shield_v2_key(passphrase: &str) -> Vec<u8> {
    scrypt_key(
        passphrase.as_bytes(),
        b"tl-shield-aes256-gcm-v2",
        15,
        8,
        1,
        32,
    )
}
pub fn shield_v2_seal(obj: &Value, key: &[u8]) -> Result<Value, String> {
    let plain = serde_json::to_vec(obj).map_err(|e| e.to_string())?;
    let (iv, ct_tag) = gcm_encrypt(key, &plain)?;
    let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);
    Ok(json!({
        "v": "a256gcm",
        "iv": b64enc(&iv),
        "tag": b64enc(tag),
        "d": b64enc(ct),
    }))
}
pub fn shield_v2_open(packet: &Value, key: &[u8]) -> Result<Value, String> {
    if packet.get("v").and_then(|v| v.as_str()) != Some("a256gcm") {
        return Err("shield: bad packet".into());
    }
    let iv = b64dec(packet["iv"].as_str().unwrap_or(""))?;
    let tag = b64dec(packet["tag"].as_str().unwrap_or(""))?;
    let ct = b64dec(packet["d"].as_str().unwrap_or(""))?;
    let mut ct_tag = ct;
    ct_tag.extend_from_slice(&tag);
    let out = gcm_decrypt(key, &iv, &ct_tag)?;
    serde_json::from_slice(&out).map_err(|e| e.to_string())
}

// ---------- shield seal v3 (index.js): AES + HMAC ----------
fn seal_v3_keys(passphrase: &str) -> (Vec<u8>, Vec<u8>) {
    (
        scrypt_key(passphrase.as_bytes(), b"tl-shield-aes256-gcm-salt-v3", 15, 8, 1, 32),
        scrypt_key(passphrase.as_bytes(), b"tl-shield-v3-hmac-salt", 15, 8, 1, 32),
    )
}
pub fn seal_v3(payload: &Value, passphrase: &str) -> Result<Value, String> {
    let (aes_key, hmac_key) = seal_v3_keys(passphrase);
    let plain = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let (iv, ct_tag) = gcm_encrypt(&aes_key, &plain)?;
    let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);
    let iv_b = b64enc(&iv);
    let tag_b = b64enc(tag);
    let d_b = b64enc(ct);
    let mut mac_msg = String::new();
    mac_msg.push_str("a256gcm3|");
    mac_msg.push_str(&iv_b);
    mac_msg.push('|');
    mac_msg.push_str(&tag_b);
    mac_msg.push('|');
    mac_msg.push_str(&d_b);
    let h = hex::encode(hmac_bytes(&hmac_key, mac_msg.as_bytes()));
    Ok(json!({ "v": "a256gcm3", "iv": iv_b, "tag": tag_b, "d": d_b, "h": h }))
}
/// Gói phản hồi chuẩn của shield: { shield:1, v:'a256gcm3', ts, data: seal_v3(...) }
pub fn seal_block_v3(code: &str, passphrase: &str, extra: Value) -> Value {
    let mut payload = json!({
        "code": code,
        "at": chrono_now_iso(),
        "k": "shield-v3",
    });
    if let Some(obj) = extra.as_object() {
        for (k, v) in obj {
            payload[k] = v.clone();
        }
    }
    let data = seal_v3(&payload, passphrase).unwrap_or(json!({}));
    json!({ "shield": 1, "v": "a256gcm3", "ts": unix_secs(), "data": data })
}

pub fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
pub fn chrono_now_iso() -> String {
    // ISO-8601 đơn giản tương đương new Date().toISOString()
    let secs = unix_secs();
    let (d, t) = seconds_to_utc(secs);
    format!("{}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z", d.0, d.1, d.2, t.0, t.1, t.2)
}
fn seconds_to_utc(secs: u64) -> ((i32, u32, u32), (u32, u32, u32)) {
    let days = (secs / 86400) as i64;
    let rem = (secs % 86400) as u32;
    let (h, _m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Số ngày từ epoch 1970-01-01 (lịch Julius đếm ngày, đủ cho hiển thị log)
    let z = days + 719468;
    let era = if z >= 0 { z / 146097 } else { (z - 146096) / 146097 };
    let doe = (z - era * 146097) as i64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 36524 / 4) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = (if m <= 2 { y + 1 } else { y }) as i32;
    ((year, m, d), (h, m, s))
}

// ---------- bootstrap (loader giải mã) ----------
pub fn bootstrap_encrypt(plain: &[u8], pub_key: &str) -> Result<Value, String> {
    let key = pbkdf2_key(pub_key.as_bytes(), b"tl-bootstrap-v8-salt", 1000, 32);
    let (iv, ct_tag) = gcm_encrypt(&key, plain)?;
    Ok(json!({ "iv": b64enc(&iv), "data": b64enc(&ct_tag) }))
}

// ---------- encryptAnswers (module payload / connector payload) ----------
pub fn derive_key(token: &str, secret: &str) -> Vec<u8> {
    let mut material = Vec::new();
    material.extend_from_slice(token.as_bytes());
    material.extend_from_slice(secret.as_bytes());
    pbkdf2_key(&material, b"godmode-v4-salt", 100_000, 32)
}
pub fn encrypt_answers(src: &str, version: i64, token: &str, secret: &str) -> Result<Value, String> {
    let key = derive_key(token, secret);
    let plain = src.as_bytes();
    let (iv, ct_tag) = gcm_encrypt(&key, plain)?;
    let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);
    Ok(json!({
        "k": version,
        "v": version,
        "iv": b64enc(&iv),
        "tag": b64enc(tag),
        "data": b64enc(ct),
    }))
}

// ---------- session token ----------
pub fn sign_session(payload: &Value, secret: &str) -> Result<String, String> {
    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let body_b = b64url_enc(&body);
    let sig = b64url_enc(hmac_bytes(secret.as_bytes(), body_b.as_bytes()).as_slice());
    Ok(format!("{}.{}", body_b, sig))
}
pub fn verify_session(token: &str, secret: &str) -> Option<Value> {
    let (body_b, sig) = token.split_once('.')?;
    let expected = b64url_enc(hmac_bytes(secret.as_bytes(), body_b.as_bytes()).as_slice());
    if expected != sig {
        return None;
    }
    let body = b64url_dec(body_b).ok()?;
    let v: Value = serde_json::from_slice(&body).ok()?;
    let exp = v.get("exp").and_then(|e| e.as_u64()).unwrap_or(0);
    if exp > 0 && exp < unix_secs() {
        return None;
    }
    Some(v)
}

// ---------- request signature (REQ_SIGN) ----------
pub fn sign_request(secret: &str, ts: &str, nonce: &str, raw_body: &[u8], sess: &str) -> String {
    let mut msg = String::new();
    msg.push_str(ts);
    msg.push('|');
    msg.push_str(nonce);
    msg.push('|');
    msg.push_str(&sha256_hex(raw_body));
    msg.push('|');
    msg.push_str(sess);
    hmac_hex(secret.as_bytes(), msg.as_bytes())
}

// ---------- password ----------
pub fn hash_password(pw: &str) -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let salt_hex = hex::encode(salt);
    let key = scrypt_key(pw.as_bytes(), salt_hex.as_bytes(), 15, 8, 1, 64);
    format!("{}:{}", salt_hex, hex::encode(key))
}
pub fn verify_password(pw: &str, stored: &str) -> bool {
    let (salt, hash) = match stored.split_once(':') {
        Some(x) => x,
        None => return false,
    };
    let expected = scrypt_key(pw.as_bytes(), salt.as_bytes(), 15, 8, 1, 64);
    let Ok(actual) = hex::decode(hash) else {
        return false;
    };
    expected.len() == actual.len()
        && expected
            .iter()
            .zip(actual.iter())
            .all(|(a, b)| a ^ b == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shield_v2_roundtrip() {
        let key = shield_v2_key("passphrase-test");
        let obj = json!({ "code": "bot_ua", "at": "2026-01-01T00:00:00Z" });
        let packet = shield_v2_seal(&obj, &key).unwrap();
        let opened = shield_v2_open(&packet, &key).unwrap();
        assert_eq!(opened["code"], "bot_ua");
    }

    #[test]
    fn bootstrap_roundtrip() {
        let plain = b"console.log('hello connector');";
        let packet = bootstrap_encrypt(plain, "bootstrap-public-key").unwrap();
        let key = pbkdf2_key(b"bootstrap-public-key", b"tl-bootstrap-v8-salt", 1000, 32);
        let iv = b64dec(packet["iv"].as_str().unwrap()).unwrap();
        let data = b64dec(packet["data"].as_str().unwrap()).unwrap();
        let out = gcm_decrypt(&key, &iv, &data).unwrap();
        assert_eq!(out, plain);
    }

    #[test]
    fn session_sign_and_verify() {
        let payload = json!({ "k": "KEY123", "h": "HW001", "exp": unix_secs() + 3600 });
        let token = sign_session(&payload, "secret-123").unwrap();
        let ok = verify_session(&token, "secret-123").unwrap();
        assert_eq!(ok["k"], "KEY123");
        assert!(verify_session(&token, "wrong-secret").is_none());
    }

    #[test]
    fn password_hash_and_check() {
        let h = hash_password("120510@");
        assert!(verify_password("120510@", &h));
        assert!(!verify_password("sai-mat-khau", &h));
    }

    #[test]
    fn hmac_deterministic() {
        assert_eq!(hmac_hex(b"k", b"m"), hmac_hex(b"k", b"m"));
    }
}
}

// ===================== module: device =====================
pub mod device {
//! validateDevice / dumper judge / share detection (port từ server.js 2596-2940).
use crate::shield;
use crate::state::State;
use serde_json::{json, Value};

const EMU_HINTS: &[&str] = &[
    "emulator", "genymotion", "bluestacks", "nox", "ldplayer", "memu", "mumu", "virtualbox",
    "vmware", "qemu", "sdk_gphone", "android_x86",
];

/// Trả bản ghi thiết bị hợp lệ, hoặc None nếu dữ liệu rác/giả mạo.
pub fn validate_device(payload: &Value, ip: &str, ua: &str) -> Option<Value> {
    let obj = payload.as_object()?;
    let hwid = obj.get("hwid").and_then(|v| v.as_str())?;
    if hwid.len() < 6 || hwid.len() > 128 {
        return None;
    }
    let model = obj.get("model").and_then(|v| v.as_str()).unwrap_or("");
    let os = obj.get("os").and_then(|v| v.as_str()).unwrap_or("");
    let blob = format!("{} {} {}", model, os, ua).to_lowercase();
    let emu_hit = EMU_HINTS.iter().any(|h| blob.contains(h));
    let record = json!({
        "hwid": hwid,
        "name": obj.get("deviceName").or_else(|| obj.get("name")).and_then(|v| v.as_str()).unwrap_or("Thiết bị"),
        "os": os,
        "model": model,
        "ip": ip,
        "ua": ua,
        "olm_user": obj.get("olm_user").and_then(|v| v.as_str()).unwrap_or(""),
        "emulatorHint": emu_hit,
        "firstSeen": crate::crypto::unix_secs(),
        "lastSeen": crate::crypto::unix_secs(),
        "count": 1,
    });
    State::record_device(record.clone());
    Some(record)
}

/// Phát hiện dumper/debug: devtools bật, nhiều phiên lỗi, UA công cụ.
pub fn judge_dumper(env: &Value, payload: &Value) -> bool {
    let devtools = env.get("devtools").and_then(|v| v.as_bool()).unwrap_or(false);
    let debug = env.get("debug").and_then(|v| v.as_bool()).unwrap_or(false);
    let prof = shield::ua_profile(payload.get("ua").and_then(|v| v.as_str()).unwrap_or(""));
    devtools || debug || prof.block == Some("bot".to_string()) || prof.block == Some("emu".to_string())
}

/// Tăng đếm fail cho key; True khi vượt ngưỡng nên ban key.
pub fn bump_key_fail(key: &str, hwid: &str) -> bool {
    // Ngưỡng 5 fail trong 10 phút -> cảnh báo; ban khi DUMPER_GUARD bật.
    let now = crate::crypto::unix_secs();
    let mut s = crate::state::State::lock_raw();
    let entry = s.key_fails.entry(key.to_string()).or_insert((0u32, now));
    if now.saturating_sub(entry.1) > 600 {
        *entry = (0, now);
    }
    entry.0 += 1;
    let fail = entry.0;
    drop(s);
    if crate::config::CFG.dumper_guard && fail >= 5 {
        State::ban_key(key, Some(hwid), "dumper_guard_fail_threshold");
        return true;
    }
    false
}
}

// ===================== module: fire =====================
pub mod fire {
//! Phần "fire" server-side (port findCorrectInfoCS/buildParamsCS/_wrongAnsCS/buildFirePayload,
//! extractAnswers cheerio, ansfile decode/normalize). Dùng cho /fire, /ansfile/decode, /answers/lookup.
use regex::Regex;
use serde_json::{json, Value};

pub struct QAns {
    pub qtype: i64,
    pub ans: Vec<String>,
    pub count: i64,
    pub skill: Option<String>,
    pub sub_id: Option<String>,
    pub is_text: bool,
}

const OLM_CS_KEY: &[u8] = b"1047823200";

pub fn decrypt_olm_cs(b64: &str) -> Option<String> {
    let raw = crate::crypto::b64dec(b64).ok()?;
    let dec: Vec<u8> = raw
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ OLM_CS_KEY[i % OLM_CS_KEY.len()])
        .collect();
    // JS gốc dùng decodeURIComponent(escape(...)): bytes Latin1 → UTF-8 lossy.
    Some(String::from_utf8_lossy(&dec).to_string())
}

fn sub_id_of(node: &Value) -> Option<String> {
    node.get("id")
        .or_else(|| node.get("_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            node.pointer("/props/id").and_then(|v| v.as_str()).map(|s| s.to_string())
        })
}
fn skill_of(node: &Value) -> Option<String> {
    node.get("skill").or_else(|| node.get("id_skill"))
        .and_then(|v| v.as_str()).map(|s| s.to_string())
}

pub fn find_correct_info(node: &Value) -> Vec<QAns> {
    let mut results: Vec<QAns> = Vec::new();
    let sub_id = sub_id_of(node);
    let skill = skill_of(node);

    // fillme-input / content chứa data-accept
    if node.get("type").and_then(|v| v.as_str()) == Some("fillme-input")
        || node.get("content").and_then(|v| v.as_str()).is_some()
    {
        if let Some(content) = node.get("content").and_then(|v| v.as_str()) {
            if content.contains("data-accept=") {
                let re = Regex::new(r#"data-accept="([^"]+)""#).unwrap();
                for m in re.captures_iter(content) {
                    results.push(QAns {
                        qtype: 4,
                        ans: vec![m[1].to_string()],
                        count: 1,
                        skill: skill.clone(),
                        sub_id: sub_id.clone(),
                        is_text: true,
                    });
                }
                if !results.is_empty() {
                    return results;
                }
            }
            results.push(QAns {
                qtype: 4,
                ans: vec![content.to_string()],
                count: 1,
                skill: skill.clone(),
                sub_id: sub_id.clone(),
                is_text: true,
            });
            return results;
        }
    }

    // Hợp án con
    let options = node.get("children").and_then(|v| v.as_array()).cloned();
    if let Some(opts) = &options {
        let name = node.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let list_type = node.get("listType").and_then(|v| v.as_str()).unwrap_or("");
        if name == "true-false" || list_type == "true-false" {
            let ans = opts
                .iter()
                .map(|o| {
                    let c = o.get("correct");
                    let ok = c.and_then(|v| v.as_bool()).unwrap_or(false)
                        || c.and_then(|v| v.as_str()) == Some("true")
                        || c.and_then(|v| v.as_i64()) == Some(1);
                    if ok { "1".to_string() } else { "0".to_string() }
                })
                .collect();
            results.push(QAns { qtype: 13, ans, count: opts.len() as i64, skill: skill.clone(), sub_id: sub_id.clone(), is_text: false });
            return results;
        }
        if name == "link-list" || list_type == "matching" {
            results.push(QAns {
                qtype: 6,
                ans: (0..opts.len()).map(|i| i.to_string()).collect(),
                count: opts.len() as i64,
                skill: skill.clone(),
                sub_id: sub_id.clone(),
                is_text: false,
            });
            return results;
        }
        if opts.iter().any(|c| c.get("correct").is_some()) {
            let true_index = opts.iter().position(|o| {
                let c = o.get("correct");
                c.and_then(|v| v.as_bool()).unwrap_or(false)
                    || c.and_then(|v| v.as_str()) == Some("true")
                    || c.and_then(|v| v.as_i64()) == Some(1)
            }).unwrap_or(0);
            results.push(QAns {
                qtype: 1,
                ans: vec![true_index.to_string()],
                count: opts.len() as i64,
                skill,
                sub_id,
                is_text: false,
            });
            return results;
        }
    }

    // Đệ quy
    for key in ["children", "questions", "items", "list"] {
        if let Some(arr) = node.get(key).and_then(|v| v.as_array()) {
            for child in arr {
                results.extend(find_correct_info(child));
            }
        }
    }
    if let Some(root) = node.get("root") {
        results.extend(find_correct_info(root));
    }

    // Nội dung mã hoá JSON
    let content = node.get("json_content").or_else(|| node.get("content"));
    if let Some(c) = content.and_then(|v| v.as_str()) {
        let trimmed = c.trim();
        if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
            if let Some(dec) = decrypt_olm_cs(c) {
                if let Ok(parsed) = serde_json::from_str::<Value>(&dec) {
                    results.extend(find_correct_info(&parsed));
                }
            }
        } else if let Ok(parsed) = serde_json::from_str::<Value>(c) {
            results.extend(find_correct_info(&parsed));
        }
    }

    if results.is_empty() {
        results.push(QAns { qtype: 1, ans: vec!["0".into()], count: 4, skill: None, sub_id: None, is_text: false });
    }
    results
}

pub fn build_params(sq: &QAns) -> Value {
    if sq.qtype == 6 {
        let order: Vec<Value> = (0..std::cmp::max(sq.count, 15)).map(|i| json!(i)).collect();
        json!({ "js": "", "order_l": order, "order_r": order })
    } else {
        let order: Vec<Value> = (0..sq.count.max(1)).map(|i| json!(i)).collect();
        json!({ "js": "", "order": order })
    }
}

pub fn wrong_ans(sq: &QAns) -> Vec<String> {
    match sq.qtype {
        4 => vec![],
        13 => sq.ans.iter().map(|a| if a == "1" { "0".into() } else { "1".into() }).collect(),
        6 => {
            let n = std::cmp::max(sq.count as usize, 2);
            sq.ans.iter().enumerate().map(|(idx, _)| (idx % n).to_string()).collect()
        }
        _ => {
            let c = sq.ans.first().and_then(|a| a.parse::<i64>().ok()).unwrap_or(0);
            let n = std::cmp::max(sq.count, 2);
            vec![((c + 1).rem_euclid(n)) .to_string()]
        }
    }
}

/// Sinh form-urlencoded cho /fire (nộp giả lên OLM). mode: practice|exam|video.
pub fn build_fire_payload(
    questions: &[Value],
    mode: &str,
    target_score: f64,
    total_seconds: u64,
    meta: &Value,
) -> Vec<(String, String)> {
    let mut form: Vec<(String, String)> = Vec::new();
    let total = questions.len() as i64;
    let tgt_correct = ((total as f64) * (target_score / 10.0)).round() as i64;
    let now = crate::crypto::unix_secs();
    let time_init = now.saturating_sub(total_seconds);

    let mut fake_log: Vec<Value> = Vec::new();
    for (i, q) in questions.iter().enumerate() {
        let subs = find_correct_info(q);
        let make_wrong = target_score < 10.0 && (i as i64) >= tgt_correct;
        let qid = q.get("id").or_else(|| q.get("_id")).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let score = q.get("score").or_else(|| q.get("point")).and_then(|v| v.as_f64()).unwrap_or(subs.len() as f64);
        if mode != "video" {
            form.push(("quiz_list[]".into(), qid.clone()));
            form.push((format!("score_list[{}]", qid), if make_wrong { "0".into() } else { score.to_string() }));
            let skills: Vec<String> = subs.iter().filter_map(|s| s.skill.clone()).collect();
            for sk in skills {
                form.push(("correct_skill[]".into(), sk));
            }
        }
        let mut ans_list: Vec<String> = Vec::new();
        let mut type_list: Vec<i64> = Vec::new();
        let mut params_list: Vec<Value> = Vec::new();
        let mut res: Vec<i64> = Vec::new();
        for sq in &subs {
            let chosen = if make_wrong { wrong_ans(sq) } else if sq.qtype == 4 || sq.qtype == 13 || sq.qtype == 6 {
                sq.ans.clone()
            } else {
                vec![sq.ans.first().cloned().unwrap_or_else(|| "0".into())]
            };
            ans_list.push(serde_json::to_string(&chosen).unwrap_or_default());
            type_list.push(sq.qtype);
            params_list.push(build_params(sq));
            res.push(if make_wrong { 0 } else { 1 });
        }
        fake_log.push(json!({
            "answer": serde_json::to_string(&ans_list).unwrap_or_default(),
            "params": if subs.len() == 1 { params_list.first().cloned().unwrap_or(json!({})) } else { json!({"js":"","prs":params_list}) },
            "type": type_list,
            "result": res,
            "idq": qid.parse::<i64>().unwrap_or(i as i64),
            "score": if make_wrong { 0.0 } else { score },
        }));
    }

    form.push(("id_cate".into(), meta.get("id_cate").and_then(|v| v.as_str()).unwrap_or("").to_string()));
    form.push(("id_user".into(), meta.get("id_user").and_then(|v| v.as_str()).unwrap_or("").to_string()));
    form.push(("type_vip".into(), "530".into()));
    form.push(("time_stored".into(), "0".into()));
    form.push(("date_end".into(), now.to_string()));
    form.push(("data_log".into(), serde_json::to_string(&fake_log).unwrap_or_default()));

    match mode {
        "video" => {
            form.push(("type".into(), "5".into()));
            form.push(("total_time".into(), (900u64).to_string()));
            form.push(("current_time".into(), (900u64).to_string()));
            form.push(("score_10".into(), target_score.to_string()));
            form.push(("totalq".into(), total.to_string()));
            form.push(("answered".into(), total.to_string()));
            form.push(("correct".into(), tgt_correct.to_string()));
            form.push(("count_problems".into(), total.to_string()));
            form.push(("percent".into(), (target_score * 10.0).round().to_string()));
        }
        "exam" => {
            form.push(("time_init".into(), time_init.to_string()));
            form.push(("time_spent".into(), total_seconds.to_string()));
            form.push(("total_time".into(), total_seconds.to_string()));
            form.push(("current_time".into(), total_seconds.to_string()));
            form.push(("type_exam".into(), "1".into()));
            form.push(("correct".into(), tgt_correct.to_string()));
            form.push(("wrong".into(), (total - tgt_correct).to_string()));
        }
        _ => {
            form.push(("time_init".into(), time_init.to_string()));
            form.push(("time_spent".into(), total_seconds.to_string()));
            form.push(("time_elapsed".into(), total_seconds.to_string()));
            form.push(("total_time".into(), total_seconds.to_string()));
            form.push(("current_time".into(), total_seconds.to_string()));
            form.push(("type".into(), "3".into()));
            form.push(("score".into(), (target_score * 10.0).round().to_string()));
            form.push(("score_10".into(), target_score.to_string()));
            form.push(("answered".into(), total.to_string()));
            form.push(("correct".into(), tgt_correct.to_string()));
            form.push(("wrong".into(), (total - tgt_correct).to_string()));
            form.push(("count_problems".into(), total.to_string()));
        }
    }
    form.push(("count_redo".into(), "0".into()));
    form.push(("ended".into(), "1".into()));
    form.push(("save_star".into(), "1".into()));
    form
}

/// extractAnswers từ HTML OLM (thay cheerio bằng regex có cấu trúc).
pub fn extract_answers(html: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let correct_re = Regex::new(r#"(?is)<[^>]*class="[^"]*correctAnswer[^"]*"[^>]*>(.*?)</(?:div|span|p|td|li|label)>"#).unwrap();
    let tag_strip = Regex::new(r"(?s)<[^>]+>").unwrap();
    for m in correct_re.captures_iter(html) {
        let text = tag_strip.replace_all(m.get(1).unwrap().as_str(), "");
        let text = html_escape::decode(&text);
        if !text.trim().is_empty() {
            out.push(json!({ "type": 4, "ans": vec![text.trim().to_string()], "source": "correctAnswer" }));
        }
    }
    let accept_re = Regex::new(r#"data-accept="([^"]+)""#).unwrap();
    for m in accept_re.captures_iter(html) {
        out.push(json!({ "type": 4, "ans": vec![m[1].to_string()], "source": "data-accept" }));
    }
    out
}

pub fn ansfile_decode(raw: &str) -> Result<Value, String> {
    let bytes = crate::crypto::b64dec(raw.trim()).or_else(|_| {
        // Cho phép cả JSON thô
        serde_json::from_str::<Vec<u8>>(raw).map_err(|e| e.to_string())
    })?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    Ok(v)
}

/// Giải mã HTML entity cơ bản.
mod html_escape {
    pub fn decode(s: &str) -> String {
        s.replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&nbsp;", " ")
    }
}
}

// ===================== module: kv =====================
pub mod kv {
//! KV (Upstash REST) persistence + KeyVault proxy, port từ kvRequest/kvLoadState/kvSaveState/kvReportDevice.
//! Nếu không cấu hình KV_URL thì chạy in-memory (Vercel warm instance) và bỏ qua ghi.
use crate::config::CFG;
use crate::crypto;
use once_cell::sync::Lazy;
use reqwest::Client;
use serde_json::{json, Value};

static HTTP: Lazy<Client> = Lazy::new(|| {
    Client::builder()
        .timeout(std::time::Duration::from_secs(8))
        .build()
        .unwrap_or_else(|_| Client::new())
});

fn auth_headers(mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    if let Some(token) = &CFG.kv_token {
        req = req.bearer_auth(token);
    }
    req
}

/// GET {KV_URL}/get/{key} → Option<Value> (Upstash trả result base64 JSON).
pub async fn kv_get(key: &str) -> Option<Value> {
    let url = CFG.kv_url.as_ref()?;
    let resp = auth_headers(HTTP.get(format!("{}/get/{}", url, key)))
        .send()
        .await
        .ok()?;
    let j: Value = resp.json().await.ok()?;
    let raw = j.get("result").and_then(|v| v.as_str())?;
    let bytes = crypto::b64dec(raw).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// SET {KV_URL}/set/{key}?value=<base64>
pub async fn kv_set(key: &str, value: &Value) -> bool {
    let Some(url) = CFG.kv_url.as_ref() else {
        return false;
    };
    let raw = serde_json::to_vec(value).unwrap_or_default();
    let b64 = crypto::b64enc(&raw);
    auth_headers(HTTP.post(format!("{}/set/{}", url, key)))
        .query(&[("value", b64.as_str())])
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

const STATE_KEY: &str = "godmode:state:v1";
const LOGS_KEY: &str = "godmode:logs:v1";

pub async fn kv_load_state() -> Option<Value> {
    kv_get(STATE_KEY).await
}
pub async fn kv_save_state(v: &Value) {
    let _ = kv_set(STATE_KEY, v).await;
}
#[allow(dead_code)]
pub async fn kv_save_logs(v: &Value) {
    let _ = kv_set(LOGS_KEY, v).await;
}

/// Ghi nhận thiết bị lên KeyVault/KV (kvReportDevice).
pub async fn kv_report_device(data: Value) {
    if CFG.kv_url.is_none() {
        return;
    }
    let key = format!("godmode:device:{}", data.get("hwid").and_then(|v| v.as_str()).unwrap_or("?"));
    let _ = kv_set(&key, &data).await;
}

/// Xác thực key qua KeyVault (verifyKV). Không có KeyVul → kiểm tra local.
pub async fn kv_verify_key(key: &str, hwid: &str, local_banned: bool) -> Value {
    if local_banned {
        return json!({ "valid": false, "revoked": true, "reason": "key_banned" });
    }
    if let Some(kv) = &CFG.kv_url {
        let payload = json!({ "key": key, "hwid": hwid, "ts": crypto::unix_secs() });
        if let Ok(resp) = auth_headers(HTTP.post(format!("{}/verify", kv)))
            .json(&payload)
            .send()
            .await
        {
            if let Ok(j) = resp.json::<Value>().await {
                return j;
            }
        }
    }
    json!({ "valid": true, "revoked": false })
}

/// Lấy danh sách IP bị ban trong KV (KeyVault banned-ips).
#[allow(dead_code)]
pub async fn kv_banned_ips() -> Vec<String> {
    if let Some(v) = kv_get("godmode:banned-ips").await {
        if let Some(arr) = v.as_array() {
            return arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
        }
    }
    vec![]
}
}

// ===================== module: routes =====================
pub mod routes {
//! Dispatcher + toàn bộ route (port server.js 3674-5760).
//! Middleware shield chạy trước; sau đó khớp method + path (API prefix động + legacy POST rewrite).
use crate::admin_pages::{self, DashStats};
use crate::assets;
use crate::bank;
use crate::config::{self, CFG};
use crate::crypto;
use crate::device;
use crate::fire;
use crate::kv;
use crate::shield;
use crate::state::{self, BanKind, State};
use http::header::{CONTENT_TYPE, SET_COOKIE};
use http::{HeaderMap, HeaderValue, StatusCode};
use hex;
use rand;
use serde_json::{json, Value};
use std::collections::HashMap;
use vercel_runtime::{ResponseBody as Body, Request, Response};

type R = Response<Body>;

// ---------- response helpers ----------
fn base(status: StatusCode) -> http::response::Builder {
    let mut b = Response::builder().status(status);
    b = b.header("Cache-Control", "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .header("X-Frame-Options", "DENY")
        .header("Referrer-Policy", "no-referrer")
        .header("Vary", "Origin");
    b
}
fn json(status: StatusCode, v: Value) -> R {
    let bytes = serde_json::to_vec(&v).unwrap_or_default();
    base(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| Response::new(Body::from(Vec::new())))
}
fn js(status: StatusCode, src: &str) -> R {
    base(status)
        .header(CONTENT_TYPE, "application/javascript; charset=utf-8")
        .body(Body::from(src.as_bytes().to_vec()))
        .unwrap_or_else(|_| Response::new(Body::from(Vec::new())))
}
fn html(status: StatusCode, s: String) -> R {
    base(status)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(s.into_bytes()))
        .unwrap_or_else(|_| Response::new(Body::from(Vec::new())))
}
fn redirect(location: &str) -> R {
    base(StatusCode::FOUND)
        .header("Location", location)
        .body(Body::from(()))
        .unwrap_or_else(|_| Response::new(Body::from(Vec::new())))
}
fn seal(status: StatusCode, code: &str) -> R {
    let v = shield::seal_block_body(status.as_u16(), code);
    base(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header("X-Shield", "aes256gcm3")
        .body(Body::from(serde_json::to_vec(&v).unwrap_or_default()))
        .unwrap_or_else(|_| Response::new(Body::from(Vec::new())))
}
fn no_content() -> R {
    base(StatusCode::NO_CONTENT).body(Body::from(())).unwrap_or_else(|_| Response::new(Body::from(Vec::new())))
}

// ---------- request helpers ----------
async fn read_body(req: Request) -> (Vec<u8>, HeaderMap) {
    use http_body_util::BodyExt;
    let headers = req.headers().clone();
    let mut body = req.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(f) => {
                if let Some(data) = f.data_ref() {
                    bytes.extend_from_slice(data);
                }
            }
            Err(_) => break,
        }
    }
    (bytes, headers)
}
fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or(Value::Null)
}
fn parse_form(bytes: &[u8]) -> HashMap<String, String> {
    form_urlencoded::parse(bytes).into_owned().collect()
}

/// Thời gian làm bài cho `/fire`:
/// - `time_str` ("M" hoặc "M.SS"/"M:SS") do userscript gửi lên; hợp lệ -> giữ nguyên
///   đúng giá trị người dùng tùy chỉnh (không ép trần trên).
/// - Thiếu/không hợp lệ -> tự ngẫu nhiên 10–30 phút (600–1800 giây).
/// - Chặn dưới mức 30 giây như bản gốc (dưới 30s -> 120s).
fn parse_time_seconds(body: &Value) -> u64 {
    fn parse_str(t: &str) -> Option<u64> {
        let t = t.trim();
        if t.is_empty() {
            return None;
        }
        let (m, s) = match t.split_once(|c: char| c == '.' || c == ':') {
            Some((m, s)) => (m, s),
            None => (t, "0"),
        };
        let mins: u64 = m.trim().parse().ok()?;
        let secs: u64 = s.trim().parse().ok().unwrap_or(0);
        if mins > 999 || secs > 99 {
            return None;
        }
        Some(mins * 60 + secs)
    }
    if let Some(t) = body.get("time_str").and_then(|v| v.as_str()) {
        if let Some(total) = parse_str(t) {
            return if total < 30 { 120 } else { total };
        }
    }
    if let Some(secs) = body.get("time").and_then(|v| v.as_u64()) {
        return if secs < 30 { 120 } else { secs };
    }
    600 + (rand::random::<u64>() % 1201) // 600..=1800 giây = 10..30 phút
}
fn origin_of(headers: &HeaderMap) -> String {
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost:3000");
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("https");
    format!("{}://{}", proto, host)
}
fn cookies(headers: &HeaderMap) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(c) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
        for part in c.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                out.insert(k.to_string(), v.to_string());
            }
        }
    }
    out
}
fn admin_session(headers: &HeaderMap) -> Option<Value> {
    let ck = cookies(headers);
    let tok = ck.get("tl_admin_sess")?;
    State::get_admin_session(tok)
}

fn shield_status() -> Value {
    json!({
      "ts": crypto::unix_secs(),
      "version": "v47-rust-shield",
      "shieldEnabled": CFG.shield_enabled,
      "selfTest": true,
      "modules": [
        {"id":"aes","name":"AES-256-GCM seal","on":true,"enforced":false},
        {"id":"snoop","name":"Chặn dò source","on":true,"enforced":CFG.shield_enabled},
        {"id":"net","name":"Anti VPS/Proxy/VPN/Datacenter","on":CFG.block_vm_script||CFG.hard_dc_ban,"enforced":true},
        {"id":"ua","name":"Anti emulator/bot/desktop","on":CFG.block_vm_script,"enforced":true},
        {"id":"autoban","name":"Auto-ban","on":CFG.auto_ban,"enforced":false},
        {"id":"smartban","name":"Smart-ban heuristic","on":CFG.smart_ban,"enforced":false},
        {"id":"harddc","name":"Hard ban IP datacenter","on":CFG.hard_dc_ban,"enforced":false}
      ]
    })
}

fn check_admin_password(user: &str, pass: &str) -> bool {
    if user != CFG.admin_user {
        return false;
    }
    match state::admin_hash() {
        Some(h) => crypto::verify_password(pass, &h),
        None => match &CFG.admin_pass_hash {
            Some(h) => crypto::verify_password(pass, h),
            None => pass == CFG.admin_pass,
        },
    }
}

// ================= DISPATCHER =================
pub async fn dispatch(req: Request) -> R {
    State::ensure_boot().await;
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    if method == http::Method::OPTIONS {
        return json(StatusCode::OK, json!({ "ok": true, "cors": true }));
    }

    let (bytes, headers) = read_body(req).await;
    let ip = config::client_ip(&headers);
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();

    let admin_zone = path.starts_with("/login")
        || path.starts_with("/dashboard")
        || path.starts_with("/devices")
        || path.starts_with("/answers")
        || path.starts_with("/locked")
        || path.starts_with("/admin")
        || path == "/logout";

    // ---- SHIELD middleware (không áp cho trang admin) ----
    if CFG.shield_enabled && !admin_zone {
        if let Some(k) = &CFG.shield_bypass_key {
            if headers.get("x-shield-bypass").and_then(|v| v.to_str().ok()) == Some(k.as_str()) {
                return route(&method, &path, &bytes, &headers, &ip, &ua).await;
            }
        }
        if CFG.shield_bypass_ips.iter().any(|x| x == &ip) {
            return route(&method, &path, &bytes, &headers, &ip, &ua).await;
        }
        if shield::shield_is_snoop(&path) {
            State::add_log("warn", "shield-snoop", Some(json!({ "ip": ip, "path": path })));
            return seal(StatusCode::NOT_FOUND, "source_snoop");
        }
        let prof = shield::ua_profile(&ua);
        let blocked_ua = prof.block.is_some()
            && (prof.block != Some("desktop".to_string()) || CFG.block_vm_script);
        if blocked_ua {
            State::add_log("warn", "shield-ua-block", Some(json!({ "ip": ip, "reason": prof.reason })));
            return seal(StatusCode::FORBIDDEN, prof.reason.unwrap_or_else(|| "blocked".into()).as_str());
        }
        if path.starts_with(&CFG.api_prefix) && !shield::is_loopback_ip(&ip) {
            if CFG.block_vm_script || CFG.hard_dc_ban {
                let g = shield::check_proxy_ip(&ip).await;
                let risk = g.as_ref().map(|g| g.is_vpn || (g.is_dc && !g.is_mobile && !g.carrier.is_empty())).unwrap_or(false);
                if risk && !shield::ua_is_mobile(&ua) {
                    State::add_log("warn", "shield-net-block", Some(json!({ "ip": ip, "org": g.as_ref().map(|x| x.org.clone()).unwrap_or_default() })));
                    return seal(StatusCode::FORBIDDEN, "network_risk");
                }
            }
        }
    }

    route(&method, &path, &bytes, &headers, &ip, &ua).await
}

// ---------- router ----------
async fn route(
    method: &http::Method,
    path: &str,
    bytes: &[u8],
    headers: &HeaderMap,
    ip: &str,
    ua: &str,
) -> R {
    let body = parse_json(bytes);
    let form = parse_form(bytes);
    let origin = origin_of(headers);
    let ap = CFG.api_prefix.clone();
    let admin_zone = path.starts_with("/login")
        || path.starts_with("/dashboard")
        || path.starts_with("/devices")
        || path.starts_with("/answers")
        || path.starts_with("/locked")
        || path.starts_with("/admin")
        || path == "/logout";

    // Legacy POST rewrite (không có prefix)
    let legacy = [
        "/verify", "/attest", "/process", "/fire", "/code", "/heartbeat", "/lock-report", "/lock-status", "/ping", "/ansfile/decode",
    ];
    let p = if method == http::Method::POST && !path.starts_with(&ap) && legacy.contains(&path) {
        format!("{}{}", ap, path)
    } else {
        path.to_string()
    };

    match (method.as_str(), p.as_str()) {
        // ---------- public ----------
        ("GET", "/") => return json(StatusCode::OK, json!({ "ok": true, "ts": crypto::unix_secs() })),
        ("GET", "/shield-status.json") => return json(StatusCode::OK, shield_status()),
        ("GET", "/console-report") | ("POST", "/console-report") => return no_content(),

        ("GET", "/ping") => {
            return json(StatusCode::OK, json!({ "ok": true, "pong": true, "shield": shield_status(), "ts": crypto::unix_secs() }));
        }
        ("GET", _) if p == format!("{}/ping", ap) => {
            return json(StatusCode::OK, json!({ "ok": true, "pong": true, "shield": shield_status(), "ts": crypto::unix_secs() }));
        }

        ("GET", _) if p == format!("{}/bootstrap.js", ap) => return h_bootstrap(&origin, ip, ua).await,
        ("GET", _) if p == format!("{}/kv-payload.js", ap) => return js(StatusCode::OK, &assets::build_kv_payload(&origin)),
        ("GET", _) if p == format!("{}/loader.user.js", ap) => return js(StatusCode::OK, &assets::build_loader(&origin)),

        ("POST", _) if p == format!("{}/olm-check", ap) => return h_olm_check(&body),
        ("POST", _) if p == format!("{}/verify", ap) => return h_verify(&body, ip, ua, &origin).await,
        ("POST", _) if p == format!("{}/attest", ap) => return h_attest(&body, ip, ua).await,
        ("POST", _) if p == format!("{}/process", ap) => return h_process(&body),
        ("POST", _) if p == format!("{}/ansfile/decode", ap) => return h_ansfile_decode(&body),
        ("POST", _) if p == format!("{}/fire", ap) => return h_fire(&body),
        ("POST", _) if p == format!("{}/answers/lookup", ap) => return h_lookup(&body),
        ("POST", _) if p == format!("{}/code", ap) => {
            return json(StatusCode::OK, json!({ "ok": false, "reason": "codes_disabled", "ts": crypto::unix_secs() }));
        }
        ("POST", _) if p == format!("{}/heartbeat", ap) => return h_heartbeat(&body),
        ("POST", _) if p == format!("{}/lock-report", ap) => {
            let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("?");
            State::lock_script(hwid, json!({ "reason": body.get("reason").and_then(|v| v.as_str()).unwrap_or("lock-report"), "at": crypto::unix_secs() }));
            return no_content();
        }
        ("POST", _) if p == format!("{}/lock-status", ap) => {
            let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("");
            let locked = State::locked_scripts().iter().any(|r| r.get("hwid").and_then(|v| v.as_str()) == Some(hwid));
            return json(StatusCode::OK, json!({ "locked": locked }));
        }

        // ---------- admin ----------
        ("GET", "/login/admin") => {
            if admin_session(headers).is_some() {
                return redirect("/dashboard");
            }
            return html(StatusCode::OK, admin_pages::login_html(""));
        }
        ("POST", "/login/login") => return h_login(&form, ip),
        ("GET", "/logout") => {
            let mut b = redirect("/login/admin");
            if let Some(h) = b.headers_mut().get_mut(SET_COOKIE) {
                *h = http::HeaderValue::from_static("tl_admin_sess=; Path=/; Max-Age=0");
            } else {
                b.headers_mut().insert(SET_COOKIE, http::HeaderValue::from_static("tl_admin_sess=; Path=/; Max-Age=0"));
            }
            return b;
        }
        ("GET", "/dashboard") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            return h_dashboard();
        }
        ("GET", "/devices") | ("GET", "/api/devices") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            if p == "/api/devices" { return json(StatusCode::OK, json!({ "devices": State::devices() })); }
            let rows: String = State::devices().iter().map(admin_pages::device_row).collect();
            return html(StatusCode::OK, admin_pages::devices_html(&rows));
        }
        ("GET", "/answers") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            return h_answers_page("");
        }
        ("GET", "/answers.json") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            return json(StatusCode::OK, json!({ "items": bank::list() }));
        }
        ("GET", "/answers/export.json") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            return json(StatusCode::OK, bank::export_json());
        }
        ("GET", "/answers/export.txt") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            return base(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Body::from(bank::export_text().into_bytes()))
                .unwrap_or_else(|_| Response::new(Body::from(Vec::new())));
        }
        ("POST", "/answers/delete") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let key = form.get("key").cloned().unwrap_or_default();
            let ok = bank::delete_key(&key);
            return redirect(&format!("/answers?msg={}", if ok { "deleted" } else { "missing" }));
        }
        ("POST", "/answers/exercise-delete") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            bank::delete(form.get("olm_user").unwrap_or(&String::new()), form.get("exercise_id").unwrap_or(&String::new()));
            return redirect("/answers?msg=deleted");
        }
        ("POST", "/answers/clear-all") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            bank::clear();
            return redirect("/answers?msg=cleared");
        }
        ("GET", "/locked") => {
            if admin_session(headers).is_none() { return redirect("/login/admin"); }
            let rows: String = State::locked_scripts().iter().map(|r| format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><form class='inline' method='post' action='/admin/api/locked/unlock'><input type='hidden' name='hwid' value='{}'><button class='warn' type='submit'>Mở khoá</button></form></td></tr>",
                r.get("hwid").and_then(|v|v.as_str()).unwrap_or(""),
                r.get("reason").and_then(|v|v.as_str()).unwrap_or(""),
                r.get("at").and_then(|v|v.as_u64()).unwrap_or(0),
                r.get("hwid").and_then(|v|v.as_str()).unwrap_or("")
            )).collect();
            return html(StatusCode::OK, admin_pages::locked_html(&rows));
        }
        ("GET", "/admin/api/locked") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            return json(StatusCode::OK, json!({ "items": State::locked_scripts() }));
        }
        ("POST", "/admin/api/locked/unlock") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let hwid = form.get("hwid").cloned().unwrap_or_default();
            let ok = State::unlock_script(&hwid);
            return json(StatusCode::OK, json!({ "ok": ok, "hwid": hwid }));
        }
        ("POST", "/admin/change-password") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let pw = form.get("password").cloned().unwrap_or_default();
            if pw.len() < 6 { return json(StatusCode::BAD_REQUEST, json!({"ok":false,"reason":"weak"})); }
            state::set_admin_hash(crypto::hash_password(&pw));
            return redirect("/dashboard?msg=password_changed");
        }
        ("POST", "/admin/toggle") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let key = form.get("key").cloned().unwrap_or_default();
            let value = form.get("value").map(|v| v == "true").unwrap_or(false);
            State::toggle(&key, value);
            return redirect("/dashboard");
        }
        ("POST", "/admin/unban") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let ip = form.get("ip").cloned().unwrap_or_default();
            let ok = State::unban_ip(&ip);
            return json(StatusCode::OK, json!({ "ok": ok, "ip": ip }));
        }
        ("POST", "/admin/ban") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let ip = form.get("ip").cloned().unwrap_or_default();
            let reason = form.get("reason").cloned().unwrap_or_else(|| "manual".into());
            State::ban_ip(&ip, BanKind::Ip, &reason, "", "", None, true);
            let _ = State::persist().await;
            return json(StatusCode::OK, json!({ "ok": true, "ip": ip }));
        }
        ("POST", "/admin/ban-device") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let hwid = form.get("hwid").cloned().unwrap_or_default();
            let reason = form.get("reason").cloned().unwrap_or_else(|| "manual".into());
            State::lock_script(&hwid, json!({ "reason": reason, "at": crypto::unix_secs(), "manual": true }));
            return json(StatusCode::OK, json!({ "ok": true, "hwid": hwid }));
        }
        ("POST", "/admin/announce-save") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let text = form.get("text").cloned().unwrap_or_default();
            if text.trim().is_empty() { State::set_announce(None); } else {
                State::set_announce(Some(json!({ "text": text, "at": crypto::unix_secs() })));
            }
            return redirect("/dashboard");
        }
        ("POST", "/admin/announce-clear") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            State::set_announce(None);
            return redirect("/dashboard");
        }
        ("POST", "/admin/olm-ban") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let user = form.get("user").cloned().unwrap_or_default();
            let reason = form.get("reason").cloned().unwrap_or_else(|| "manual".into());
            let permanent = form.get("permanent").map(|v| v == "true").unwrap_or(false);
            State::olm_ban(&user, &reason, permanent);
            return json(StatusCode::OK, json!({ "ok": true, "user": user }));
        }
        ("POST", "/admin/olm-unban") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let user = form.get("user").cloned().unwrap_or_default();
            let ok = State::olm_unban(&user);
            return json(StatusCode::OK, json!({ "ok": ok, "user": user }));
        }
        ("GET", "/admin/olm-bans.json") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            return json(StatusCode::OK, json!({ "items": State::olm_bans() }));
        }
        ("POST", "/admin/set-secret") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            let secret = form.get("secret").cloned().unwrap_or_default();
            if secret.len() >= 16 { config::set_secret(&secret); }
            return redirect("/dashboard?msg=secret_updated");
        }
        ("GET", "/admin/logs.json") => {
            if admin_session(headers).is_none() { return json(StatusCode::UNAUTHORIZED, json!({"ok":false})); }
            return json(StatusCode::OK, json!({ "logs": State::logs() }));
        }

        _ => {}
    }

    if admin_zone {
        return html(StatusCode::NOT_FOUND, admin_pages::simple_page("404", "<div class='card'><h2>404 — trang không tồn tại</h2><a href='/dashboard'>Về dashboard</a></div>"));
    }
    seal(StatusCode::NOT_FOUND, "not_found")
}

// ---------- public handlers ----------
async fn h_bootstrap(origin: &str, ip: &str, ua: &str) -> R {
    if State::is_ip_banned(ip).is_some() {
        return json(StatusCode::FORBIDDEN, json!({ "revoked": true, "banned": true, "reason": "ip_banned" }));
    }
    if State::toggles().get("maintenance").and_then(|v| v.as_bool()).unwrap_or(false) {
        return js(StatusCode::SERVICE_UNAVAILABLE, assets::MAINTENANCE_SRC);
    }
    let prof = shield::ua_profile(ua);
    if prof.block.is_some() {
        return seal(StatusCode::FORBIDDEN, prof.reason.unwrap_or_default().as_str());
    }
    let body = assets::render_connector(origin);
    let payload = crypto::bootstrap_encrypt(body.as_bytes(), &CFG.bootstrap_public_key)
        .unwrap_or(json!({ "iv": "", "data": "" }));
    json(StatusCode::OK, json!({ "ok": true, "payload": payload, "v": "bootstrap-v8", "revoked": false, "ts": crypto::unix_secs() }))
}

fn h_olm_check(body: &Value) -> R {
    let user = body.get("olm_user").and_then(|v| v.as_str()).unwrap_or("");
    if let Some(rec) = State::olm_is_banned(user) {
        return json(StatusCode::OK, json!({
            "banned": true,
            "permanent": rec.get("permanent").unwrap_or(&json!(false)),
            "reason": rec.get("reason").unwrap_or(&json!("")),
            "message": format!("Tài khoản OLM đã bị cấm{}", if rec.get("permanent").and_then(|v| v.as_bool()).unwrap_or(false) { " vĩnh viễn" } else { "" })
        }));
    }
    json(StatusCode::OK, json!({ "banned": false }))
}

async fn h_verify(body: &Value, ip: &str, ua: &str, _origin: &str) -> R {
    let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if State::is_ip_banned(ip).is_some() {
        return json(StatusCode::FORBIDDEN, json!({ "revoked": true, "reason": "ip_banned" }));
    }
    if State::is_key_banned(&key, &hwid) {
        return json(StatusCode::UNAUTHORIZED, json!({ "valid": false, "revoked": true, "reason": "key_banned" }));
    }
    let local_banned = State::is_key_banned(&key, &hwid);
    let kv = kv::kv_verify_key(&key, &hwid, local_banned).await;
    if kv.get("valid").and_then(|v| v.as_bool()) == Some(false) {
        return json(StatusCode::UNAUTHORIZED, kv);
    }
    let device = device::validate_device(body, ip, ua).unwrap_or(json!({ "hwid": hwid }));
    let exp = crypto::unix_secs() + CFG.session_ttl_secs;
    let sess = json!({
        "k": key, "h": hwid, "ip": ip, "fp": body.get("fp"), "dev": device,
        "exp": exp, "seq": 1, "ua": ua, "fireReady": false, "admin": false,
        "u": body.get("olm_user").and_then(|v| v.as_str()).unwrap_or("")
    });
    let token = crypto::sign_session(&sess, &config::secret()).unwrap_or_default();
    State::put_session(&token, sess.clone());
    let module = assets::build_module_payload(&token, &key, &hwid).unwrap_or(json!({}));
    kv::kv_report_device(json!({ "key": key, "hwid": hwid, "ip": ip, "ua": ua, "route": "verify" })).await;
    json(StatusCode::OK, json!({
        "ok": true, "token": token, "payload": module, "device": device,
        "shield": shield_status(), "ts": crypto::unix_secs()
    }))
}

async fn h_attest(body: &Value, ip: &str, ua: &str) -> R {
    let token = body.get("token").and_then(|v| v.as_str()).unwrap_or("");
    let Some(sess) = State::get_session(token) else {
        return json(StatusCode::UNAUTHORIZED, json!({ "ok": false, "reason": "session_expired" }));
    };
    let hwid = sess.get("h").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let key = sess.get("k").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let env = body.get("env").cloned().unwrap_or(json!({}));
    if device::judge_dumper(&env, body) && CFG.dumper_guard {
        State::ban_key(&key, Some(&hwid), "dumper_guard");
        return json(StatusCode::FORBIDDEN, json!({ "ok": false, "revoked": true, "reason": "dumper" }));
    }
    let _ = device::validate_device(body, ip, ua);
    let connector = assets::build_connector_payload(token).unwrap_or(json!({}));
    let module = assets::build_module_payload(token, &key, &hwid).unwrap_or(json!({}));
    json(StatusCode::OK, json!({
        "ok": true, "payload": connector, "module": module,
        "env": env, "announce": State::announce(), "ts": crypto::unix_secs()
    }))
}

fn h_process(body: &Value) -> R {
    let user = body.get("olm_user").and_then(|v| v.as_str()).unwrap_or("");
    let ex = body.get("exercise_id").and_then(|v| v.as_str()).unwrap_or("");
    let answers = body.get("answers").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    bank::upsert(user, ex, answers.clone(), body.clone());
    json(StatusCode::OK, json!({ "ok": true, "saved": answers.len(), "ts": crypto::unix_secs() }))
}

fn h_ansfile_decode(body: &Value) -> R {
    let raw = body.get("raw").and_then(|v| v.as_str()).unwrap_or("");
    let items = match fire::ansfile_decode(raw) {
        Ok(v) => v,
        Err(e) => return json(StatusCode::BAD_REQUEST, json!({ "ok": false, "reason": e })),
    };
    let html = body.get("html").and_then(|v| v.as_str()).unwrap_or("");
    let extra = if html.is_empty() { vec![] } else { fire::extract_answers(html) };
    json(StatusCode::OK, json!({ "ok": true, "items": items, "extracted": extra }))
}

fn h_fire(body: &Value) -> R {
    let session = body.get("session");
    let questions = session
        .and_then(|s| s.get("raw_questions"))
        .and_then(|v| v.as_array())
        .cloned()
        .or_else(|| body.get("questions").and_then(|v| v.as_array()).cloned())
        .unwrap_or_default();
    let meta = session
        .and_then(|s| s.get("meta"))
        .cloned()
        .or_else(|| body.get("meta").cloned())
        .unwrap_or(json!({}));
    let mode = body.get("mode").and_then(|v| v.as_str()).unwrap_or("practice");
    let target = body
        .get("target_score")
        .and_then(|v| v.as_f64())
        .or_else(|| body.get("target").and_then(|v| v.as_f64()))
        .unwrap_or(10.0);
    // Thời gian làm bài: theo time_str người dùng tùy chỉnh; thiếu/không hợp lệ -> random 10–30 phút.
    let seconds = parse_time_seconds(body);
    let form = fire::build_fire_payload(&questions, mode, target, seconds, &meta);
    let params_str = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .finish();
    json(
        StatusCode::OK,
        json!({
            "success": true,
            "valid": true,
            "params_str": params_str,
            "endpoint": "/course/teacher-static",
            "count": questions.len(),
            "ts": crypto::unix_secs()
        }),
    )
}

fn h_lookup(body: &Value) -> R {
    let user = body.get("olm_user").and_then(|v| v.as_str()).unwrap_or("");
    let ex = body.get("exercise_id").and_then(|v| v.as_str()).unwrap_or("");
    match bank::lookup(user, ex) {
        Some(entry) => json(StatusCode::OK, json!({ "found": true, "entry": entry })),
        None => json(StatusCode::OK, json!({ "found": false })),
    }
}

fn h_heartbeat(body: &Value) -> R {
    let token = body.get("token").and_then(|v| v.as_str()).unwrap_or("");
    let payload = if State::get_session(token).is_some() {
        assets::build_connector_payload(token).unwrap_or(json!({}))
    } else {
        json!({})
    };
    json(StatusCode::OK, json!({ "ok": true, "payload": payload, "announce": State::announce(), "ts": crypto::unix_secs() }))
}

// ---------- admin handlers ----------
fn h_login(form: &HashMap<String, String>, ip: &str) -> R {
    if shield::admin_throttle(ip, 600, 8) {
        return html(StatusCode::TOO_MANY_REQUESTS, admin_pages::login_html("Quá nhiều lần thử, thử lại sau 10 phút."));
    }
    let user = form.get("username").map(|s| s.as_str()).unwrap_or("");
    let pass = form.get("password").map(|s| s.as_str()).unwrap_or("");
    if !check_admin_password(user, pass) {
        State::add_log("warn", "admin-login-fail", Some(json!({ "ip": ip })));
        return html(StatusCode::UNAUTHORIZED, admin_pages::login_html("Sai tên đăng nhập hoặc mật khẩu."));
    }
    let token = hex::encode(rand::random::<[u8; 16]>());
    State::put_admin_session(&token, json!({ "user": user, "exp": crypto::unix_secs() + 3600, "ip": ip }));
    let mut b = redirect("/dashboard");
    if let Ok(v) = HeaderValue::from_str(&format!("tl_admin_sess={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600", token)) {
        b.headers_mut().insert(SET_COOKIE, v);
    }
    b
}

fn h_dashboard() -> R {
    let s = State::lock_raw();
    let stats = DashStats {
        bans: s.bans.len() + s.perma_bans.len(),
        keys: s.banned_keys.len() + s.banned_key_hwids.len(),
        devices: s.devices.len(),
        bank: s.bank.len(),
        locked: s.locked_scripts.len(),
        logs: s.logs.len(),
        toggles: s.toggles.clone(),
    };
    drop(s);
    html(StatusCode::OK, admin_pages::dashboard_html(stats))
}

fn h_answers_page(msg: &str) -> R {
    let mut rows = String::new();
    for item in bank::list() {
        let key = item.get("key").and_then(|v| v.as_str()).unwrap_or("");
        let user = item.get("olm_user").and_then(|v| v.as_str()).unwrap_or("");
        let ex = item.get("exercise_id").and_then(|v| v.as_str()).unwrap_or("");
        let n = item.get("count").and_then(|v| v.as_i64()).unwrap_or(0);
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>
            <td><form class='inline' method='post' action='/answers/delete'><input type='hidden' name='key' value='{}'><button class='danger' type='submit'>Xoá</button></form></td></tr>",
            key, user, ex, n, item.get("updatedAt").and_then(|v| v.as_u64()).unwrap_or(0), key
        ));
    }
    html(StatusCode::OK, admin_pages::answers_html(&rows, msg))
}
}

// ===================== module: shield =====================
pub mod shield {
//! SHIELD middleware (port server.js dòng 37-223 + index.js hooks):
//! - chặn dò source, bot/emulator/desktop UA
//! - anti VPS/proxy/VPN/datacenter (geo 3 provider, cache)
//! - throttle trang admin

use crate::config::CFG;
use crate::crypto;
use crate::state::State;
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

static BOT_MARKERS: Lazy<Vec<&'static str>> = Lazy::new(|| {
    vec![
        "headlesschrome", "headless", "phantom", "puppeteer", "selenium", "webdriver", "playwright",
        "electron", "cef", "wkhtml", "lighthouse", "bot", "crawl", "spider", "scrapy", "curl",
        "wget", "python-requests", "python-httpx", "python-urllib", "aiohttp", "okhttp", "java/",
        "go-http-client", "libwww", "httpclient", "postman", "insomnia", "libcurl", "node-fetch",
        "undici", "deno", "bun/", "httpie", "guzzle", "reqwest", "php/", "ruby/", "k6", "jmeter",
        "axios", "scraper", "http-bench", "benchmark", "colly", "crawlee", "crawlers",
    ]
});
static EMU_MARKERS: Lazy<Vec<&'static str>> = Lazy::new(|| {
    vec![
        "emulator", "sdk built for", "genymotion", "bluestacks", "nox", "ldplayer", "memu",
        "memuplay", "andy", "droid4x", "ipadian", "windroy", "youwave", "leapdroid", "koplayer",
        "remix os", "phoenix os", "primeos", "virtualbox", "vmware", "qemu", "android_x86",
        "android sdk", "google_sdk", "sdk_gphone", "emulator64", "vbox86", "microvirt", "appplayer",
        "titandx", "vmos", "duos", "browserless", "mumu", "mi player", "xiangying", "redfinger",
        "noxplayer", "9fork",
    ]
});
static DESKTOP_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)windows nt|win64|win32|macintosh|mac os x|x11|linux x86_64|cros|smarttv|tizen|webos|playstation|xbox").unwrap()
});
static MOBILE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)android|iphone|ipad|ipod|harmonyos|huawei|honor|oppo|vivo|xiaomi|redmi|realme|samsung|crios|fxios|focus|mobile safari|wv\)|webview|mobi|miui|coloros|oxygenos").unwrap()
});

static SNOOP_PUBLIC_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)/(bootstrap\.js|kv-payload\.js|loader\.user\.js)(\?|$)").unwrap()
});
static SNOOP_PATH_RE: Lazy<Regex> = Lazy::new(|| Regex::new(
    r"(^|/)(server|index|app|main|bundle|serverless|middlewares?|routes?|lib|config|secret|shield|connector|payload)\.(js|mjs|cjs|ts|json|map)$|(^|/)(package(-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|tsconfig\.json|\.env(\.[a-z0-9]+)?|dockerfile|procfile|vercel\.json|\.gitignore|\.env\.local|\.env\.production|\.env\.example|\.vercelignore)(/|\?|$)|(^|/)(work|client_fix|attachments|backup|backups|data|tmp)(/|\?|$)|/node_modules/|/\.git/|\.(bak|orig|swp|sql|pem|key|crt|map|md)$|\.user\.js$|\.DS_Store$"
).unwrap());

pub struct UaProfile {
    pub block: Option<String>,
    pub reason: Option<String>,
    pub mobile: bool,
    pub unknown: bool,
}
pub fn ua_profile(ua_raw: &str) -> UaProfile {
    let ua = ua_raw.to_lowercase();
    if BOT_MARKERS.iter().any(|k| ua.contains(*k)) {
        return UaProfile { block: Some("bot".into()), reason: Some("bot_ua".into()), mobile: false, unknown: false };
    }
    if ua.is_empty() || ua.len() < 15 {
        return UaProfile { block: Some("bot".into()), reason: Some("ua_empty".into()), mobile: false, unknown: false };
    }
    if EMU_MARKERS.iter().any(|k| ua.contains(*k)) {
        return UaProfile { block: Some("emu".into()), reason: Some("emulator_ua".into()), mobile: false, unknown: false };
    }
    if MOBILE_RE.is_match(&ua) {
        return UaProfile { block: None, reason: None, mobile: true, unknown: false };
    }
    if DESKTOP_RE.is_match(&ua) {
        return UaProfile { block: Some("desktop".into()), reason: Some("desktop_os".into()), mobile: false, unknown: false };
    }
    UaProfile { block: None, reason: None, mobile: false, unknown: true }
}
pub fn ua_is_mobile(ua_raw: &str) -> bool {
    MOBILE_RE.is_match(&ua_raw.to_lowercase())
}

pub fn shield_is_snoop(p: &str) -> bool {
    if SNOOP_PUBLIC_RE.is_match(p) {
        return false;
    }
    SNOOP_PATH_RE.is_match(p)
}
pub fn is_loopback_ip(ip: &str) -> bool {
    ip.starts_with("127.") || ip == "::1" || ip.starts_with("0:0:0:0:0:0:0:1")
        || ip.starts_with("10.") || ip.starts_with("192.168.") || ip.starts_with("172.16.")
}

// ---------- geo / proxy detection ----------
#[derive(Clone, Debug, Default)]
pub struct GeoInfo {
    pub is_vpn: bool,
    pub is_dc: bool,
    pub is_mobile: bool,
    pub carrier: String,
    pub org: String,
    pub risk: String,
    pub country: String,
}
pub async fn check_proxy_ip(ip: &str) -> Option<GeoInfo> {
    if is_loopback_ip(ip) || ip == "0.0.0.0" {
        return None;
    }
    if let Some(cached) = State::geo_get(ip) {
        return Some(cached);
    }
    let client = match reqwest::Client::builder().timeout(Duration::from_secs(8)).build() {
        Ok(c) => c,
        Err(_) => return None,
    };
    // 1) ipapi.is
    if let Ok(v) = client.get(format!("https://api.ipapi.is/?q={}", ip)).send().await {
        if let Ok(j) = v.json::<Value>().await {
            let g = GeoInfo {
                is_vpn: j.get("is_vpn").and_then(|x| x.as_bool()).unwrap_or(false),
                is_dc: j.get("is_datacenter").and_then(|x| x.as_bool()).unwrap_or(false),
                is_mobile: j.get("is_mobile").and_then(|x| x.as_bool()).unwrap_or(false),
                carrier: j.get("carrier").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                org: j.get("organization").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                risk: j.get("risk").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                country: j.get("country").and_then(|x| x.get("code")).and_then(|x| x.as_str()).unwrap_or("").to_string(),
            };
            State::geo_put(ip, g.clone());
            return Some(g);
        }
    }
    // 2) ipwho.is
    if let Ok(v) = client
        .get(format!("https://ipwho.is/{}?fields=success,proxy,hosting,connection,type,country_code", ip))
        .send().await
    {
        if let Ok(j) = v.json::<Value>().await {
            if j.get("success").and_then(|x| x.as_bool()).unwrap_or(false) {
                let g = GeoInfo {
                    is_vpn: j.get("proxy").and_then(|x| x.as_bool()).unwrap_or(false),
                    is_dc: j.get("hosting").and_then(|x| x.as_bool()).unwrap_or(false),
                    is_mobile: j.get("type").and_then(|x| x.as_str()) == Some("mobile"),
                    carrier: j.pointer("/connection/isp").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    org: j.pointer("/connection/org").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    risk: String::new(),
                    country: j.get("country_code").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                };
                State::geo_put(ip, g.clone());
                return Some(g);
            }
        }
    }
    // 3) ip-api.com (http)
    if let Ok(v) = client
        .get(format!("http://ip-api.com/json/{}?fields=status,proxy,hosting,mobile,isp,org,as,countryCode", ip))
        .send().await
    {
        if let Ok(j) = v.json::<Value>().await {
            if j.get("status").and_then(|x| x.as_str()) == Some("success") {
                let g = GeoInfo {
                    is_vpn: j.get("proxy").and_then(|x| x.as_bool()).unwrap_or(false),
                    is_dc: j.get("hosting").and_then(|x| x.as_bool()).unwrap_or(false),
                    is_mobile: j.get("mobile").and_then(|x| x.as_bool()).unwrap_or(false),
                    carrier: j.get("isp").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    org: j.get("org").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    risk: j.get("as").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    country: j.get("countryCode").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                };
                State::geo_put(ip, g.clone());
                return Some(g);
            }
        }
    }
    None
}

// ---------- admin throttle ----------
static ADMIN_HITS: Lazy<Mutex<HashMap<String, (u32, Instant)>>> = Lazy::new(|| Mutex::new(HashMap::new()));
pub fn admin_throttle(ip: &str, window_secs: u64, limit: u32) -> bool {
    let mut map = ADMIN_HITS.lock().unwrap();
    let now = Instant::now();
    let entry = map.entry(ip.to_string()).or_insert((0, now));
    if now.duration_since(entry.1).as_secs() > window_secs {
        *entry = (0, now);
    }
    entry.0 += 1;
    entry.0 > limit
}

// ---------- seal block response body ----------
pub fn seal_block_body(status_code: u16, code: &str) -> Value {
    let extra = json!({ "status": status_code });
    crypto::seal_block_v3(code, &CFG.shield_passphrase, extra)
}
}

// ===================== module: state =====================
pub mod state {
//! Trạng thái server (port các Map/Set + vòng đời từ server.js):
//! bans, permaBans, bannedKeys, devices, answer bank, lockedScripts, olmBans, logs, announce,
//! sessions, throttle, geo cache. Lưu/best-effort qua KV.
use crate::crypto;
use crate::kv;
use crate::shield::GeoInfo;
use once_cell::sync::Lazy;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BanKind {
    Ip,
    Ua,
    Network,
    Key,
    Device,
    Perma,
}
impl BanKind {
    pub fn as_str(self) -> &'static str {
        match self {
            BanKind::Ip => "ip",
            BanKind::Ua => "ua",
            BanKind::Network => "network",
            BanKind::Key => "key",
            BanKind::Device => "device",
            BanKind::Perma => "perma",
        }
    }
}

#[derive(Clone, Debug)]
pub struct BanRec {
    pub reason: String,
    pub at: u64,
    pub kind: BanKind,
    pub ua: String,
    pub risk: String,
    pub ttl: Option<u64>,
    pub permanent: bool,
}

pub struct AppState {
    pub bans: HashMap<String, BanRec>,
    pub perma_bans: HashSet<String>,
    pub banned_keys: HashSet<String>,
    pub banned_key_hwids: HashSet<String>,
    pub devices: HashMap<String, Value>,
    pub bank: HashMap<String, Value>,
    pub locked_scripts: HashMap<String, Value>,
    pub olm_bans: HashMap<String, Value>,
    pub logs: Vec<Value>,
    pub announce: Option<Value>,
    pub sessions: HashMap<String, Value>,
    pub admin_sessions: HashMap<String, Value>,
    pub key_fails: HashMap<String, (u32, u64)>,
    pub geo: HashMap<String, (GeoInfo, u64)>,
    pub toggles: Value,
    pub booted: bool,
    pub last_cleanup: u64,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            bans: HashMap::new(),
            perma_bans: HashSet::new(),
            banned_keys: HashSet::new(),
            banned_key_hwids: HashSet::new(),
            devices: HashMap::new(),
            bank: HashMap::new(),
            locked_scripts: HashMap::new(),
            olm_bans: HashMap::new(),
            logs: Vec::new(),
            announce: None,
            sessions: HashMap::new(),
            admin_sessions: HashMap::new(),
            key_fails: HashMap::new(),
            geo: HashMap::new(),
            toggles: json!({
                "shield": true,
                "scriptLock": false,
                "bankSync": true,
                "announce": true,
                "maintenance": false,
                "hardDcBan": false
            }),
            booted: false,
            last_cleanup: 0,
        }
    }
}

pub static STATE: Lazy<Mutex<AppState>> = Lazy::new(|| Mutex::new(AppState::default()));

/// Hash mật khẩu admin đổi qua panel (không lưu cứng trong code).
pub static ADMIN_HASH_OVERRIDE: Lazy<Mutex<Option<String>>> = Lazy::new(|| Mutex::new(None));
pub fn set_admin_hash(h: String) {
    *ADMIN_HASH_OVERRIDE.lock().unwrap() = Some(h);
}
pub fn admin_hash() -> Option<String> {
    ADMIN_HASH_OVERRIDE.lock().unwrap().clone()
}

pub struct State;

impl State {
    fn lock() -> std::sync::MutexGuard<'static, AppState> {
        STATE.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn lock_raw() -> std::sync::MutexGuard<'static, AppState> {
        Self::lock()
    }

    /// Gọi đầu mỗi request: nạp KV 1 lần, dọn định kỳ.
    pub async fn ensure_boot() {
        {
            let s = Self::lock();
            if s.booted {
                Self::cleanup_locked(s);
                return;
            }
        }
        if let Some(v) = kv::kv_load_state().await {
            let mut s = Self::lock();
            Self::merge_state(&mut s, &v);
            s.booted = true;
        } else {
            let mut s = Self::lock();
            s.booted = true;
        }
    }

    fn merge_state(s: &mut AppState, v: &Value) {
        if let Some(b) = v.get("bans").and_then(|x| x.as_object()) {
            for (k, r) in b {
                s.bans.insert(
                    k.clone(),
                    BanRec {
                        reason: r.get("reason").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        at: r.get("at").and_then(|x| x.as_u64()).unwrap_or(0),
                        kind: match r.get("kind").and_then(|x| x.as_str()).unwrap_or("ip") {
                            "ua" => BanKind::Ua,
                            "network" => BanKind::Network,
                            "key" => BanKind::Key,
                            "device" => BanKind::Device,
                            "perma" => BanKind::Perma,
                            _ => BanKind::Ip,
                        },
                        ua: r.get("ua").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        risk: r.get("risk").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                        ttl: r.get("ttl").and_then(|x| x.as_u64()),
                        permanent: r.get("permanent").and_then(|x| x.as_bool()).unwrap_or(false),
                    },
                );
            }
        }
        if let Some(a) = v.get("permaBans").and_then(|x| x.as_array()) {
            for x in a {
                if let Some(k) = x.as_str() {
                    s.perma_bans.insert(k.to_string());
                }
            }
        }
        if let Some(k) = v.get("bannedKeys").and_then(|x| x.as_array()) {
            for x in k {
                if let Some(kv_) = x.as_str() {
                    s.banned_keys.insert(kv_.to_string());
                }
            }
        }
        if let Some(d) = v.get("devices").and_then(|x| x.as_object()) {
            for (k, val) in d {
                s.devices.insert(k.clone(), val.clone());
            }
        }
        if let Some(bank) = v.get("bank").and_then(|x| x.as_object()) {
            for (k, val) in bank {
                s.bank.insert(k.clone(), val.clone());
            }
        }
        if let Some(o) = v.get("olmBans").and_then(|x| x.as_object()) {
            for (k, val) in o {
                s.olm_bans.insert(k.clone(), val.clone());
            }
        }
        if let Some(t) = v.get("toggles") {
            s.toggles = t.clone();
        }
    }

    pub fn snapshot(s: &AppState) -> Value {
        let bans: Map<String, Value> = s
            .bans
            .iter()
            .map(|(k, r)| {
                (
                    k.clone(),
                    json!({
                        "reason": r.reason, "at": r.at, "kind": r.kind.as_str(),
                        "ua": r.ua, "risk": r.risk, "ttl": r.ttl, "permanent": r.permanent
                    }),
                )
            })
            .collect();
        json!({
            "bans": Value::Object(bans),
            "permaBans": Value::Array(s.perma_bans.iter().cloned().map(Value::from).collect()),
            "bannedKeys": Value::Array(s.banned_keys.iter().cloned().map(Value::from).collect()),
            "devices": Value::Object(s.devices.clone().into_iter().collect()),
            "bank": Value::Object(s.bank.clone().into_iter().collect()),
            "olmBans": Value::Object(s.olm_bans.clone().into_iter().collect()),
            "toggles": s.toggles,
            "savedAt": crypto::unix_secs(),
        })
    }

    pub async fn persist() {
        let snap = { Self::snapshot(&Self::lock()) };
        kv::kv_save_state(&snap).await;
    }

    fn cleanup_locked(mut s: std::sync::MutexGuard<'_, AppState>) {
        let now = crypto::unix_secs();
        if now.saturating_sub(s.last_cleanup) < 60 {
            return;
        }
        s.last_cleanup = now;
        s.bans.retain(|_, r| {
            r.permanent || r.ttl.map(|t| r.at + t > now).unwrap_or(true)
        });
        s.sessions.retain(|_, v| v.get("exp").and_then(|e| e.as_u64()).map(|e| e > now).unwrap_or(false));
        s.admin_sessions.retain(|_, v| v.get("exp").and_then(|e| e.as_u64()).map(|e| e > now).unwrap_or(false));
        s.geo.retain(|_, (_, ts)| now.saturating_sub(*ts) < 6 * 3600);
    }

    // ---------- logs ----------
    pub fn add_log(level: &str, msg: &str, data: Option<Value>) {
        let mut s = Self::lock();
        s.logs.push(json!({ "ts": crypto::unix_secs(), "level": level, "msg": msg, "data": data }));
        if s.logs.len() > 600 {
            let cut = s.logs.len() - 600;
            s.logs.drain(0..cut);
        }
    }
    pub fn logs() -> Vec<Value> {
        Self::lock().logs.clone()
    }

    // ---------- bans ----------
    pub fn ban_ip(ip: &str, kind: BanKind, reason: &str, ua: &str, risk: &str, ttl: Option<u64>, permanent: bool) {
        let mut s = Self::lock();
        s.bans.insert(
            ip.to_string(),
            BanRec {
                reason: reason.to_string(),
                at: crypto::unix_secs(),
                kind,
                ua: ua.to_string(),
                risk: risk.to_string(),
                ttl,
                permanent,
            },
        );
        if permanent {
            s.perma_bans.insert(ip.to_string());
        }
    }
    pub fn unban_ip(ip: &str) -> bool {
        let mut s = Self::lock();
        let existed = s.bans.remove(ip).is_some() || s.perma_bans.remove(ip);
        existed
    }
    pub fn is_ip_banned(ip: &str) -> Option<BanRec> {
        let s = Self::lock();
        s.bans.get(ip).cloned().or_else(|| {
            if s.perma_bans.contains(ip) {
                Some(BanRec {
                    reason: "permanent".into(), at: 0, kind: BanKind::Perma, ua: String::new(),
                    risk: String::new(), ttl: None, permanent: true,
                })
            } else {
                None
            }
        })
    }
    pub fn ban_key(key: &str, hwid: Option<&str>, reason: &str) {
        let mut s = Self::lock();
        s.banned_keys.insert(key.to_string());
        if let Some(h) = hwid {
            s.banned_key_hwids.insert(h.to_string());
        }
        Self::add_log("warn", &format!("key banned: {} ({})", key, reason), None);
    }
    pub fn is_key_banned(key: &str, hwid: &str) -> bool {
        let s = Self::lock();
        s.banned_keys.contains(key) || s.banned_key_hwids.contains(hwid)
    }
    pub fn unban_key(key: &str) -> bool {
        let mut s = Self::lock();
        s.banned_keys.remove(key)
    }

    // ---------- devices ----------
    pub fn record_device(data: Value) {
        let mut s = Self::lock();
        let hwid = data.get("hwid").and_then(|v| v.as_str()).unwrap_or("?").to_string();
        let prev = s.devices.get(&hwid).cloned().unwrap_or(json!({}));
        let merged = match (prev.as_object(), data.as_object()) {
            (Some(p), Some(d)) => {
                let mut m = p.clone();
                for (k, v) in d {
                    m.insert(k.clone(), v.clone());
                }
                Value::Object(m)
            }
            _ => data.clone(),
        };
        s.devices.insert(hwid, merged);
    }
    pub fn devices() -> Vec<Value> {
        Self::lock().devices.values().cloned().collect()
    }

    // ---------- bank ----------
    pub fn bank_upsert(key: &str, entry: Value) {
        Self::lock().bank.insert(key.to_string(), entry);
    }
    pub fn bank_get(key: &str) -> Option<Value> {
        Self::lock().bank.get(key).cloned()
    }
    pub fn bank_list() -> Vec<(String, Value)> {
        Self::lock().bank.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }
    pub fn bank_delete(key: &str) -> bool {
        Self::lock().bank.remove(key).is_some()
    }
    pub fn bank_clear() {
        Self::lock().bank.clear();
    }

    // ---------- geo cache ----------
    pub fn geo_get(ip: &str) -> Option<GeoInfo> {
        Self::lock().geo.get(ip).and_then(|(g, ts)| {
            if crypto::unix_secs().saturating_sub(*ts) < 6 * 3600 {
                Some(g.clone())
            } else {
                None
            }
        })
    }
    pub fn geo_put(ip: &str, g: GeoInfo) {
        Self::lock().geo.insert(ip.to_string(), (g, crypto::unix_secs()));
    }

    // ---------- toggles ----------
    pub fn toggle(key: &str, value: bool) {
        let mut s = Self::lock();
        if let Some(obj) = s.toggles.as_object_mut() {
            obj.insert(key.to_string(), Value::Bool(value));
        }
    }
    pub fn toggles() -> Value {
        Self::lock().toggles.clone()
    }

    // ---------- sessions ----------
    pub fn put_session(token: &str, v: Value) {
        Self::lock().sessions.insert(token.to_string(), v);
    }
    pub fn get_session(token: &str) -> Option<Value> {
        Self::lock().sessions.get(token).cloned()
    }
    pub fn put_admin_session(token: &str, v: Value) {
        Self::lock().admin_sessions.insert(token.to_string(), v);
    }
    pub fn get_admin_session(token: &str) -> Option<Value> {
        Self::lock().admin_sessions.get(token).cloned()
    }
    pub fn remove_admin_session(token: &str) {
        Self::lock().admin_sessions.remove(token);
    }

    // ---------- olm bans ----------
    pub fn olm_ban(user: &str, reason: &str, permanent: bool) {
        Self::lock().olm_bans.insert(
            user.to_string(),
            json!({ "user": user, "reason": reason, "permanent": permanent, "at": crypto::unix_secs() }),
        );
    }
    pub fn olm_unban(user: &str) -> bool {
        Self::lock().olm_bans.remove(user).is_some()
    }
    pub fn olm_is_banned(user: &str) -> Option<Value> {
        Self::lock().olm_bans.get(user).cloned()
    }
    pub fn olm_bans() -> Vec<Value> {
        Self::lock().olm_bans.values().cloned().collect()
    }

    // ---------- announce ----------
    pub fn set_announce(v: Option<Value>) {
        Self::lock().announce = v;
    }
    pub fn announce() -> Option<Value> {
        Self::lock().announce.clone()
    }

    // ---------- locked scripts ----------
    pub fn lock_script(hwid: &str, rec: Value) {
        Self::lock().locked_scripts.insert(hwid.to_string(), rec);
    }
    pub fn unlock_script(hwid: &str) -> bool {
        Self::lock().locked_scripts.remove(hwid).is_some()
    }
    pub fn locked_scripts() -> Vec<Value> {
        Self::lock()
            .locked_scripts
            .iter()
            .map(|(hwid, v)| {
                let mut o = v.clone();
                if let Some(obj) = o.as_object_mut() {
                    obj.insert("hwid".into(), Value::from(hwid.clone()));
                }
                o
            })
            .collect()
    }
}
}

// ===================== module: admin_pages =====================
pub mod admin_pages {
//! Trang admin (port các trang HTML trong server.js 4861-5760). Giao diện gọn, đủ chức năng.
use serde_json::Value;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

const CSS: &str = r#"
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0b1020;color:#e5e7eb;font:14px/1.5 system-ui,Segoe UI,Roboto,Arial,sans-serif}
a{color:#60a5fa;text-decoration:none}
header{display:flex;align-items:center;gap:14px;padding:14px 22px;background:#111834;border-bottom:1px solid #1f2a4a}
header b{font-size:16px}
nav a{margin-right:16px;color:#cbd5e1}
main{padding:22px;max-width:1100px;margin:0 auto}
.card{background:#121a33;border:1px solid #22305a;border-radius:12px;padding:16px;margin:14px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.stat{background:#0f1730;border:1px solid #1f2a4a;border-radius:10px;padding:14px}
.stat .n{font-size:26px;font-weight:800;color:#93c5fd}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:8px 10px;border-bottom:1px solid #1f2a4a;text-align:left;vertical-align:top}
th{color:#94a3b8;font-weight:600}
button,input,select{font:inherit}
button, .btn{display:inline-block;background:#2563eb;color:#fff;border:0;border-radius:8px;padding:8px 14px;cursor:pointer}
button.danger{background:#b91c1c} button.warn{background:#b45309} button.ghost{background:#1f2a4a}
input[type=text],input[type=password]{background:#0b1226;color:#e5e7eb;border:1px solid #2a3a6a;border-radius:8px;padding:8px 10px;width:100%}
form.inline{display:inline}
.msg{padding:10px 14px;border-radius:8px;margin:10px 0}
.msg.err{background:#3b1114;color:#fca5a5;border:1px solid #7f1d1d}
.msg.ok{background:#0f2e1c;color:#86efac;border:1px solid #14532d}
.badge{padding:2px 8px;border-radius:999px;font-size:12px}
.badge.on{background:#14532d;color:#86efac}.badge.off{background:#3f1d1d;color:#fca5a5}
"#;

fn shell(title: &str, body: &str) -> String {
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · GOD MODE Admin</title><style>{css}</style></head><body>
<header><b>🛡 GOD MODE Control Panel</b><nav>
<a href="/dashboard">Tổng quan</a><a href="/devices">Thiết bị</a><a href="/answers">Ngân hàng đáp án</a>
<a href="/locked">Khoá script</a><a href="/admin/logs.json">Logs</a><a href="/logout">Đăng xuất</a>
</nav></header><main>{body}</main></body></html>"#,
        title = esc(title), css = CSS
    )
}

pub fn login_html(msg: &str) -> String {
    let msg_html = if msg.is_empty() {
        String::new()
    } else {
        format!("<div class='msg err'>{}</div>", esc(msg))
    };
    shell(
        "Đăng nhập",
        &format!(
            r#"<div class="card" style="max-width:380px;margin:60px auto">
<h2>Đăng nhập quản trị</h2>{msg_html}
<form method="post" action="/login/login">
<p>Tên đăng nhập<br><input type="text" name="username" autofocus></p>
<p>Mật khẩu<br><input type="password" name="password"></p>
<button type="submit">Đăng nhập</button>
</form></div>"#,
            msg_html = msg_html
        ),
    )
}

pub struct DashStats {
    pub bans: usize,
    pub keys: usize,
    pub devices: usize,
    pub bank: usize,
    pub locked: usize,
    pub logs: usize,
    pub toggles: Value,
}

fn toggle_row(key: &str, label: &str, on: bool) -> String {
    let badge = if on { "<span class='badge on'>ON</span>" } else { "<span class='badge off'>OFF</span>" };
    format!(
        "<tr><td>{}</td><td>{}</td><td><form class='inline' method='post' action='/admin/toggle'>
<input type='hidden' name='key' value='{}'><input type='hidden' name='value' value='{}'>
<button class='{}' type='submit'>{}</button></form></td></tr>",
        esc(label), badge, key, if on { "false" } else { "true" }, if on { "ghost" } else { "" }, if on { "Tắt" } else { "Bật" }
    )
}

pub fn dashboard_html(s: DashStats) -> String {
    let t = &s.toggles;
    let g = |k| t.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
    let body = format!(
        r#"<div class="grid">
<div class="stat"><div class="n">{bans}</div>IP / thiết bị bị khoá</div>
<div class="stat"><div class="n">{keys}</div>Key bị khoá</div>
<div class="stat"><div class="n">{devices}</div>Thiết bị đang biết</div>
<div class="stat"><div class="n">{bank}</div>Bài trong ngân hàng</div>
<div class="stat"><div class="n">{locked}</div>Script bị treo</div>
<div class="stat"><div class="n">{logs}</div>Dòng log</div>
</div>
<div class="card"><h3>Công cụ khoá / mở khoá</h3>
<p>Ban thủ công theo IP:
<form class="inline" method="post" action="/admin/ban"><input style="width:220px" name="ip" placeholder="IP" required>
<input style="width:260px" name="reason" placeholder="lý do"><button class="warn" type="submit">Ban IP</button></form></p>
<p>Unban 1 IP: <form class="inline" method="post" action="/admin/unban"><input style="width:220px" name="ip" placeholder="IP" required><button class="ghost" type="submit">Unban</button></form></p>
</div>
<div class="card"><h3>Bật / tắt modules</h3><table>
<tr><th>Module</th><th>Trạng thái</th><th>Thao tác</th></tr>
{toggle1}{toggle2}{toggle3}{toggle4}{toggle5}
</table></div>
<div class="card"><h3>Thông báo (announce)</h3>
<form method="post" action="/admin/announce-save">
<textarea name="text" style="width:100%;min-height:70px;background:#0b1226;color:#eee;border:1px solid #2a3a6a;border-radius:8px;padding:8px">{announce}</textarea>
<p><button type="submit">Lưu thông báo</button> <button class="ghost" formaction="/admin/announce-clear" type="submit">Xoá thông báo</button></p></form></div>
<div class="card"><h3>Bảo mật</h3>
<p>Đổi SECRET: <form class="inline" method="post" action="/admin/set-secret"><input style="width:340px" name="secret" placeholder="64 hex"><button class="warn" type="submit">Áp dụng</button></form></p>
<p>Đổi mật khẩu admin: <form class="inline" method="post" action="/admin/change-password"><input style="width:240px" type="password" name="password" placeholder="mật khẩu mới"><button type="submit">Đổi</button></form></p>
</div>"#,
        bans = s.bans, keys = s.keys, devices = s.devices, bank = s.bank, locked = s.locked, logs = s.logs,
        toggle1 = toggle_row("shield", "Shield tổng (chặn dò/bot/proxy)", g("shield")),
        toggle2 = toggle_row("scriptLock", "Khoá script toàn cục", g("scriptLock")),
        toggle3 = toggle_row("bankSync", "Đồng bộ ngân hàng đáp án", g("bankSync")),
        toggle4 = toggle_row("announce", "Bật thông báo", g("announce")),
        toggle5 = toggle_row("maintenance", "Chế độ bảo trì", g("maintenance")),
        announce = "",
    );
    shell("Tổng quan", &body)
}

pub fn devices_html(rows: &str) -> String {
    shell(
        "Thiết bị",
        &format!("<div class='card'><h2>Thiết bị đã thấy</h2><table><tr><th>HWID</th><th>Tên</th><th>OS / Máy</th><th>IP</th><th>OLM</th><th>Lần cuối</th></tr>{}</table></div>", rows),
    )
}

pub fn answers_html(rows: &str, msg: &str) -> String {
    let msg_html = if msg.is_empty() { String::new() } else { format!("<div class='msg ok'>{}</div>", esc(msg)) };
    shell(
        "Ngân hàng đáp án",
        &format!(
            r#"<div class="card"><h2>Ngân hàng đáp án</h2>{msg}
<p><a class="btn" href="/answers/export.json">Export JSON</a> <a class="btn" href="/answers/export.txt">Export TXT</a>
<form class="inline" method="post" action="/answers/clear-all" onsubmit="return confirm('Xoá toàn bộ ngân hàng?')"><button class="danger" type="submit">Xoá tất cả</button></form></p>
<table><tr><th>Key</th><th>User</th><th>Bài</th><th>Số đáp án</th><th>Cập nhật</th><th></th></tr>{rows}</table></div>"#,
            rows = rows, msg = msg_html
        ),
    )
}

pub fn locked_html(rows: &str) -> String {
    shell(
        "Khoá script",
        &format!("<div class='card'><h2>Thiết bị đang bị treo script</h2><table><tr><th>HWID</th><th>Lý do</th><th>Thời điểm</th><th></th></tr>{}</table></div>", rows),
    )
}

pub fn simple_page(title: &str, body: &str) -> String {
    shell(title, body)
}

pub fn device_row(d: &Value) -> String {
    let g = |k: &str| d.get(k).and_then(|v| v.as_str()).unwrap_or("");
    format!(
        "<tr><td>{}</td><td>{}</td><td>{} / {}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
        esc(g("hwid")), esc(g("name")), esc(g("os")), esc(g("model")), esc(g("ip")), esc(g("olm_user")),
        d.get("lastSeen").and_then(|v| v.as_u64()).map(|t| t.to_string()).unwrap_or_default()
    )
}
}

