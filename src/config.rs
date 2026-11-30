//! Env, constants and small validators — mirrors server.js top section (lines ~99–277).
use once_cell::sync::Lazy;
use std::sync::Mutex;

pub const DEFAULT_SECRET: &str = "a7f3c9e1b2d48506fae1c7d3b9f0e2a4c6d8f1a3b5e7c9d0f2a4c6e8b1d3f5a7";
pub const BOOTSTRAP_PUBLIC_KEY: &str = "b7f2c91a4e6d8f03c5b7a291e4d68c0af53b2d91c6e480a7f1d2c5b6a4e809137";
pub const SHIELD_PASSPHRASE: &str = "7f3a91c5e2b84d6f9a1c3e5d7b90f2a4c6d8e0f1a3b5c7d9e1f3a5b7c9d0e2f4a6";
pub const OLM_SECRET_KEY: &str = "1047823200";
pub const APP_ID: &str = "tiep_god_mode_v3";
pub const ADMIN_PATH: &str = "/login/admin";

pub const SESSION_TTL_MS: u64 = 5 * 60 * 1000;
pub const KEY_TTL_MS: u64 = 30 * 60 * 1000;
pub const ADMIN_SESSION_TTL_MS: u64 = 12 * 3600 * 1000;
pub const ADMIN_LOG_MAX: usize = 35;

pub static LIMITS: Lazy<Limit> = Lazy::new(|| Limit::default());

#[derive(Clone, Copy)]
pub struct Limit {
    pub key: usize,
    pub hwid: usize,
    pub device: usize,
    pub ua: usize,
    pub fp: usize,
    pub ip: usize,
    pub mode: usize,
    pub grade: usize,
    pub message: usize,
    pub reason: usize,
    pub olm: usize,
    pub cate: usize,
    pub courseware: usize,
    pub qid: usize,
    pub stem: usize,
    pub answers: usize,
    pub answer: usize,
}
impl Default for Limit {
    fn default() -> Self {
        Self {
            key: 64, hwid: 96, device: 80, ua: 220, fp: 3800, ip: 64, mode: 8, grade: 4,
            message: 4000, reason: 200, olm: 80, cate: 64, courseware: 64, qid: 64,
            stem: 600, answers: 8, answer: 240,
        }
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}
fn flag(name: &str, default_on: bool) -> bool {
    match env(name) {
        Some(v) => v != "false",
        None => default_on,
    }
}
fn flag_on(name: &str) -> bool { env(name).map(|v| v == "true").unwrap_or(false) }

// ---- mutable runtime configuration (mirrors `let` bindings in server.js) ----
pub struct Cfg {
    pub shield_enabled: bool,
    pub shield_bypass_ips: Vec<String>,
    pub shield_bypass_key: String,
    pub secret: String,
    pub bootstrap_key: String,
    pub kv_enabled: bool,
    pub kv_url: String,
    pub kv_token: String,
    pub cors_allow: Vec<String>,
    pub payload_version: u32,
    pub connector_version: u32,
}

pub static CFG: Lazy<Mutex<Cfg>> = Lazy::new(|| {
    let secret = env("GODMODE_SECRET").unwrap_or_else(|| DEFAULT_SECRET.to_string());
    let kv_url = env("KV_REST_API_URL").unwrap_or_default();
    let kv_token = env("KV_REST_API_TOKEN").unwrap_or_default();
    Mutex::new(Cfg {
        shield_enabled: flag("SHIELD_ENABLED", true),
        shield_bypass_ips: env("SHIELD_BYPASS_IPS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        shield_bypass_key: env("SHIELD_BYPASS_KEY").unwrap_or_default(),
        secret: secret.clone(),
        bootstrap_key: env("BOOTSTRAP_KEY").unwrap_or_else(|| BOOTSTRAP_PUBLIC_KEY.to_string()),
        kv_enabled: !kv_url.is_empty() && !kv_token.is_empty(),
        kv_url,
        kv_token,
        cors_allow: env("CORS_ALLOW").unwrap_or_default().split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        payload_version: env("PAYLOAD_MODULE_VERSION").and_then(|v| v.parse().ok()).unwrap_or(4),
        connector_version: env("CONNECTOR_MODULE_VERSION").and_then(|v| v.parse().ok()).unwrap_or(42),
    })
});

/// mutable security flags (server.js `let` bindings); kept in AppState.
#[derive(Clone)]
pub struct Flags {
    pub auto_ban: bool,
    pub smart_ban: bool,
    pub block_vm: bool,
    pub hard_dc_ban: bool,
    pub dump_guard: bool,
    pub block_module10: bool,
    pub watermark: bool,
    pub safe_mode: bool,
    pub mobile_only: bool,
    pub ban_desktop: bool,
}
impl Default for Flags {
    fn default() -> Self {
        Self {
            auto_ban: flag("AUTO_BAN", true),
            smart_ban: flag("SMART_BAN", true),
            block_vm: flag("BLOCK_VM_SCRIPT", true),
            hard_dc_ban: flag_on("HARD_DC_BAN"),
            dump_guard: flag("DUMPER_GUARD", true),
            block_module10: flag("BLOCK_MODULE_10", true),
            watermark: flag("MODULE_WATERMARK", true),
            safe_mode: flag_on("SAFE_MODE"),
            mobile_only: flag_on("MOBILE_ONLY"),
            ban_desktop: flag_on("BAN_DESKTOP"),
        }
    }
}

pub fn secret() -> String { CFG.lock().unwrap().secret.clone() }
pub fn set_secret(s: String) { CFG.lock().unwrap().secret = s; }
pub fn kv_enabled() -> bool { CFG.lock().unwrap().kv_enabled }

/// computeApiPrefix(SECRET) = "/" + hmacHex(SECRET, "godmode:api:prefix:v4")[0..12]
pub fn api_prefix(secret: &str) -> String {
    let mac = crate::crypto::hmac_hex(secret.as_bytes(), b"godmode:api:prefix:v4");
    format!("/{}", &mac[..12])
}

// ---------------- validators (server.js 2153–2184) ----------------
pub fn valid_key(s: &str) -> bool {
    let s = s.trim();
    s.len() >= 4 && s.len() <= 80 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}
pub fn valid_hwid(s: &str) -> bool {
    let s = s.trim();
    s.len() >= 4 && s.len() <= 128 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-'))
}
pub fn valid_ip_fmt(s: &str) -> bool {
    let s = s.trim();
    s.len() >= 3 && s.len() <= 45 && s.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':')
}
pub fn valid_mode(s: &str) -> bool {
    matches!(s, "practice" | "exam" | "video" | "test" | "custom" | "tl" | "review")
}
/// validTimeStr(t) — giữ nguyên nếu khớp `^\d{1,3}([.:]\d{1,2})?$`; else random 10–30 phút.
pub fn valid_time_str(t: &str) -> String {
    let v = t.trim();
    let parts: Vec<&str> = v.split(|c| c == '.' || c == ':').collect();
    let ok = !v.is_empty() && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        && parts.len() <= 2
        && parts.iter().map(|p| p.len()).max().unwrap_or(0) <= 3
        && (parts.len() == 1 || parts[1].len() <= 2);
    if ok { v.to_string() } else {
        use rand::Rng;
        let n: u32 = rand::thread_rng().gen_range(10..=30);
        format!("{}.00", n)
    }
}
pub fn valid_grade(s: &str) -> String {
    let g = s.trim();
    if g.len() <= 2 && g.chars().all(|c| c.is_ascii_digit()) { g.to_string() } else { "10".to_string() }
}
pub fn safe_str(s: &str, max: usize) -> String {
    s.chars().filter(|c| !matches!(c, '\r' | '\n' | '\t')).take(max).collect()
}
pub fn mask_key(k: &str) -> String {
    let k = k.trim();
    if k.len() <= 6 { return format!("{}***", &k[..k.len().min(2)]); }
    format!("{}***{}", &k[..4], &k[k.len()-2..])
}
pub fn obj_size(v: &serde_json::Value) -> usize {
    serde_json::to_string(v).map(|s| s.len()).unwrap_or(0)
}
pub fn is_loopback_ip(ip: &str) -> bool {
    ip == "127.0.0.1" || ip == "::1" || ip.starts_with("127.") || ip == "localhost"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_str_keeps_valid_and_randomizes_invalid() {
        assert_eq!(valid_time_str("12.30"), "12.30");
        assert_eq!(valid_time_str("99"), "99");
        let bad = valid_time_str("abc");
        let (m, s) = bad.split_once('.').unwrap();
        let m: u32 = m.parse().unwrap();
        assert!((10..=30).contains(&m));
        assert_eq!(s, "00");
    }

    #[test]
    fn key_and_hwid_rules() {
        assert!(valid_key("Abc-123_XYZ"));
        assert!(!valid_key("abc"));
        assert!(valid_hwid("Device:ABC.12_xy-Z"));
        assert!(!valid_hwid("ab"));
    }

    #[test]
    fn grade_fallback() {
        assert_eq!(valid_grade("9"), "9");
        assert_eq!(valid_grade("xx"), "10");
    }
}
