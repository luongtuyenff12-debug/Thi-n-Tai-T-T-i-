//! Shield layer: UA fingerprints, snoop regexes, geo proxy check, throttle — mirrors server.js + index.js hooks.
use crate::config;
use crate::state::ST;
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Value};

fn load_list(name: &str) -> Vec<String> {
    let s = match name {
        "shield_bot.json" => include_str!("../assets/data/shield_bot.json"),
        "emu.json" => include_str!("../assets/data/emu.json"),
        "bad_ua.json" => include_str!("../assets/data/bad_ua.json"),
        "dc_keywords.json" => include_str!("../assets/data/dc_keywords.json"),
        "honeypot.json" => include_str!("../assets/data/honeypot.json"),
        _ => "[]",
    };
    serde_json::from_str(s).unwrap_or_default()
}
static BOT: Lazy<Vec<String>> = Lazy::new(|| load_list("shield_bot.json"));
static EMU: Lazy<Vec<String>> = Lazy::new(|| load_list("emu.json"));
static BAD_UA: Lazy<Vec<String>> = Lazy::new(|| load_list("bad_ua.json"));
static DC_KW: Lazy<Vec<String>> = Lazy::new(|| load_list("dc_keywords.json"));
static HONEYPOT: Lazy<Vec<String>> = Lazy::new(|| load_list("honeypot.json"));

static RE_PUBLIC: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)/((bootstrap|kv-payload)\.js|loader\.user\.js)(\?|$)").unwrap());
static RE_SNOOP: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)(^|/)(server|index|app|main|bundle|serverless|middlewares?|routes?|lib|config|secret|shield|connector|payload)(\.(js|mjs|cjs|ts|json|env|map|html))").unwrap());
static RE_DESKTOP: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)windows nt|win64|win32|macintosh|mac os x|x11|linux x86_64|cros|smarttv|tizen|webos|playstation|xbox").unwrap());
static RE_MOBILE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)android|iphone|ipad|ipod|harmonyos|huawei|honor|oppo|vivo|xiaomi|redmi|realme|samsung|crios|fxios|focus|mobile safari|wv\)|webview|mobi").unwrap());
static RE_IOS: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)iphone|ipad|ipod|crios|fxios|focus|userscripts|wkbrowser|mobile/\d|applecoremedia").unwrap());
static RE_AUTO: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)webdriver|headless|puppeteer|playwright|selenium|electron|phantomjs|node-fetch|undici|curl|python-requests|python-httpx|python-urllib|aiohttp|okhttp|scrapy|bot/|headlesschrome").unwrap());
static RE_HONEYPOT: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)(wp-admin|wp-login|wp-content|\.git|\.env|phpmyadmin|admin\.php|\.well-known|xmlrpc|vendor/|node_modules/|\.ssh|/cgi-|shell\.php|setup\.php|mysql|\.bak|\.sql|\.log$)").unwrap());

pub fn enabled() -> bool { config::CFG.lock().unwrap().shield_enabled }

pub fn bypass(headers: &http::HeaderMap, ip: &str) -> bool {
    let cfg = config::CFG.lock().unwrap();
    if cfg.shield_bypass_ips.iter().any(|x| x == ip) { return true; }
    if !cfg.shield_bypass_key.is_empty()
        && headers.get("x-shield-bypass").and_then(|v| v.to_str().ok()) == Some(cfg.shield_bypass_key.as_str()) { return true; }
    false
}

pub fn client_ip(headers: &http::HeaderMap) -> String {
    let mut ip = headers.get("x-real-ip").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    if ip.is_empty() {
        if let Some(fwd) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            ip = fwd.split(',').next().unwrap_or("").trim().to_string();
        }
    }
    let ip = ip.strip_prefix("::ffff:").unwrap_or(&ip).to_string();
    let ok = ip.len() >= 3 && ip.len() <= 45 && ip.chars().all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':');
    if ok { ip } else { String::new() }
}

pub fn ua_profile(ua_raw: &str) -> Value {
    let ua = ua_raw.to_lowercase();
    if BOT.iter().any(|k| ua.contains(k.as_str())) { return json!({"block": "bot", "reason": "bot_ua"}); }
    if ua.is_empty() || ua.len() < 15 { return json!({"block": "bot", "reason": "ua_empty"}); }
    if EMU.iter().any(|k| ua.contains(k.as_str())) { return json!({"block": "emu", "reason": "emulator_ua"}); }
    if RE_MOBILE.is_match(&ua) { return json!({"mobile": true}); }
    if RE_DESKTOP.is_match(&ua) { return json!({"block": "desktop", "reason": "desktop_os"}); }
    json!({"unknown": true})
}
pub fn is_bad_ua(ua: &str) -> bool {
    let ua = ua.to_lowercase();
    if ua.is_empty() || ua.len() < 20 { return true; }
    if RE_IOS.is_match(&ua) && !RE_AUTO.is_match(&ua) { return false; }
    if BAD_UA.iter().any(|k| ua.contains(k.as_str())) { return true; }
    EMU.iter().any(|k| ua.contains(k.as_str()))
}
pub fn is_mobile_ua(ua: &str) -> bool {
    let ua = ua.to_lowercase();
    Regex::new(r"(?i)android|iphone|ipad|ipod|harmonyos|huawei|honor|oppo|vivo|xiaomi|redmi|realme|samsung|crios|fxios|focus|mobile/|wv\)|webview|mobi").map(|r| r.is_match(&ua)).unwrap_or(false)
}
pub fn is_ios_ua(ua: &str) -> bool {
    let ua = ua.to_lowercase();
    if ua.is_empty() || !RE_IOS.is_match(&ua) { return false; }
    !RE_AUTO.is_match(&ua)
}
pub fn real_mobile(ua: &str, hwid: &str, ip: &str) -> bool {
    if is_ios_ua(ua) || is_mobile_ua(ua) { return true; }
    let st = ST.lock().unwrap();
    if !hwid.is_empty() && st.real_devices.contains_key(hwid) { return true; }
    if !ip.is_empty() && st.real_ips.contains(ip) { return true; }
    false
}
pub fn req_bypass(headers: &http::HeaderMap, hwid: &str) -> bool {
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("");
    let ip = client_ip(headers);
    is_ios_ua(ua) || real_mobile(ua, hwid, &ip)
}

pub fn is_snoop(path: &str) -> bool {
    if RE_PUBLIC.is_match(path) { return false; }
    RE_SNOOP.is_match(path)
}
pub fn honeypot(path: &str) -> bool {
    HONEYPOT.iter().any(|p| path.contains(p.as_str())) || RE_HONEYPOT.is_match(path)
}

/// index.js H2 throttle: >20 POST admin requests/minute per IP.
pub fn admin_throttle(ip: &str) -> bool {
    if config::is_loopback_ip(ip) { return false; }
    crate::state::rate_allowed(&format!("admin-hit:{}", ip), 20, 60_000)
}

pub fn shield_status() -> Value {
    let st = ST.lock().unwrap();
    let mod_ = |id: &str, name: &str, on: bool, enforced: bool| {
        json!({"id": id, "name": name, "on": on, "status": if on {"online"} else {"offline"},
               "enforced": config::CFG.lock().unwrap().shield_enabled && enforced})
    };
    let shield_enabled = config::CFG.lock().unwrap().shield_enabled;
    json!({
        "ts": crate::crypto::now_ms(),
        "version": "v47-shield-v2",
        "shieldEnabled": shield_enabled,
        "selfTest": true,
        "external": {"loaded": true, "version": "3.0.0", "middlewareCount": 4, "error": Value::Null},
        "modules": [
            mod_("aes", "AES-256-GCM mã hoá gói chặn/lỗi", true, false),
            mod_("snoop", "Chặn dò đọc trộm source (.env / .git / server.js…)", true, true),
            mod_("net", "Anti VPS / Proxy / VPN / Tor / Datacenter", st.flags.block_vm || st.flags.hard_dc_ban, true),
            mod_("ua", "Anti máy ảo / emulator / bot / desktop", st.flags.block_vm, true),
            mod_("devtools", "Anti chế độ nhà phát triển (F12 / debugger / dump)", true, false),
            mod_("sig", "Chữ ký request HMAC (anti-fake)", true, false),
            mod_("autoban", "Auto-ban máy ảo / proxy / datacenter", st.flags.auto_ban, false),
            mod_("smartban", "SMART_BAN heuristic (chỉ ban máy ảo/proxy)", st.flags.smart_ban, false),
            mod_("dumper", "DUMPER_GUARD (dump → ban key + thiết bị)", st.flags.dump_guard, false),
            mod_("harddc", "HARD_DC_BAN IP datacenter gọi API", st.flags.hard_dc_ban, false)
        ]
    })
}

const GEO_TTL_MS: u64 = 6 * 3600 * 1000;

/// checkProxyIp: ipapi.is → ipwho.is → ip-api.com; fail-open on error.
pub async fn check_proxy_ip(ip: &str) -> Option<Value> {
    if ip.is_empty() || config::is_loopback_ip(ip) {
        return Some(json!({"ok": true, "risk": "low", "dc": false, "vpn": false, "mobile": false, "carrier": "", "org": "", "country": ""}));
    }
    {
        let st = ST.lock().unwrap();
        if let Some(h) = st.geo_cache.get(ip) {
            if h.get("exp").and_then(|v| v.as_u64()).unwrap_or(0) > crate::crypto::now_ms() {
                return Some(h.get("data").cloned().unwrap_or_else(|| json!({"ok":true,"risk":"low"})));
            }
        }
    }
    let out = check_proxy_remote(ip).await.unwrap_or_else(|| json!({"ok": true, "risk": "low", "dc": false, "vpn": false, "mobile": false, "carrier": "", "org": "", "country": ""}));
    let mut st = ST.lock().unwrap();
    st.geo_cache.insert(ip.to_string(), json!({"data": out.clone(), "exp": crate::crypto::now_ms() + GEO_TTL_MS}));
    Some(out)
}

async fn get_json(url: &str) -> Option<Value> {
    let r = crate::kv::HTTP.get(url).send().await.ok()?;
    if !r.status().is_success() { return None; }
    r.json::<Value>().await.ok()
}

async fn check_proxy_remote(ip: &str) -> Option<Value> {
    // 1) ipapi.is
    if let Some(j) = get_json(&format!("https://api.ipapi.is/?q={}", ip)).await {
        let dc = j.get("is_datacenter").and_then(|v| v.as_bool()).unwrap_or(false);
        let vpn = j.get("is_vpn").and_then(|v| v.as_bool()).unwrap_or(false)
            || j.get("is_proxy").and_then(|v| v.as_bool()).unwrap_or(false)
            || j.get("is_tor").and_then(|v| v.as_bool()).unwrap_or(false);
        let org = j.pointer("/asn/org").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let country = j.pointer("/location/country").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let mobile = j.get("mobile").and_then(|v| v.as_bool()).unwrap_or(false);
        let risk = if vpn || dc { "high" } else { "low" };
        return Some(json!({"ok": true, "risk": risk, "dc": dc, "vpn": vpn, "mobile": mobile, "carrier": "", "org": org, "country": country}));
    }
    // 2) ipwho.is
    if let Some(j) = get_json(&format!("https://ipwho.is/{}?fields=success,type,country,connection,security", ip)).await {
        if j.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
            let sec = j.get("security");
            let vpn = sec.and_then(|v| v.get("vpn")).and_then(|v| v.as_bool()).unwrap_or(false)
                || sec.and_then(|v| v.get("proxy")).and_then(|v| v.as_bool()).unwrap_or(false)
                || sec.and_then(|v| v.get("tor")).and_then(|v| v.as_bool()).unwrap_or(false);
            let mobile = j.get("type").and_then(|v| v.as_str()) == Some("mobile");
            let org = j.pointer("/connection/org").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let country = j.get("country").and_then(|v| v.as_str()).unwrap_or("").to_string();
            return Some(json!({"ok": true, "risk": if vpn {"high"} else {"low"}, "dc": false, "vpn": vpn, "mobile": mobile, "carrier": "", "org": org, "country": country}));
        }
    }
    // 3) ip-api.com
    if let Some(j) = get_json(&format!("http://ip-api.com/json/{}?fields=status,country,org,isp,proxy,hosting,mobile", ip)).await {
        if j.get("status").and_then(|v| v.as_str()) == Some("success") {
            let proxy = j.get("proxy").and_then(|v| v.as_bool()).unwrap_or(false);
            let hosting = j.get("hosting").and_then(|v| v.as_bool()).unwrap_or(false);
            let mobile = j.get("mobile").and_then(|v| v.as_bool()).unwrap_or(false);
            let org = j.get("org").and_then(|v| v.as_str()).or_else(|| j.get("isp").and_then(|v| v.as_str())).unwrap_or("").to_string();
            let country = j.get("country").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let org_low = org.to_lowercase();
            let kw_hit = DC_KW.iter().any(|k| org_low.contains(k.as_str()));
            return Some(json!({"ok": true, "risk": if proxy||hosting||kw_hit {"high"} else {"low"}, "dc": hosting||kw_hit, "vpn": proxy, "mobile": mobile, "carrier": "", "org": org, "country": country}));
        }
    }
    None
}

/// verifyReqSig equivalent: headers x-ts/x-nonce/x-sign; body hash; x-session.
pub fn verify_req_sig(headers: &http::HeaderMap, raw_body: &[u8]) -> bool {
    if !config::CFG.lock().unwrap().shield_enabled { return true; }
    let ts = headers.get("x-ts").and_then(|v| v.to_str().ok()).unwrap_or("");
    let nonce = headers.get("x-nonce").and_then(|v| v.to_str().ok()).unwrap_or("");
    let sign = headers.get("x-sign").and_then(|v| v.to_str().ok()).unwrap_or("");
    if ts.is_empty() || nonce.is_empty() || sign.is_empty() { return false; }
    let ts_num: i64 = ts.parse().unwrap_or(0);
    let now = (crate::crypto::now_ms() / 1000) as i64;
    if (now - ts_num).abs() > 15 { return false; }
    let nonce_key = format!("{}:{}", ts, nonce);
    {
        let mut st = ST.lock().unwrap();
        if st.used_nonces.contains_key(&nonce_key) { return false; }
        st.used_nonces.insert(nonce_key, crate::crypto::now_ms() + 60_000);
    }
    let sess = headers.get("x-session").and_then(|v| v.to_str().ok()).unwrap_or("");
    let expected = crate::crypto::sign_request(&config::secret(), ts, nonce, raw_body, sess);
    expected == sign
}
