//! HTTP dispatcher + all route handlers (server.js routes + middleware, ported 1:1).
use crate::admin_pages;
use crate::assets;
use crate::bank;
use crate::config::{self, ADMIN_PATH};
use crate::crypto;
use crate::fire;
use crate::kv;
use crate::shield;
use crate::state::{self, ST};
use http::header::{HeaderName, HeaderValue, CONTENT_TYPE, SET_COOKIE};
use http::{Response, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use vercel_runtime::{Error, Request, ResponseBody};

pub async fn dispatch(req: Request) -> Result<Response<ResponseBody>, Error> {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_string();
    let headers = req.headers().clone();
    let raw = req.collect().await?.to_bytes().to_vec();
    let origin = headers.get("origin").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();

    // H1: method allowlist (index.js hookHeadersMethods)
    if method != http::Method::GET && method != http::Method::POST && method != http::Method::HEAD && method != http::Method::OPTIONS {
        return Ok(finish(seal_v3(405, "method_not_allowed", ""), &origin));
    }

    // CORS preflight
    if method == http::Method::OPTIONS {
        let mut b = Response::builder().status(204);
        b = apply_cors(b, &origin);
        add_security_headers(&mut b);
        return Ok(b.body(ResponseBody::from(())).unwrap());
    }

    // body parse
    let ctype = headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let mut body: Value = if raw.is_empty() { json!({}) }
        else if ctype.contains("json") { serde_json::from_slice(&raw).unwrap_or(json!({})) }
        else {
            let mut m = Map::new();
            for (k, v) in form_urlencoded::parse(&raw) { m.insert(k.into(), Value::String(v.into_owned())); }
            Value::Object(m)
        };
    if !body.is_object() { body = json!({}); }

    let query: Map<String, Value> = uri.query().map(|q| {
        let mut m = Map::new();
        for (k, v) in form_urlencoded::parse(q.as_bytes()) { m.insert(k.into(), Value::String(v.into_owned())); }
        m
    }).unwrap_or_default();

    let ip = shield::client_ip(&headers);

    // ensure KV state loaded once (async)
    if !ST.lock().unwrap().kv_loaded {
        kv::load_state().await;
        bank::seed_if_empty();
        ST.lock().unwrap().kv_loaded = true;
    }

    let ap = config::api_prefix(&config::secret());
    let mut route_path = path.clone();
    const LEGACY: &[&str] = &["/verify", "/attest", "/process", "/fire", "/code", "/heartbeat", "/lock-report", "/lock-status", "/ping", "/ansfile/decode"];
    let mut legacy = false;
    if method == http::Method::POST && !path.starts_with(&ap) && LEGACY.contains(&path.as_str()) {
        route_path = format!("{}{}", ap, path);
        legacy = true;
    }
    let under_ap = route_path.starts_with(&ap);
    let remainder = route_path.strip_prefix(&ap).map(|s| s.to_string()).unwrap_or_default();
    let under_admin = path.starts_with(ADMIN_PATH);

    // H2 admin throttle (>20 POST admin/minute)
    if method == http::Method::POST && under_admin && !shield::admin_throttle(&ip) {
        return Ok(finish(seal_v3(429, "admin_throttle", "Quá nhiều yêu cầu đăng nhập."), &origin));
    }

    // shield: snoop + UA + network (non-admin, non-legacy)
    if shield::enabled() && !under_admin && !legacy {
        let bypass = shield::bypass(&headers, &ip);
        if !bypass {
            if shield::is_snoop(&path) {
                return Ok(finish(seal_v2(404, "source_snoop"), &origin));
            }
            let ua = headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("");
            let prof = shield::ua_profile(ua);
            if let Some(reason) = prof.get("block").and_then(|v| v.as_str()) {
                return Ok(finish(seal_v2(403, reason), &origin));
            }
        }
    }

    // honeypot -> seal 404
    if shield::honeypot(&path) {
        return Ok(finish(seal_v2(404, "not_found"), &origin));
    }

    // request signature for POST under AP (mobile soft-pass)
    if method == http::Method::POST && under_ap && !legacy {
        if !shield::verify_req_sig(&headers, &raw) {
            let ua = headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("");
            let soft = shield::is_ios_ua(ua) || shield::is_mobile_ua(ua);
            if !soft {
                ST.lock().unwrap().fake_req += 1;
                if ST.lock().unwrap().flags.auto_ban && !config::is_loopback_ip(&ip)
                    && state::rate_allowed(&format!("fakereq:{}", ip), 5, 60_000) {
                    state::add_ban(&ip, "", "fake-req spam (>5 bad sigs/min)", "", "auto");
                }
                return Ok(finish(json_resp(403, json!({"success": false, "message": "Chữ ký request không hợp lệ (anti-fake)"})), &origin));
            }
        }
    }

    let resp = route(method.as_str(), &remainder, &path, &headers, &raw, &body, &query, &ip, legacy, under_admin).await;
    Ok(finish(resp, &origin))
}

fn finish(resp: Resp, origin: &str) -> Response<ResponseBody> {
    let (status, body_val, extra) = resp;
    let mut b = Response::builder().status(status);
    if let Some(ct) = extra.0 { b = b.header(CONTENT_TYPE, ct); }
    for (k, v) in extra.1 { b = b.header(k, v); }
    let b = apply_cors(b, origin);
    let mut r = b;
    add_security_headers(&mut r);
    r.body(ResponseBody::from(body_val)).unwrap()
}

type Resp = (StatusCode, String, (Option<&'static str>, Vec<(HeaderName, HeaderValue)>));

fn json_resp(status: u16, v: Value) -> Resp {
    (StatusCode::from_u16(status).unwrap(),
     serde_json::to_string(&v).unwrap_or_else(|_| "{}".into()),
     (Some("application/json; charset=utf-8"), vec![]))
}
fn seal_v2(status: u16, code: &str) -> Resp {
    (StatusCode::from_u16(status).unwrap(),
     serde_json::to_string(&crypto::shield_v2_block(code)).unwrap_or_default(),
     (Some("application/json; charset=utf-8"), vec![(HeaderName::from_static("x-shield"), HeaderValue::from_static("aes256gcm"))]))
}
fn seal_v3(status: u16, code: &str, message: &str) -> Resp {
    let payload = json!({"shield": 1, "v": "a256gcm3", "ts": crypto::now_ms(), "data": crypto::shield_v3_seal(code, message)});
    (StatusCode::from_u16(status).unwrap(),
     serde_json::to_string(&payload).unwrap_or_default(),
     (Some("application/json; charset=utf-8"), vec![(HeaderName::from_static("x-shield"), HeaderValue::from_static("aes256gcm3"))]))
}

async fn route(method: &str, remainder: &str, orig_path: &str, headers: &http::HeaderMap, _raw: &[u8],
               body: &Value, query: &Map<String, Value>, ip: &str, _legacy: bool, under_admin: bool) -> Resp {
    // -------- public AP routes --------
    if method == "GET" && remainder.is_empty() && !under_admin {
        return json_resp(200, json!({"ok": true, "t": crypto::now_ms()}));
    }
    if remainder == "/bootstrap.js" && method == "GET" {
        let origin = origin_base(headers);
        let src = assets::render_connector(&origin, &config::secret());
        let payload = crypto::bootstrap_encrypt(src.as_bytes(), &config::CFG.lock().unwrap().bootstrap_key);
        return json_resp(200, json!({"ok": true, "payload": payload, "ts": crypto::now_ms()}));
    }
    if remainder == "/kv-payload.js" && method == "GET" {
        let patched = assets::patch_connector(&assets::CONNECTOR_SRC);
        let b64 = crypto::b64(patched.as_bytes());
        return (StatusCode::OK, assets::build_kv_payload(&b64), (Some("text/javascript; charset=utf-8"), vec![]));
    }
    if remainder == "/loader.user.js" && method == "GET" {
        return (StatusCode::OK, assets::build_loader(&origin_base(headers)), (Some("text/javascript; charset=utf-8"), vec![]));
    }
    if remainder == "/ping" && method == "GET" {
        return json_resp(200, json!({"ok": true, "ts": crypto::now_ms(), "announce": state::announce_payload()}));
    }
    if remainder == "/code" && method == "POST" { return h_code(body, headers).await; }
    if remainder == "/olm-check" && method == "POST" {
        let olm = body.get("olm_user").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if let Some(b) = state::check_olm_ban(&olm) {
            let perm = b.get("permanent").and_then(|v| v.as_bool()).unwrap_or(false);
            let remain = b.get("remain").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let tail = if perm { " (VĨNH VIỄN)".to_string() } else { format!(" — còn: {}", remain) };
            let msg = format!("TÀI KHOẢN OLM ĐÃ BỊ CẤM{}", tail);
            return json_resp(200, json!({"banned": true, "permanent": perm, "reason": b.get("reason").cloned().unwrap_or(Value::Null), "remain": remain, "message": msg}));
        }
        return json_resp(200, json!({"banned": false}));
    }
    if remainder == "/verify" && method == "POST" { return h_verify(body, ip, headers).await; }
    if remainder == "/attest" && method == "POST" { return h_attest(body, ip, headers).await; }
    if remainder == "/process" && method == "POST" { return h_process(body, ip, headers).await; }
    if remainder == "/ansfile/decode" && method == "POST" { return h_ansfile(body).await; }
    if remainder == "/fire" && method == "POST" { return h_fire(body, ip, headers).await; }
    if remainder == "/answers/lookup" && method == "POST" { return h_lookup(body, ip).await; }
    if remainder == "/heartbeat" && method == "POST" { return h_heartbeat(body, headers).await; }
    if remainder == "/lock-report" && method == "POST" {
        state::admin_log("lock-report", json!({"hwid": body.get("hwid"), "ip": ip, "reason": body.get("reason"), "olm_user": body.get("olm_user")}));
        return json_resp(200, json!({"ok": true}));
    }
    if remainder == "/lock-status" && method == "POST" {
        return json_resp(200, json!({"locked": false, "reason": "", "announce": state::announce_payload()}));
    }

    // -------- admin routes --------
    if under_admin { return admin_route(method, orig_path, headers, body, query, ip).await; }

    if shield::enabled() { seal_v2(404, "not_found") }
    else { json_resp(404, json!({"success": false, "error": "Not found", "message": "Endpoint không tồn tại."})) }
}

fn origin_base(headers: &http::HeaderMap) -> String {
    let host = headers.get("host").and_then(|v| v.to_str().ok()).unwrap_or("localhost:3000");
    let proto = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()).unwrap_or("http");
    format!("{}://{}", proto.split(',').next().unwrap_or("http"), host)
}

fn ua_of(headers: &http::HeaderMap) -> String {
    headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

fn ensure_arr<'a>(v: &'a mut Value, key: &str) -> &'a mut Vec<Value> {
    if !v.get(key).map(|x| x.is_array()).unwrap_or(false) {
        v[key] = json!([]);
    }
    v.as_object_mut().and_then(|o| o.get_mut(key))
        .and_then(|x| x.as_array_mut()).expect("array field")
}

// ================= public handlers =================
fn record_device(body: &Value, ip: &str, ua: &str, name: &str) {
    let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("");
    if hwid.is_empty() { return; }
    let mut st = ST.lock().unwrap();
    let dev = st.devices.entry(hwid.to_string()).or_insert_with(|| json!({}));
    dev["name"] = json!(name);
    let ips = ensure_arr(dev, "ips");
    if !ips.iter().any(|x| x.as_str() == Some(ip)) { ips.push(json!(ip)); }
    dev["ua"] = json!(ua);
    dev["lastSeen"] = json!(crypto::now_ms());
    drop(st);
    state::track_device(hwid, json!({"device": name, "ip": ip, "lastSeen": crypto::now_ms()}));
    kv::report_device(json!({"hwid": hwid, "ip": ip, "ua": ua}));
}

async fn h_verify(body: &Value, ip: &str, headers: &http::HeaderMap) -> Resp {
    let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let ua = ua_of(headers);
    if !config::valid_key(&key) { return json_resp(400, json!({"success": false, "reason": "invalid_key", "message": "Key không hợp lệ."})); }
    if !config::valid_hwid(&hwid) { return json_resp(400, json!({"success": false, "reason": "invalid_hwid", "message": "HWID không hợp lệ."})); }
    {
        let st = ST.lock().unwrap();
        if st.banned_keys.contains(&key.to_uppercase()) {
            return json_resp(401, json!({"success": false, "revoked": true, "reason": "key_revoked", "message": "Key đã bị thu hồi."}));
        }
    }
    if state::get_ban_record(&ip, &hwid).is_some() {
        return json_resp(403, json!({"success": false, "blocked": true, "revoked": true, "permanent": true, "message": "Thiết bị/IP đang bị khoá."}));
    }
    let fp = body.get("fp").cloned().unwrap_or(json!({}));
    let device = body.get("device").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let valid = fire::validate_device(&fp, &device, &ua);
    if !valid.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        return json_resp(403, valid);
    }
    let olm_user = body.get("olm_user").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let kvres = kv::proxy_verify(&key, &hwid, &olm_user, json!({"route": "verify", "ip": ip, "ua": ua})).await;
    if kv::kv_expired(Some(&kvres)) {
        return json_resp(401, json!({"success": false, "expired": true, "revoked": true, "reason": "key_expired", "message": "Key đã hết hạn."}));
    }
    if kvres.get("infraError").and_then(|v| v.as_bool()).unwrap_or(false) {
        return json_resp(200, kvres);
    }
    if !kvres.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
        return json_resp(401, json!({"success": false, "valid": false, "message": kvres.get("message").cloned().unwrap_or(Value::Null)}));
    }
    let device_name = device;
    let (mv, cv) = { let c = config::CFG.lock().unwrap(); (c.payload_version, c.connector_version) };
    record_device(body, ip, &ua, &device_name);
    json_resp(200, json!({
        "success": true, "valid": true, "type": kvres.get("type").cloned().unwrap_or(Value::Null),
        "expires_at": kvres.get("expires_at").cloned().unwrap_or(Value::Null),
        "device": device_name, "fpHash": valid.get("fpHash").cloned().unwrap_or(Value::Null),
        "moduleVersion": mv, "connectorVersion": cv,
        "announce": state::announce_payload()
    }))
}

async fn h_attest(body: &Value, ip: &str, headers: &http::HeaderMap) -> Resp {
    let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let ua = ua_of(headers);
    if !config::valid_key(&key) || !config::valid_hwid(&hwid) {
        return json_resp(400, json!({"success": false, "message": "Thiếu key/hwid hợp lệ."}));
    }
    let fp = body.get("fp").cloned().unwrap_or(json!({}));
    let device = body.get("device").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let valid = fire::validate_device(&fp, &device, &ua);
    if !valid.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) { return json_resp(403, valid); }
    let olm_user = body.get("olm_user").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let kvres = kv::proxy_verify(&key, &hwid, &olm_user, json!({"route": "attest", "ip": ip, "ua": ua})).await;
    if kv::kv_expired(Some(&kvres)) {
        return json_resp(401, json!({"success": false, "expired": true, "reason": "key_expired"}));
    }
    let premium = kvres.get("success").and_then(|v| v.as_bool()).unwrap_or(false)
        && is_premium_type(kvres.get("type").and_then(|v| v.as_str()).unwrap_or(""));
    let exp = crypto::now_ms() + config::SESSION_TTL_MS;
    let fph = valid.get("fpHash").cloned().unwrap_or(Value::Null);
    let device_name = device;
    let (mv, cv) = { let c = config::CFG.lock().unwrap(); (c.payload_version, c.connector_version) };
    let token = crypto::sign_session(&json!({"k": key, "h": hwid, "ip": ip, "fp": fp, "seq": 1, "ua": fph, "exp": exp}), &config::secret());
    record_device(body, ip, &ua, &device_name);
    let mut resp = json!({
        "success": true, "session": token.clone(), "sessionToken": token.clone(),
        "expiresIn": 300,
        "k": key, "h": hwid, "ip": ip, "fp": fp, "fpHash": fph,
        "device": device_name, "deviceName": device_name,
        "message": "Thiết bị & mạng hợp lệ — phiên đã cấp",
        "moduleVersion": mv, "connectorVersion": cv,
        "announce": state::announce_payload()
    });
    let block10 = ST.lock().unwrap().flags.block_module10;
    if premium && !block10 {
        resp["module"] = assets::build_module_payload(&token, &key, &hwid);
    }
    resp["connector"] = assets::build_connector_payload(&token);
    json_resp(200, resp)
}

fn is_premium_type(t: &str) -> bool {
    matches!(t.to_uppercase().as_str(), "PREMIUM" | "VIP" | "UNLIMITED")
}

async fn h_process(body: &Value, ip: &str, headers: &http::HeaderMap) -> Resp {
    let ua = ua_of(headers);
    let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if key.is_empty() { return json_resp(401, json!({"success": false, "message": "Missing key"})); }
    let questions = body.get("questions").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if questions.is_empty() { return json_resp(400, json!({"success": false, "message": "No questions"})); }
    if questions.len() > 300 { return json_resp(413, json!({"success": false, "message": "Quá nhiều câu hỏi (tối đa 300)"})); }
    let kvres = kv::proxy_verify(&key, &hwid, "", json!({"route": "process", "ip": ip, "ua": ua})).await;
    if !kvres.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
        return json_resp(401, json!({"success": false, "message": kvres.get("message").cloned().unwrap_or(json!("Invalid key"))}));
    }
    if kv::kv_expired(Some(&kvres)) {
        return json_resp(401, json!({"success": false, "expired": true, "reason": "key_expired"}));
    }
    let processed: Vec<Value> = questions.iter().enumerate().map(|(i, item)| {
        let raw = item.get("content").or_else(|| item.get("json_content")).and_then(|v| v.as_str()).unwrap_or("");
        let dec = if raw.is_empty() { None } else { crypto::decrypt_olm(raw) };
        let answers = match &dec { Some(d) => fire::extract_answers(d), None => fire::extract_answers(raw) };
        json!({
            "index": i + 1,
            "id": item.get("id").and_then(|v| v.as_str()).map(|s| config::safe_str(s, 80)),
            "title": item.get("title").and_then(|v| v.as_str()).map(|s| config::safe_str(s, 200)).unwrap_or_else(|| format!("Câu {}", i + 1)),
            "stem": item.get("stem").and_then(|v| v.as_str()).unwrap_or(""),
            "answers": answers
        })
    }).collect();
    let meta = body.get("meta").cloned().unwrap_or(json!({}));
    let upsert_body = json!({
        "subject": meta.get("subject_name").cloned().unwrap_or(Value::Null),
        "cate": meta.get("id_cate").cloned().unwrap_or(Value::Null),
        "courseware": meta.get("id_courseware").or_else(|| meta.get("id_cate")).cloned().unwrap_or(Value::Null),
        "exercise_title": meta.get("exercise_title").cloned().unwrap_or(Value::Null),
        "olm_user": body.get("olm_user").cloned().unwrap_or(Value::Null),
        "source": "olm",
        "items": processed
    });
    let entry_key = bank::upsert(upsert_body);
    let token = headers.get("x-session").and_then(|v| v.to_str().ok()).unwrap_or("");
    let encrypted = crypto::encrypt_answers(&json!(processed), token, &config::secret());
    state::admin_log("process", json!({"key": config::mask_key(&key), "hwid": hwid,
        "ip": ip, "questions": processed.len(), "type": kvres.get("type").cloned().unwrap_or(Value::Null)}));
    kv::report_device(json!({"key": key, "hwid": hwid, "route": "process", "ip": ip}));
    json_resp(200, json!({"success": true, "encrypted": true, "count": processed.len(),
        "payload": encrypted, "bank_key": entry_key}))
}

async fn h_ansfile(body: &Value) -> Resp {
    let payload = body.get("payload").or_else(|| body.get("data")).cloned().unwrap_or(Value::Null);
    let mut items: Vec<Value> = Vec::new();
    if let Some(b64) = payload.as_str() {
        if let Some(dec) = crypto::decrypt_olm(b64) {
            items = fire::extract_answers(&dec);
        } else if let Ok(txt) = String::from_utf8(crypto::b64_decode(b64)) {
            items = fire::extract_answers(&txt);
        }
    }
    if items.is_empty() {
        if let Some(html) = body.get("html").and_then(|v| v.as_str()) {
            items = fire::extract_answers(html);
        }
    }
    json_resp(200, json!({"ok": true, "count": items.len(), "items": items, "source": "ansfile"}))
}

async fn h_fire(body: &Value, ip: &str, headers: &http::HeaderMap) -> Resp {
    let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if key.is_empty() { return json_resp(401, json!({"success": false, "message": "Missing key"})); }
    let ua = ua_of(headers);
    // fireRateOk: 100 lần/giờ; thiết bị di động thật được soft-pass
    {
        let mut st = ST.lock().unwrap();
        let now = crypto::now_ms();
        let bucket = st.fire_usage.entry(key.clone()).or_insert_with(Vec::new);
        bucket.retain(|t| now - t < 3600_000);
        if bucket.len() >= 100 && !shield::real_mobile(&ua, "", "") {
            st.fire_attack += 1;
            return json_resp(429, json!({"success": false, "message": "Quá nhiều lần nộp bài (tối đa 100 lần/giờ)"}));
        }
        bucket.push(now);
    }
    let session = body.get("session");
    if !session.map(|s| s.is_object()).unwrap_or(false) {
        return json_resp(400, json!({"success": false, "message": "Session dữ liệu không hợp lệ"}));
    }
    let session = session.unwrap();
    let mut raw = session.get("raw_questions").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let answers_bank: Vec<Value> = session.get("answers").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if raw.is_empty() && answers_bank.is_empty() {
        return json_resp(400, json!({"success": false, "message": "raw_questions rỗng!"}));
    }
    if raw.len() > 300 {
        return json_resp(413, json!({"success": false, "message": "Quá nhiều câu hỏi (tối đa 300)"}));
    }
    if !session.get("meta").map(|m| m.is_object()).unwrap_or(false) {
        return json_resp(400, json!({"success": false, "message": "Thiếu meta (id_user / id_cate)"}));
    }
    if raw.is_empty() && !answers_bank.is_empty() {
        raw = answers_bank.iter().enumerate().map(|(i, a)| json!({
            "id": Value::Null, "_id": Value::Null, "index": i + 1,
            "answers": a.get("answers").cloned().unwrap_or(json!([])),
            "stem": a.get("stem").cloned().unwrap_or(Value::Null)
        })).collect();
    }
    let kvres = kv::proxy_verify(&key, &hwid, "", json!({"fresh": true, "route": "fire", "ip": ip, "ua": ua})).await;
    if !kvres.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
        return json_resp(401, json!({"success": false, "blocked": true, "revoked": true,
            "message": kvres.get("message").cloned().unwrap_or(json!("Key không hợp lệ hoặc đã bị thu hồi."))}));
    }
    if kv::kv_expired(Some(&kvres)) {
        return json_resp(401, json!({"success": false, "expired": true, "reason": "key_expired", "message": "Key đã hết hạn."}));
    }
    let ktype = kvres.get("type").and_then(|v| v.as_str()).unwrap_or("").to_uppercase();
    if !matches!(ktype.as_str(), "PREMIUM" | "VIP" | "UNLIMITED") {
        return json_resp(403, json!({"success": false, "message": "Chức năng này yêu cầu key PREMIUM/VIP!"}));
    }
    let meta = session.get("meta").and_then(|m| m.as_object());
    let meta_ok = meta.and_then(|m| m.get("id_user")).and_then(|v| v.as_str()).is_some()
        && meta.and_then(|m| m.get("id_cate")).and_then(|v| v.as_str()).is_some();
    if !meta_ok { return json_resp(400, json!({"success": false, "message": "Thiếu meta (id_user / id_cate)"})); }
    let mode_raw = body.get("mode").and_then(|v| v.as_str()).unwrap_or("practice");
    let mode = if config::valid_mode(mode_raw) { mode_raw } else { "practice" };
    let safe_time = config::valid_time_str(body.get("time_str").and_then(|v| v.as_str()).unwrap_or(""));
    let safe_grade = config::valid_grade(body.get("grade").and_then(|v| v.as_str()).unwrap_or(""));
    let target: f64 = body.get("target_score").and_then(|v| v.as_f64()).unwrap_or(10.0).clamp(7.0, 10.0);
    let mut sess = session.clone();
    sess["raw_questions"] = json!(raw);
    let (params_str, summary) = fire::build_fire_payload(&sess, mode, &safe_time, &safe_grade, target);
    state::admin_log("fire", json!({"key": config::mask_key(&key), "hwid": hwid,
        "device": state::device_name_of(&hwid), "ip": ip, "mode": mode, "target_score": target, "type": ktype}));
    state::track_device(&hwid, json!({"mode": mode, "ip": ip, "lastSeen": crypto::now_ms()}));
    kv::report_device(json!({"key": key, "hwid": hwid, "route": "fire", "ip": ip}));
    json_resp(200, json!({"success": true, "params_str": params_str,
        "endpoint": "/course/teacher-static", "summary": summary, "summary_mode": mode,
        "announce": state::announce_payload()}))
}

async fn h_lookup(body: &Value, _ip: &str) -> Resp {
    let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let olm = body.get("olm_user").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let kvres = kv::proxy_verify(&key, &hwid, &olm, json!({"route": "lookup"})).await;
    if !kvres.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
        return json_resp(401, json!({"success": false, "valid": false, "message": "Key không hợp lệ."}));
    }
    json_resp(200, bank::lookup(body))
}

async fn h_heartbeat(body: &Value, headers: &http::HeaderMap) -> Resp {
    let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let cv = body.get("cv").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let premium = body.get("premium").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut resp = json!({"ok": true, "ts": crypto::now_ms(), "announce": state::announce_payload()});
    let (block10, ver) = { let st = ST.lock().unwrap(); (st.flags.block_module10, config::CFG.lock().unwrap().payload_version) };
    if premium && cv < ver && !block10 {
        let token = headers.get("x-session").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        if !token.is_empty() {
            resp["module"] = assets::build_module_payload(&token, &key, &hwid);
        }
    }
    json_resp(200, resp)
}

async fn h_code(body: &Value, headers: &http::HeaderMap) -> Resp {
    let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if key.is_empty() { return json_resp(401, json!({"success": false, "message": "Missing key"})); }
    let kvres = kv::proxy_verify(&key, &hwid, "", json!({"route": "code"})).await;
    if !kvres.get("success").and_then(|v| v.as_bool()).unwrap_or(false) {
        return json_resp(401, json!({"success": false, "message": kvres.get("message").cloned().unwrap_or(json!("Invalid key"))}));
    }
    if kv::kv_expired(Some(&kvres)) {
        return json_resp(401, json!({"success": false, "expired": true, "reason": "key_expired"}));
    }
    let token = headers.get("x-session").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let cv = config::CFG.lock().unwrap().connector_version;
    state::admin_log("code", json!({"key": config::mask_key(&key), "hwid": hwid, "connectorVersion": cv}));
    json_resp(200, json!({"success": true, "encrypted": true, "connectorVersion": cv,
        "connector": assets::build_connector_payload(&token)}))
}

// ================= admin =================
fn admin_cookies(headers: &http::HeaderMap) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Some(c) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
        for pair in c.split(';') {
            let mut it = pair.splitn(2, '=');
            if let (Some(k), Some(v)) = (it.next(), it.next()) { m.insert(k.trim().to_string(), v.trim().to_string()); }
        }
    }
    m
}

fn require_admin(headers: &http::HeaderMap) -> bool {
    let cookies = admin_cookies(headers);
    let Some(tok) = cookies.get("god_admin") else { return false; };
    let Some(p) = crypto::verify_session(tok, &config::secret()) else { return false; };
    p.get("admin").and_then(|v| v.as_u64()).unwrap_or(0) == 1
}

async fn admin_route(method: &str, orig_path: &str, headers: &http::HeaderMap, body: &Value, query: &Map<String, Value>, ip: &str) -> Resp {
    let p = orig_path.strip_prefix(ADMIN_PATH).unwrap_or(orig_path);
    let p = p.trim_start_matches('/');

    match (method, p) {
        ("GET", "") => return html(200, admin_pages::login("")),
        ("POST", "login") => return admin_login(body, ip).await,
        ("GET", "logout") => {
            let cookies = admin_cookies(headers);
            if let Some(tok) = cookies.get("god_admin") { ST.lock().unwrap().admin_sessions.remove(tok); }
            return redirect(ADMIN_PATH, vec![(SET_COOKIE, "god_admin=; Path=/login/admin; HttpOnly; Max-Age=0; SameSite=Strict".parse().unwrap())]);
        }
        ("GET", "shield-status.json") => return json_resp(200, shield::shield_status()),
        ("POST", "console-report") => {
            state::admin_log("console-guard", json!({"ip": ip, "n": body.get("n"), "devtools": body.get("devtools"), "ua": body.get("ua"), "at": body.get("at")}));
            return (StatusCode::NO_CONTENT, String::new(), (None, vec![]));
        }
        _ => {}
    }

    if !require_admin(headers) {
        if method == "GET" { return redirect(ADMIN_PATH, vec![]); }
        return json_resp(401, json!({"success": false, "message": "Chưa đăng nhập admin."}));
    }

    match (method, p) {
        ("GET", "dashboard") => {
            let msg = query.get("msg").and_then(|v| v.as_str()).unwrap_or("");
            return html(200, admin_pages::dashboard(msg));
        }
        ("GET", "devices") => return html(200, admin_pages::devices_page()),
        ("GET", "api/devices") => return admin_devices_api(),
        ("GET", "answers") => {
            let msg = query.get("msg").and_then(|v| v.as_str()).unwrap_or("");
            let q = query.get("q").and_then(|v| v.as_str()).unwrap_or("");
            let sub = query.get("subject").and_then(|v| v.as_str()).unwrap_or("");
            return html(200, admin_pages::answers_page(msg, q, sub));
        }
        ("GET", "answers.json") => {
            let list: Vec<Value> = ST.lock().unwrap().answer_bank.values().cloned().collect();
            return json_resp(200, json!({"list": list}));
        }
        ("GET", "answers/export.json") => {
            let payload = bank::export_payload();
            return (StatusCode::OK, serde_json::to_string_pretty(&payload).unwrap_or_default(),
                    (Some("application/json; charset=utf-8"), vec![(HeaderName::from_static("content-disposition"),
                     "attachment; filename=\"kho-dap-an.json\"".parse().unwrap())]));
        }
        ("GET", "answers/export.txt") => {
            let payload = bank::export_payload();
            let txt = bank::answers_to_text(&payload);
            return (StatusCode::OK, txt, (Some("text/plain; charset=utf-8"), vec![]));
        }
        ("GET", "answers/item-export") => {
            let key = query.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let list: Vec<Value> = ST.lock().unwrap().answer_bank.values().cloned().collect();
            let Some(entry) = list.iter().find(|e| e.get("key").and_then(|v| v.as_str()) == Some(key.as_str())).cloned() else {
                return (StatusCode::NOT_FOUND, "Khong tim thay mon".into(), (None, vec![]));
            };
            let payload = bank::export_payload();
            let subj = payload.get("subjects").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|s| s.get("key").and_then(|v| v.as_str()) == Some(key.as_str()))).cloned().unwrap_or_else(|| json!({}));
            let txt = bank::answers_to_text(&json!({"total_subjects":1,"total_exercises":subj.get("exercises").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),"total_questions":subj.get("count").and_then(|v| v.as_u64()).unwrap_or(0),"subjects":[subj]}));
            let _ = entry;
            return (StatusCode::OK, txt, (Some("text/plain; charset=utf-8"), vec![]));
        }
        ("POST", "answers/delete") => {
            let k = body.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let mut st = ST.lock().unwrap();
            if st.answer_bank.remove(k).is_some() { drop(st); kv::save_state(); state::admin_log("bank-delete", json!({"key": k})); }
            return redirect(&format!("{}/answers?msg={}", ADMIN_PATH, urlq("Đã xoá kho môn.")), vec![]);
        }
        ("POST", "answers/exercise-delete") => {
            let k = body.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let ex = body.get("exKey").and_then(|v| v.as_str()).unwrap_or("");
            let mut st = ST.lock().unwrap();
            if let Some(e) = st.answer_bank.get_mut(k) {
                if let Some(arr) = e.get_mut("exercises").and_then(|v| v.as_array_mut()) {
                    arr.retain(|x| x.get("key").and_then(|v| v.as_str()) != Some(ex));
                }
            }
            drop(st); kv::save_state();
            return redirect(&format!("{}/answers?msg={}", ADMIN_PATH, urlq("Đã xoá bài tập.")), vec![]);
        }
        ("POST", "answers/clear-all") => {
            ST.lock().unwrap().answer_bank.clear();
            kv::save_state();
            return redirect(&format!("{}/answers?msg={}", ADMIN_PATH, urlq("Đã xoá toàn bộ kho đáp án.")), vec![]);
        }
        ("GET", "locked") => return html(200, admin_pages::locked_page()),
        ("GET", "api/locked") => {
            let st = ST.lock().unwrap();
            let list: Vec<Value> = st.locked.values().cloned().collect();
            let active = list.iter().filter(|v| v.get("status").and_then(|v| v.as_str()) == Some("locked")).count();
            return json_resp(200, json!({"locked": list, "count": st.locked.len(), "lockedActive": active}));
        }
        ("POST", "api/locked/unlock") => {
            let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("");
            let mut st = ST.lock().unwrap();
            if let Some(rec) = st.locked.get_mut(hwid) {
                rec["status"] = json!("unlocked"); rec["unlockedAt"] = json!(crypto::now_ms());
            }
            st.banned.remove(&format!("dev:{}", hwid));
            let ip_for_remove = st.locked.get(hwid).and_then(|r| r.get("ip")).and_then(|v| v.as_str()).map(|s| s.to_string());
            if let Some(ip) = ip_for_remove { st.banned.remove(&format!("ip:{}", ip)); }
            drop(st); kv::save_state();
            return json_resp(200, json!({"ok": true}));
        }
        ("POST", "api/locked/lock") => {
            let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("");
            let reason = body.get("reason").and_then(|v| v.as_str()).unwrap_or("admin re-lock");
            let mut st = ST.lock().unwrap();
            let rec = st.locked.entry(hwid.to_string()).or_insert_with(|| json!({"hwid": hwid, "t": crypto::now_ms()}));
            rec["status"] = json!("locked"); rec["lockedBy"] = json!("admin"); rec["reason"] = json!(reason); rec["lastSeen"] = json!(crypto::now_ms());
            drop(st); kv::save_state();
            return json_resp(200, json!({"ok": true}));
        }
        ("POST", "api/locked/delete") => {
            let hwid = body.get("hwid").and_then(|v| v.as_str()).unwrap_or("");
            ST.lock().unwrap().locked.remove(hwid);
            kv::save_state();
            return json_resp(200, json!({"ok": true}));
        }
        ("POST", "toggle") => return admin_toggle(body),
        ("POST", "unban") => {
            let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("");
            state::remove_ban(key);
            return redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq("✅ Đã mở khoá.")), vec![]);
        }
        ("POST", "unban-all") => {
            let mut st = ST.lock().unwrap();
            st.banned.clear(); st.perma_devices.clear(); st.locked.clear();
            drop(st); kv::save_state();
            return redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq("✅ Đã mở khoá tất cả.")), vec![]);
        }
        ("POST", "ban") => {
            let target = body.get("target").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let reason = body.get("reason").and_then(|v| v.as_str()).unwrap_or("manual").to_string();
            if config::valid_hwid(&target) && !target.contains('.') && !target.contains(':') {
                state::ban_device_perma(&target, &reason, &state::device_name_of(&target));
            } else if !target.is_empty() {
                let key = if target.parse::<std::net::Ipv4Addr>().is_ok() { format!("ip:{}", target) } else { format!("dev:{}", target) };
                let now = crypto::now_ms();
                ST.lock().unwrap().banned.insert(key, json!({"reason": reason, "t": now, "by": "admin", "revokedAt": now}));
                kv::save_state();
            }
            return redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq("✅ Đã khoá.")), vec![]);
        }
        ("POST", "ban-device") => {
            let hwid = body.get("hwid").or_else(|| body.get("target")).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let reason = body.get("reason").and_then(|v| v.as_str()).unwrap_or("admin-ban-device").to_string();
            if !hwid.is_empty() { state::ban_device_perma(&hwid, &reason, &state::device_name_of(&hwid)); }
            return redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq("Đã khoá thiết bị toàn diện.")), vec![]);
        }
        ("POST", "announce-save") => {
            let enabled = body.get("enabled").and_then(|v| v.as_str()).map(|s| s == "on" || s == "1").unwrap_or(false);
            let level = body.get("level").and_then(|v| v.as_str()).unwrap_or("info").to_string();
            let title = body.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let message = body.get("message").and_then(|v| v.as_str()).unwrap_or("");
            ST.lock().unwrap().announce = json!({"enabled": enabled, "level": level, "title": title, "message": message, "updatedAt": crypto::now_ms(), "by": ip});
            kv::save_state();
            return redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq("Đã lưu thông báo.")), vec![]);
        }
        ("POST", "announce-clear") => {
            ST.lock().unwrap().announce = json!({"enabled": false, "level": "info", "title": "", "message": "", "updatedAt": 0});
            kv::save_state();
            return redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq("Đã tắt thông báo.")), vec![]);
        }
        ("POST", "olm-ban") => {
            let olm = body.get("olm_user").and_then(|v| v.as_str()).unwrap_or("");
            let unit = body.get("unit").and_then(|v| v.as_str()).unwrap_or("day");
            let val: f64 = body.get("value").and_then(|v| v.as_f64()).unwrap_or(1.0);
            let minutes: i64 = match unit {
                "permanent" => -1,
                "minute" => val.max(1.0) as i64,
                "month" => (val.max(1.0) * 30.0 * 24.0 * 60.0) as i64,
                _ => (val.max(1.0) * 24.0 * 60.0) as i64,
            };
            let reason = body.get("reason").and_then(|v| v.as_str()).unwrap_or("vi pham dieu khoan");
            state::add_olm_ban(olm, minutes, reason, "admin");
            return redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq("✅ Đã ban tài khoản OLM.")), vec![]);
        }
        ("POST", "olm-unban") => {
            let olm = body.get("olm_user").or_else(|| body.get("olm")).and_then(|v| v.as_str()).unwrap_or("");
            let had = state::remove_olm_ban(olm);
            return redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq(if had { "✅ Đã unban." } else { "Không tìm thấy." })), vec![]);
        }
        ("GET", "olm-bans.json") => {
            let st = ST.lock().unwrap();
            let list: Vec<Value> = st.olm_bans.iter().filter_map(|(k, v)| {
                let ob = state::check_olm_ban(k);
                ob.map(|o| json!({"olm": k, "reason": v.get("reason"), "until": v.get("until"), "permanent": v.get("until").map(|v| v.is_null()).unwrap_or(false), "t": v.get("t"), "by": v.get("by"), "remain": o.get("remain")}))
            }).collect();
            return json_resp(200, json!({"list": list, "count": list.len()}));
        }
        ("POST", "set-secret") => {
            let mut secret = body.get("secret").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if secret.is_empty() { secret = hex::encode((0..32u8).map(|_| rand::random::<u8>()).collect::<Vec<u8>>()); }
            if secret.len() < 16 { return redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq("❌ SECRET cần tối thiểu 16 ký tự.")), vec![]); }
            config::set_secret(secret.clone());
            kv::save_state();
            let ap = config::api_prefix(&secret);
            return redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq(&format!("✅ Đổi SECRET. Prefix mới: {}", ap))), vec![]);
        }
        ("GET", "logs.json") => {
            let logs: Vec<Value> = ST.lock().unwrap().admin_log.iter().rev().take(35).cloned().collect();
            return json_resp(200, json!({"logs": logs, "count": logs.len(), "persistent": config::kv_enabled()}));
        }
        ("POST", "change-password") => {
            let old = body.get("old").and_then(|v| v.as_str()).unwrap_or("");
            let np = body.get("new").and_then(|v| v.as_str()).unwrap_or("");
            let cf = body.get("confirm").and_then(|v| v.as_str()).unwrap_or("");
            let hash = ST.lock().unwrap().admin_hash.clone();
            if !crypto::verify_pass(old, &hash) { return redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq("❌ Sai mật khẩu hiện tại.")), vec![]); }
            if np.len() < 6 { return redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq("❌ Mật khẩu mới tối thiểu 6 ký tự.")), vec![]); }
            if np != cf { return redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq("❌ Xác nhận không khớp.")), vec![]); }
            ST.lock().unwrap().admin_hash = crypto::hash_pass(np);
            kv::save_state();
            return redirect(ADMIN_PATH, vec![(SET_COOKIE, "god_admin=; Path=/; Max-Age=0".parse().unwrap())]);
        }
        _ => {}
    }
    json_resp(404, json!({"success": false, "message": "Admin route không tồn tại."}))
}

fn admin_devices_api() -> Resp {
    let st = ST.lock().unwrap();
    let now = crypto::now_ms();
    let day = 24 * 3600 * 1000u64;
    let mut list = Vec::new();
    let mut with_olm = 0u64;
    for (hwid, act) in st.device_activity.iter() {
        let last = act.get("lastSeen").and_then(|v| v.as_u64()).unwrap_or(0);
        if last > 0 && now - last > day { continue; }
        if act.get("olm_user").map(|v| v.is_string()).unwrap_or(false) { with_olm += 1; }
        list.push(json!({"hwid": hwid, "device": act.get("device"), "ip": act.get("ip"),
            "olm_user": act.get("olm_user"), "id_cate": act.get("id_cate"), "mode": act.get("mode"), "lastSeen": last}));
    }
    list.sort_by(|a, b| b.get("lastSeen").and_then(|v| v.as_u64()).unwrap_or(0).cmp(&a.get("lastSeen").and_then(|v| v.as_u64()).unwrap_or(0)));
    json_resp(200, json!({"list": list, "count": list.len(), "withOlm": with_olm}))
}

fn admin_toggle(body: &Value) -> Resp {
    let flag = body.get("flag").and_then(|v| v.as_str()).unwrap_or("");
    let mut st = ST.lock().unwrap();
    let mut msg = "✅ Đã cập nhật.".to_string();
    match flag {
        "autoBan" => { st.flags.auto_ban = !st.flags.auto_ban; msg = if st.flags.auto_ban { "✅ BẬT auto-ban.".into() } else { "⚠️ TẮT auto-ban.".into() }; }
        "mobileOnly" => { st.flags.mobile_only = !st.flags.mobile_only; }
        "banDesktop" => { st.flags.ban_desktop = !st.flags.ban_desktop; }
        "blockVmScript" => { st.flags.block_vm = !st.flags.block_vm; }
        "blockModule10" => { st.flags.block_module10 = !st.flags.block_module10; }
        "hardDcBan" => { st.flags.hard_dc_ban = !st.flags.hard_dc_ban; }
        "safeMode" => { st.flags.safe_mode = !st.flags.safe_mode; }
        "smartBan" => { st.flags.smart_ban = !st.flags.smart_ban; }
        "dumperGuard" => { st.flags.dump_guard = !st.flags.dump_guard; }
        "moduleWatermark" => { st.flags.watermark = !st.flags.watermark; }
        "bankey" => {
            let k = body.get("key").and_then(|v| v.as_str()).unwrap_or("").trim().to_uppercase();
            if !k.is_empty() { st.banned_keys.insert(k.clone()); msg = format!("🔨 Đã khoá key {}", config::mask_key(&k)); }
        }
        "unbankey" => {
            let k = body.get("key").and_then(|v| v.as_str()).unwrap_or("").trim().to_uppercase();
            st.banned_keys.remove(&k);
        }
        _ => {}
    }
    drop(st); kv::save_state();
    redirect(&format!("{}/dashboard?msg={}", ADMIN_PATH, urlq(&msg)), vec![])
}

async fn admin_login(body: &Value, ip: &str) -> Resp {
    if !config::is_loopback_ip(ip) {
        let geo = shield::check_proxy_ip(ip).await.unwrap_or_else(|| json!({}));
        if ST.lock().unwrap().flags.hard_dc_ban && geo.get("dc").and_then(|v| v.as_bool()).unwrap_or(false) && geo.get("vpn").and_then(|v| v.as_bool()).unwrap_or(false) {
            return html(403, admin_pages::login("Truy cập từ IP datacenter/proxy bị từ chối."));
        }
    }
    if !state::rate_allowed(&format!("admin:{}", ip), 12, 600_000) {
        return html(429, admin_pages::login("Quá nhiều lần thử đăng nhập."));
    }
    let username = body.get("username").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let password = body.get("password").and_then(|v| v.as_str()).unwrap_or("");
    let st = ST.lock().unwrap();
    let ok_user = username == st.admin_user;
    let ok_pass = crypto::verify_pass(password, &st.admin_hash);
    drop(st);
    if ok_user && ok_pass {
        let token = crypto::sign_session(&json!({"admin": 1, "u": username, "exp": crypto::now_ms() + config::ADMIN_SESSION_TTL_MS}), &config::secret());
        ST.lock().unwrap().admin_sessions.insert(token.clone());
        state::admin_log("admin", json!({"action": "login", "ip": ip}));
        return redirect(&format!("{}/dashboard", ADMIN_PATH),
            vec![(SET_COOKIE, format!("god_admin={}; Path={}; HttpOnly; Max-Age=43200; SameSite=Strict", token, ADMIN_PATH).parse().unwrap())]);
    }
    let msg = if ok_user { "Sai mật khẩu!" } else { "Sai tài khoản hoặc mật khẩu!" };
    html(401, admin_pages::login(msg))
}

fn html(status: u16, s: String) -> Resp {
    (StatusCode::from_u16(status).unwrap(), s, (Some("text/html; charset=utf-8"), vec![]))
}
fn redirect(loc: &str, extra: Vec<(HeaderName, HeaderValue)>) -> Resp {
    (StatusCode::FOUND, String::new(), (None, {
        let mut v = extra;
        v.push((http::header::LOCATION, HeaderValue::from_str(loc).unwrap()));
        v
    }))
}
fn urlq(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn apply_cors(mut b: http::response::Builder, origin: &str) -> http::response::Builder {
    if !origin.is_empty() {
        b = b.header("Access-Control-Allow-Origin", origin)
            .header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
            .header("Access-Control-Allow-Headers", "Content-Type,Authorization,X-Session,X-Hwid,X-Ts,X-Nonce,X-Sign,X-Shield-Bypass")
            .header("Access-Control-Max-Age", "86400")
            .header("Vary", "Origin");
    }
    b
}

fn add_security_headers(b: &mut http::response::Builder) {
    let Some(h) = b.headers_mut() else { return; };
    h.insert(http::header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(http::header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(http::header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(HeaderName::from_static("permissions-policy"), HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"));
}
