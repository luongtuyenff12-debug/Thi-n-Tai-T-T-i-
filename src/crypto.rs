//! Crypto primitives mirroring server.js (shield v2, bootstrap v8, answers v4) and index.js (shield v3).
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use serde_json::Value;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub fn b64(data: &[u8]) -> String { STANDARD.encode(data) }
pub fn b64url(data: &[u8]) -> String { URL_SAFE_NO_PAD.encode(data) }
pub fn b64_decode(s: &str) -> Vec<u8> { STANDARD.decode(s.trim()).unwrap_or_default() }
pub fn b64url_decode(s: &str) -> Vec<u8> { URL_SAFE_NO_PAD.decode(s.trim()).unwrap_or_default() }

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn hmac(secret: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = <HmacSha256 as Mac>::new_from_slice(secret).expect("hmac key");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}
pub fn hmac_hex(secret: &[u8], msg: &[u8]) -> String { hex::encode(hmac(secret, msg)) }

// ---------- key derivation ----------
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, len: usize) -> Vec<u8> {
    let mut dk = vec![0u8; len];
    pbkdf2_hmac::<Sha256>(password, salt.as_ref(), iterations, &mut dk);
    dk
}

pub fn scrypt_key(password: &[u8], salt: &[u8], n: u32, r: u32, p: u32, len: usize) -> Vec<u8> {
    let log_n = (n as f64).log2() as u8;
    let params = scrypt::Params::new(log_n, r, p, len).expect("scrypt params");
    let mut out = vec![0u8; len];
    scrypt::scrypt(password, salt, &params, &mut out).expect("scrypt");
    out
}

// ---------- AES-256-GCM ----------
/// Returns (iv_b64, tag_b64, ct_b64); ct excludes the tag.
fn aes_seal(key: &[u8], plaintext: &[u8]) -> (String, String, String) {
    let cipher = Aes256Gcm::new_from_slice(key).expect("aes key");
    let mut iv = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut iv);
    let nonce = Nonce::from_slice(&iv);
    let sealed = cipher.encrypt(nonce, plaintext).expect("seal");
    let (ct, tag) = sealed.split_at(sealed.len() - 16);
    (STANDARD.encode(iv), STANDARD.encode(tag), STANDARD.encode(ct))
}

// ---------- shield v2 (server.js) ----------
pub fn shield_v2_key() -> Vec<u8> {
    scrypt_key(crate::config::SHIELD_PASSPHRASE.as_bytes(), b"tl-shield-aes256-gcm-v2", 16384, 8, 1, 32)
}
pub fn shield_v2_seal(obj: &Value) -> Value {
    let (iv, tag, d) = aes_seal(&shield_v2_key(), serde_json::to_vec(obj).unwrap_or_default().as_slice());
    serde_json::json!({ "v": "a256gcm", "iv": iv, "tag": tag, "d": d })
}
/// shieldSealBlock payload wrapper: {shield:1, v:'a256gcm', ts, data: seal({code, at, k})}
pub fn shield_v2_block(code: &str) -> Value {
    let inner = serde_json::json!({
        "code": code,
        "at": chrono_iso(),
        "k": "shield-v2"
    });
    serde_json::json!({
        "shield": 1,
        "v": "a256gcm",
        "ts": now_ms(),
        "data": shield_v2_seal(&inner)
    })
}

// ---------- shield v3 (index.js extShield) ----------
pub fn shield_v3_aes_key() -> Vec<u8> {
    scrypt_key(crate::config::SHIELD_PASSPHRASE.as_bytes(), b"tl-shield-aes256-gcm-salt-v3", 16384, 8, 1, 32)
}
pub fn shield_v3_hmac_key() -> Vec<u8> {
    scrypt_key(crate::config::SHIELD_PASSPHRASE.as_bytes(), b"tl-shield-v3-hmac-salt", 16384, 8, 1, 32)
}
/// {v:'tl-shield-v3', iv, tag, d(ct b64), h(b64 HMAC(ivB64 + "." + ctB64))}
pub fn shield_v3_seal(code: &str, message: &str) -> Value {
    let cipher = Aes256Gcm::new_from_slice(&shield_v3_aes_key()).expect("aes");
    let mut iv = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut iv);
    let nonce = Nonce::from_slice(&iv);
    let payload = serde_json::json!({ "code": code, "message": message });
    let sealed = cipher.encrypt(nonce, serde_json::to_vec(&payload).unwrap_or_default().as_slice()).expect("seal");
    let (ct, tag) = sealed.split_at(sealed.len() - 16);
    let iv_b64 = STANDARD.encode(iv);
    let ct_b64 = STANDARD.encode(ct);
    let h = STANDARD.encode(hmac(&shield_v3_hmac_key(), format!("{}.{}", iv_b64, ct_b64).as_bytes()));
    serde_json::json!({ "v": "tl-shield-v3", "iv": iv_b64, "tag": STANDARD.encode(tag), "d": ct_b64, "h": h })
}

// ---------- bootstrap v8 ----------
/// bootstrapEncrypt: PBKDF2(BOOTSTRAP_KEY, 'tl-bootstrap-v8-salt', 1000, 32); data = b64(ct||tag)
pub fn bootstrap_encrypt(plaintext: &[u8], bootstrap_key: &str) -> Value {
    let key = pbkdf2_sha256(bootstrap_key.as_bytes(), b"tl-bootstrap-v8-salt", 1000, 32);
    let cipher = Aes256Gcm::new_from_slice(&key).expect("aes");
    let mut iv = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut iv);
    let sealed = cipher.encrypt(Nonce::from_slice(&iv), plaintext).expect("seal");
    serde_json::json!({ "iv": STANDARD.encode(iv), "data": STANDARD.encode(sealed) })
}

// ---------- answers payload v4 ----------
/// deriveKey: PBKDF2(sessionToken + "|" + SECRET, 'godmode-v4-salt', 100000, 32)
pub fn answers_key(token: &str, secret: &str) -> Vec<u8> {
    let pw = format!("{}|{}", token, secret);
    pbkdf2_sha256(pw.as_bytes(), b"godmode-v4-salt", 100_000, 32)
}
/// encryptAnswers(value, token) -> {iv, tag, data}; plaintext = compact JSON of value; data = ct b64 only.
pub fn encrypt_answers(value: &Value, token: &str, secret: &str) -> Value {
    let key = answers_key(token, secret);
    let (iv, tag, data) = aes_seal(&key, serde_json::to_vec(value).unwrap_or_default().as_slice());
    serde_json::json!({ "iv": iv, "tag": tag, "data": data })
}

// ---------- sessions ----------
/// signSession: b64url(JSON body) + "." + b64url(HMAC(SECRET, "sess:" + body))
pub fn sign_session(payload: &Value, secret: &str) -> String {
    let body = b64url(serde_json::to_vec(payload).unwrap_or_default().as_slice());
    let sig = b64url(&hmac(secret.as_bytes(), format!("sess:{}", body).as_bytes()));
    format!("{}.{}", body, sig)
}
pub fn verify_session(token: &str, secret: &str) -> Option<Value> {
    let (body, sig) = token.split_once('.')?;
    let expect = b64url(&hmac(secret.as_bytes(), format!("sess:{}", body).as_bytes()));
    use subtle_eq;
    if !subtle_eq::eq(expect.as_bytes(), sig.as_bytes()) { return None; }
    let p: Value = serde_json::from_slice(&b64url_decode(body)).ok()?;
    let exp = p.get("exp").and_then(|v| v.as_u64())?;
    if exp < now_ms() { return None; }
    Some(p)
}

// ---------- admin password (scrypt, salt:hex) ----------
pub fn hash_pass(pw: &str) -> String {
    let salt: Vec<u8> = (0..16).map(|_| rand::random::<u8>()).collect();
    let salt_hex = hex::encode(&salt);
    let h = scrypt_key(pw.as_bytes(), salt.as_slice(), 16384, 8, 1, 64);
    format!("{}:{}", salt_hex, hex::encode(h))
}
pub fn verify_pass(pw: &str, stored: &str) -> bool {
    let Some((salt, h)) = stored.split_once(':') else { return false; };
    let Ok(salt_bytes) = hex::decode(salt) else { return false; };
    let expect = scrypt_key(pw.as_bytes(), salt_bytes.as_slice(), 16384, 8, 1, 64);
    let Ok(got) = hex::decode(h) else { return false; };
    got == expect
}

// ---------- fingerprint hash ----------
/// fpHash(secret, fp) = hmacHex(SECRET, JSON(fp) truncated to 800 bytes)[0..16]
pub fn fp_hash(fp: &Value, secret: &str) -> String {
    let mut s = serde_json::to_string(fp).unwrap_or_default();
    if s.len() > 800 { s = s[..800].to_string(); }
    hmac_hex(secret.as_bytes(), s.as_bytes())[..16].to_string()
}

// ---------- request signature ----------
/// HMAC(SECRET, ts|nonce|sha256hex(rawBody)|session) hex.
pub fn sign_request(secret: &str, ts: &str, nonce: &str, raw_body: &[u8], session: &str) -> String {
    let msg = format!("{}|{}|{}|{}", ts, nonce, sha256_hex(raw_body), session);
    hmac_hex(secret.as_bytes(), msg.as_bytes())
}

// ---------- OLM server decrypt (XOR with '1047823200', latin1) ----------
pub fn decrypt_olm(b64_text: &str) -> Option<String> {
    let raw = b64_decode(b64_text);
    let key = crate::config::OLM_SECRET_KEY.as_bytes();
    let out: Vec<u8> = raw.iter().enumerate().map(|(i, b)| b ^ key[i % key.len()]).collect();
    String::from_utf8(out).ok()
}

// ---------- helpers ----------
pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}
pub fn chrono_iso() -> String {
    let secs = (now_ms() / 1000) as i64;
    let days = secs / 86400;
    let rem = (secs % 86400) as u32;
    let hh = (rem / 3600) as u8;
    let mm = ((rem % 3600) / 60) as u8;
    let ss = (rem % 60) as u8;
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z", y, m, d, hh, mm, ss)
}
fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as i64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 36524 / 4) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m, d)
}

mod subtle_eq {
    pub fn eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() { return false; }
        a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn session_roundtrip() {
        let secret = "unit-secret";
        let body = json!({"k": "KEY123", "h": "hwid-abc", "exp": now_ms() + 5000});
        let tok = sign_session(&body, secret);
        let p = verify_session(&tok, secret).expect("token valid");
        assert_eq!(p["k"], "KEY123");
        assert!(verify_session(&format!("{}x", tok), secret).is_none());
    }

    #[test]
    fn password_hash_roundtrip() {
        let stored = hash_pass("120510@");
        assert!(verify_pass("120510@", &stored));
        assert!(!verify_pass("wrong", &stored));
    }

    #[test]
    fn olm_xor_roundtrip() {
        let plain = r#"{"correct":["A"]}"#;
        let key = b"1047823200".as_slice();
        let raw: Vec<u8> = plain.bytes().zip(key.iter().cycle()).map(|(b, k)| b ^ k).collect();
        let packet = STANDARD.encode(&raw);
        assert_eq!(decrypt_olm(&packet).as_deref(), Some(plain));
    }

    #[test]
    fn request_sign_stable() {
        let a = sign_request("s", "1700000000", "n1", b"{}", "tok");
        let b = sign_request("s", "1700000000", "n1", b"{}", "tok");
        assert_eq!(a, b);
        assert_ne!(sign_request("s", "1700000000", "n2", b"{}", "tok"), a);
    }

    #[test]
    fn answers_encrypt_shape() {
        let v = json!([{"index": 1, "answers": ["A"]}]);
        let out = encrypt_answers(&v, "tok", "sec");
        assert!(out.get("iv").is_some() && out.get("tag").is_some() && out.get("data").is_some());
    }
}
