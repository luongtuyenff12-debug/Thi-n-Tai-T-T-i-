#!/usr/bin/env node
/* ============================================================================
   OLM Web v3 — BAN GOP 1 FILE (server.js): frontend + backend, KHONG thu vien ngoai.
   ----------------------------------------------------------------------------
   Chay local/Termux:  node server.js        (PORT=8080 node server.js)
   Deploy Vercel:      kem package.json + vercel.json

   API:
     POST /api/claim    {cookieString|cookies, profile?} -> {code: "XXXXXXXXXX"} (ma 10 ky tu, ton 30 phut)
     POST /api/login    {mode:"code", code} | {mode:"cookie", cookie}
     POST /api/resolve  {url, cookies} -> tu tim API cau hoi OLM, giai ma, tra ve questions + dap an
     POST /api/fetch    {url, cookies, body?}            proxy thong thuong (chi *.olm.vn)
     GET  /api/health

   CHONG CHAN (Cloudflare) o tang backend:
     - Bo User-Agent di dong/desktop, header Sec-Fetch / sec-ch-ua giong trinh duong that
     - Warm-up GET olm.vn nho jar cookie dung san, retry 3 lan voi backoff + xoay UA
     - Chi proxy *.olm.vn; khong mo rong open-proxy.
   LUUY: Cloudflare challenge kiem trinh duong (JS/TLS fingerprint) khong the
         cho het tu dong bang Node thuan; khi bi chan 403 thi dung HAR / JSON response.

   MA LOI (field "code"):
     claim:      ok | missing_session | empty_cookie
     login code: ok | unknown_code | expired_code | bad_code_format | password_disabled
     cookie:     valid | verify_blocked | invalid_session | missing_session | empty_cookie | network_error | unknown_verify
     resolve:    ok | cf_blocked | no_questions | bad_host | bad_json | network_error
     fetch:      ok | cf_blocked | http_error | network_error | bad_host
   ============================================================================ */

"use strict";

const http = require("http");
const nodeCrypto = require("node:crypto");
const fs = require("fs");
const path = require("path");

// ------------------------------------------------------------------ config
const BASE_URL = "https://olm.vn";
const ACCOUNT_URL = "https://account.olm.vn";

const UA_POOL = [
  "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A.230901.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.6478.122 Mobile Safari/537.36",
  "Mozilla/5.0 (Linux; Android 14; SM-S918B Build/UP1A.231005.007) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.6422.168 Mobile Safari/537.36",
  "Mozilla/5.0 (Linux; Android 13; M2101K6G Build/TKQ1.220829.002) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.82 Mobile Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
];
let uaCounter = 0;

const ALLOWED_HOST_SUFFIXES = ["olm.vn"];

// Noi dung de thu lay cau hoi khi nguoi dung dan link bai tap.
const QUESTION_ENDPOINTS_GET = [
  "https://olm.vn/course/get-question-of-ids",
  "https://olm.vn/api/course/get-question-of-ids",
  "https://olm.vn/course/get-question",
  "https://olm.vn/api/question/get-question",
  "https://olm.vn/course/get-test",
  "https://olm.vn/api/course/get-test",
  "https://olm.vn/api/exam/get-questions",
  "https://olm.vn/api/quiz/questions",
  "https://olm.vn/api/courseware/questions",
];

const VERIFY_PAGES = [
  "https://olm.vn/thong-tin-tai-khoan/info",
  "https://account.olm.vn/",
  "https://olm.vn/",
];

const SESSION_COOKIE_NAMES = ["user", "access_token", "refresh_token"];

const MAX_BODY = 900_000;
const REQUEST_TIMEOUT_MS = 20000;
const CLAIM_TTL_MS = 30 * 60 * 1000; // ma 10 ky tu ton 30 phut
const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // bo ky tu de nham (0/O, 1/I/L)

// ------------------------------------------------------------------ utils
function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function readBody(req) {
  if (typeof req.body === "string") return req.body;
  if (req.body && typeof req.body === "object") return JSON.stringify(req.body);
  let raw = "";
  for await (const chunk of req) raw += chunk;
  return raw;
}

async function readJson(req) {
  const raw = await readBody(req);
  if (!raw || !raw.trim()) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function parseCookieString(str) {
  const jar = {};
  let raw = String(str || "").trim();
  if (!raw) return jar;
  raw = raw.replace(/^cookie\s*:/i, "").trim();
  raw = raw.replace(/\r?\n/g, "; ").replace(/^["']+|["']+$/g, "");
  raw.split(";").forEach((part) => {
    const i = part.indexOf("=");
    if (i <= 0) return;
    const name = part.slice(0, i).trim();
    let value = part.slice(i + 1).trim().replace(/^["']+|["']+$/g, "");
    if (!name) return;
    if (value.indexOf("%") >= 0) {
      try {
        const dec = decodeURIComponent(value);
        if (dec) value = dec;
      } catch {
        /* giu nguyen */
      }
    }
    jar[name] = value;
  });
  return jar;
}

// Node/undici yeu cau header la ByteString (Latin-1); cookie co tieng Viet (unicode) phai ma hoa %XX,
// neu khong se loi: "Cannot convert argument to a ByteString ... value > 255".
function encodeCookieValue(v) {
  const s = String(v == null ? "" : v);
  if (!s) return s;
  if (/[^\x20-\x7E]/.test(s)) {
    // Neu da la chuoi percent-encoded ASCII thi giu nguyen, tranh ma hoa kep dau %.
    if (/^[%0-9A-Fa-f]+$/.test(s) && /%[0-9A-Fa-f]{2}/.test(s)) return s;
    return encodeURIComponent(s);
  }
  return s;
}

function serializeCookie(jar) {
  return Object.entries(jar || {})
    .map(([k, v]) => `${k}=${encodeCookieValue(v)}`)
    .join("; ");
}

// San tat moi header ve ByteString an toan cho fetch.
function safeHeaderValue(v) {
  return String(v == null ? "" : v).replace(/[^\x00-\xff]/g, (ch) => encodeURIComponent(ch));
}

function mergeSetCookie(jar, setCookieHeaders) {
  for (const sc of setCookieHeaders || []) {
    const first = String(sc).split(";")[0];
    const i = first.indexOf("=");
    if (i > 0) jar[first.slice(0, i).trim()] = first.slice(i + 1).trim();
  }
}

function safeHost(url) {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return ALLOWED_HOST_SUFFIXES.some((s) => host === s || host.endsWith("." + s));
  } catch {
    return false;
  }
}

// Chuon hoa link bai tap OLM: loai link rac (proxy wrapper, social/oauth, link khong phai bai tap), dedupe.
const EXERCISE_PATH_RE = /^\/(chu-de|luyen-tap|kiem-tra|bai-tap|de-thi|course|lesson|tests?|exercise|cau-hoi)(\/|$)/i;
const EXERCISE_QUERY_KEYS = ["i_c", "id_cate", "id_courseware", "id_lesson", "id_question", "courseware_id", "cate_id", "id_school", "id_group"];

function normalizeExerciseUrl(raw) {
  if (!raw) return null;
  let s = String(raw).trim();
  try {
    const u0 = new URL(s, "https://olm.vn/");
    if (u0.pathname === "/api/proxy" && u0.searchParams.get("url")) s = u0.searchParams.get("url");
  } catch { /* */ }
  let u;
  try { u = new URL(s, "https://olm.vn/"); } catch { return null; }
  const host = u.hostname.toLowerCase();
  if (!(host === "olm.vn" || host.endsWith(".olm.vn"))) return null;
  if (/^\/(api|social|account|oauth|login|auth)/i.test(u.pathname)) return null;
  // The card "Hướng dẫn" / chu-de/2202115361 la huong dan, KHONG phai bai tap: loai bo.
  if (u.pathname.replace(/\/+$/, "") === "/chu-de/2202115361") return null;
  if (u.searchParams.get("redirect_url") && !/olm\.vn/i.test(u.searchParams.get("redirect_url") || "")) u.searchParams.delete("redirect_url");
  const qOk = EXERCISE_QUERY_KEYS.some((k) => u.searchParams.get(k));
  const pOk = EXERCISE_PATH_RE.test(u.pathname);
  if (!qOk && !pOk) return null;
  return u.origin + u.pathname + u.search;
}

function classifyBlocked(status, cfHeader, body) {
  const head = String(body || "").slice(0, 3000);
  if (String(cfHeader || "").toLowerCase() === "challenge") return { blocked: true, reason: "cf_challenge_header" };
  if (
    (status === 403 || status === 429) &&
    /just a moment|cf-challenge|challenges\.cloudflare|checking your browser|cloudflare/i.test(head)
  ) {
    return { blocked: true, reason: "cf_challenge_body" };
  }
  return { blocked: false, reason: "" };
}

function profileFromJar(jar, fallbackUsername) {
  if (jar && jar.user) {
    try {
      const data = JSON.parse(decodeURIComponent(jar.user));
      return {
        username: data.username || data.name || data.email || null,
        name: data.name || null,
        id: data._id || data.id || null,
      };
    } catch {
      return { username: String(jar.user).slice(0, 40) };
    }
  }
  if (jar && (jar.access_token || jar.refresh_token)) {
    return { username: fallbackUsername || "Phiên access_token", name: null, id: null, tokenOnly: true };
  }
  if (fallbackUsername) return { username: fallbackUsername, name: null, id: null };
  return null;
}

function hasSessionCookie(jar) {
  return SESSION_COOKIE_NAMES.some((n) => jar && jar[n]);
}

// ------------------------------------------------------------------ anti-block headers
function pickUA() {
  return UA_POOL[uaCounter++ % UA_POOL.length];
}

function secChHeaders(ua) {
  if (/iPhone|iPad/.test(ua)) return {};
  const mobile = /Android|Mobile/.test(ua);
  const platform = /Windows/.test(ua) ? '"Windows"' : /Macintosh/.test(ua) ? '"macOS"' : '"Android"';
  return {
    "sec-ch-ua": '"Chromium";v="126", "Google Chrome";v="126", "Not-A.Brand";v="99"',
    "sec-ch-ua-mobile": mobile ? "?1" : "?0",
    "sec-ch-ua-platform": platform,
  };
}

// opts: method, cookie, referer, origin, form, json, xhr, secFetch, redirect, accept, ua
async function upstream(url, opts = {}) {
  const method = (opts.method || "GET").toUpperCase();
  const ua = opts.ua || pickUA();
  const headers = {
    "User-Agent": ua,
    Accept:
      opts.accept ||
      "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.9,*/*;q=0.8",
    "Accept-Language": "vi-VN,vi;q=0.9,en;q=0.8,en-US;q=0.7",
    ...secChHeaders(ua),
  };
  if (opts.cookie) headers.Cookie = safeHeaderValue(opts.cookie);
  if (opts.referer) headers.Referer = safeHeaderValue(opts.referer);
  if (opts.origin) headers.Origin = safeHeaderValue(opts.origin);
  if (opts.secFetch) {
    headers["Sec-Fetch-Site"] = opts.secFetch.site || "same-origin";
    headers["Sec-Fetch-Mode"] = opts.secFetch.mode || "navigate";
    headers["Sec-Fetch-Dest"] = opts.secFetch.dest || "document";
    if (opts.secFetch.mode === "navigate") headers["Upgrade-Insecure-Requests"] = "1";
  }
  if (opts.form !== undefined) headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8";
  if (opts.json !== undefined) {
    headers["Content-Type"] = "application/json;charset=UTF-8";
    headers.Accept = "application/json, text/plain, */*";
  }
  if (opts.xhr) headers["X-Requested-With"] = "XMLHttpRequest";
  Object.entries(opts.extraHeaders || {}).forEach(([k, v]) => {
    headers[k] = safeHeaderValue(v);
  });

  let body;
  if (opts.form !== undefined) body = opts.form;
  else if (opts.json !== undefined) body = typeof opts.json === "string" ? opts.json : JSON.stringify(opts.json);

  const redirect = opts.redirect || "follow";
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeout || REQUEST_TIMEOUT_MS);
  let res;
  try {
    res = await fetch(url, { method, headers, body, redirect, signal: ctrl.signal });
  } catch (e) {
    clearTimeout(timer);
    return {
      error: e && e.message ? e.message : String(e),
      code: "network_error",
      status: 0,
      finalUrl: url,
      location: "",
      contentType: "",
      body: "",
      setCookie: [],
      blocked: false,
      cfMitigated: "",
    };
  }
  clearTimeout(timer);

  const text = await res.text().catch(() => "");
  const setCookie =
    typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : [res.headers.get("set-cookie")].filter(Boolean);
  const cf = res.headers.get("cf-mitigated") || "";
  const { blocked, reason } = classifyBlocked(res.status, cf, text);
  return {
    status: res.status,
    finalUrl: res.url,
    location: res.headers.get("location") || "",
    contentType: res.headers.get("content-type") || "",
    body: text,
    setCookie,
    blocked,
    blockReason: reason,
    cfMitigated: cf,
    code: blocked ? "cf_blocked" : res.status >= 400 ? "http_error" : "ok",
  };
}

// Retry khi gap chan/429/5xx/network; xoay UA, backoff ngau nhien 0.7s-1.4s-2.8s (tranh tan request).
async function upstreamRetry(url, opts = {}, tries = 4) {
  let last;
  for (let i = 0; i < tries; i += 1) {
    const r = await upstream(url, { ...opts, ua: opts.ua || pickUA() });
    last = r;
    const retryable =
      r.error || r.blocked || r.status === 403 || r.status === 429 || r.status === 500 || r.status === 502 || r.status === 503 || r.status === 520;
    if (!retryable) return r;
    await sleep(Math.round((650 + Math.random() * 650) * (i + 1)));
  }
  return last;
}

// Warm-up: vang dau vao giong trinh duong that, gom cookie challenge/thong thuong; delay nho tranh tan.
async function warmup(jar) {
  const pages = [BASE_URL + "/", BASE_URL + "/lop-hoc-cua-toi", ACCOUNT_URL + "/"];
  for (const u of pages) {
    try {
      const r = await upstreamRetry(u, {
        cookie: serializeCookie(jar),
        referer: BASE_URL + "/",
        redirect: "follow",
        secFetch: { site: "none", mode: "navigate", dest: "document" },
      });
      mergeSetCookie(jar, r.setCookie);
    } catch {
      /* best-effort */
    }
    await sleep(350 + Math.random() * 550);
  }
}

// ------------------------------------------------------------------ claim (ma 10 ky tu)
const claims = new Map();
let lastJar = {}; // cookie phien nhat dung lai giua cac request khi khong gui kem trong body

// Giam cookie phien ra dia chi de song lai sau khi restart Termux (giu cf_clearance/session).
const COOKIE_FILE = path.join(process.cwd(), ".olm-cookies.json");
let saveCookieTimer = null;
function persistJar() {
  try {
    clearTimeout(saveCookieTimer);
    saveCookieTimer = setTimeout(() => {
      try { fs.writeFileSync(COOKIE_FILE, JSON.stringify(lastJar)); } catch { /* khong quyet doi chay */ }
    }, 400);
  } catch { /* */ }
}
function loadJarDisk() {
  try {
    const o = JSON.parse(fs.readFileSync(COOKIE_FILE, "utf8"));
    if (o && typeof o === "object") Object.assign(lastJar, o);
  } catch { /* chua co file lan dau chay */ }
}
function rememberJar(jar) {
  if (jar && typeof jar === "object") {
    lastJar = Object.assign({}, lastJar, jar);
    persistJar();
  }
}

function sweepClaims() {
  const now = Date.now();
  for (const [code, rec] of claims) {
    if (now - rec.ts > CLAIM_TTL_MS) claims.delete(code);
  }
}

function genCode(len = 10) {
  const buf = nodeCrypto.randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i += 1) out += CODE_ALPHABET[buf[i] % CODE_ALPHABET.length];
  return out;
}

async function claimHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  if (!p || typeof p !== "object") {
    return sendJson(res, 400, { ok: false, code: "bad_json", message: "JSON không hợp lệ." });
  }
  let cookieString = "";
  if (typeof p.cookieString === "string") cookieString = p.cookieString;
  else if (p.cookies && typeof p.cookies === "object") cookieString = serializeCookie(p.cookies);
  const jar = parseCookieString(cookieString);
  const present = Object.keys(jar);
  if (present.length) rememberJar(jar);

  if (!present.length) {
    return sendJson(res, 200, {
      ok: false,
      code: "empty_cookie",
      message: "Chưa thấy cookie phiên trên trình duyệt. Hãy đăng nhập olm.vn rồi bấm Làm mới trong script.",
      present,
    });
  }
  if (!hasSessionCookie(jar)) {
    return sendJson(res, 200, {
      ok: false,
      code: "missing_session",
      message: `Thiếu phiên đăng nhập (user / access_token / refresh_token). Hiện có: ${present.join(", ")}`,
      present,
      missing: SESSION_COOKIE_NAMES.filter((n) => !jar[n]),
    });
  }

  sweepClaims();
  if (claims.size > 300) for (const [k] of claims.keys()) claims.delete(k); // chan lam rong nho
  const code = genCode(10);
  claims.set(code, {
    cookie: cookieString,
    profile: p.profile || profileFromJar(jar),
    ts: Date.now(),
    ip: (req.socket && req.socket.remoteAddress) || "",
  });
  sendJson(res, 200, {
    ok: true,
    code,
    expiresIn: Math.round(CLAIM_TTL_MS / 60000),
    profile: p.profile || profileFromJar(jar),
    present,
    message: `Đã cấp mã ${code} (hết hạn sau 30 phút). Dán mã vào web app để lấy cookie.`,
  });
}

// ------------------------------------------------------------------ verify cookie dung chung
async function verifyCookieSession(jar) {
  const present = Object.keys(jar);
  const missing = SESSION_COOKIE_NAMES.filter((n) => !jar[n]);

  if (!present.length) {
    return {
      ok: false,
      verified: false,
      code: "empty_cookie",
      message: "Không nhận được cookie hợp lệ (rỗng hoặc sai định dạng name=value).",
      attempts: [],
      profile: null,
      verify: { status: 0, blocked: false, code: "empty_cookie", present: [], missing: SESSION_COOKIE_NAMES },
    };
  }
  if (!hasSessionCookie(jar)) {
    return {
      ok: false,
      verified: false,
      code: "missing_session",
      message: `Thiếu phiên đăng nhập (cần ${SESSION_COOKIE_NAMES.join(", ")}); hiện có: ${present.slice(0, 10).join(", ")}.`,
      attempts: [],
      profile: null,
      verify: { status: 0, blocked: false, code: "missing_session", present, missing },
    };
  }

  const attempts = [];
  const verify = { status: 0, blocked: false, code: "not_checked", present, missing, location: "", detail: "" };
  let decided = null;

  for (const page of VERIFY_PAGES) {
    const r = await upstreamRetry(page, {
      cookie: serializeCookie(jar),
      referer: BASE_URL + "/",
      redirect: "manual",
    });
    attempts.push({ endpoint: page, status: r.status, code: r.code, blocked: r.blocked, detail: r.error || "" });
    if (r.error) {
      verify.code = "network_error";
      verify.detail = r.error;
      continue;
    }
    verify.status = r.status;
    verify.blocked = r.blocked;
    verify.location = r.location || "";
    if (r.blocked) {
      verify.code = "verify_blocked";
      verify.detail = `HTTP ${r.status} Cloudflare challenge.`;
      decided = "verify_blocked";
      break;
    }
    if ((r.status === 301 || r.status === 302 || r.status === 303) && /login|dang-nhap|auth|signin/i.test(r.location || "")) {
      verify.code = "invalid_session";
      verify.location = r.location;
      decided = "invalid_session";
      break;
    }
    const head = (r.body || "").slice(0, 80000);
    const loggedIn = /Đăng xuất|logout|user-menu|Tài khoản của tôi|Hồ sơ|thông tin tài khoản/i.test(head);
    const loginForm = /name=["']password["']|id=["'](?:login|form-login)|đăng nhập tài khoản/i.test(head);
    if (jar.user || loggedIn) {
      verify.code = "valid";
      decided = "valid";
      break;
    }
    if (loginForm && r.status === 200) {
      verify.code = "invalid_session";
      decided = "invalid_session";
      break;
    }
  }

  const profile = profileFromJar(jar);
  const n = present.length;

  if (decided === "valid") {
    return {
      ok: true,
      verified: true,
      code: "valid",
      message: `Cookie hợp lệ, đã xác thực phiên (${n} cookie: ${present.slice(0, 8).join(", ")}).`,
      attempts,
      profile,
      verify,
    };
  }
  if (decided === "verify_blocked") {
    return {
      ok: true,
      verified: false,
      code: "verify_blocked",
      message:
        `Đã nạp ${n} cookie. OLM/Cloudflare chặn máy chủ tự kiểm tra (HTTP challenge); cookie vẫn dùng được nếu lấy từ trình duyệt đã đăng nhập. Khi gọi đề bị chặn, dùng Nạp file HAR hoặc Dán JSON response.`,
      attempts,
      profile,
      verify,
    };
  }
  if (decided === "invalid_session") {
    return {
      ok: false,
      verified: false,
      code: "invalid_session",
      message: "Cookie không hợp lệ hoặc đã hết hạn: OLM vẫn trả trang đăng nhập. Hãy đăng nhập lại và lấy mã mới từ script.",
      attempts,
      profile,
      verify,
    };
  }
  if (verify.code === "network_error") {
    return {
      ok: true,
      verified: false,
      code: "network_error",
      message: `Đã nạp ${n} cookie nhưng kiểm tra lỗi mạng: ${verify.detail}. Thử lại hoặc dùng HAR/JSON.`,
      attempts,
      profile,
      verify,
    };
  }
  return {
    ok: true,
    verified: false,
    code: "unknown_verify",
    message: `Đã nạp ${n} cookie nhưng không đối chiếu được trang tài khoản; thử tiếp hoặc dùng HAR/JSON nếu bị chặn.`,
    attempts,
    profile,
    verify,
  };
}

// ------------------------------------------------------------------ login handler
async function loginHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const payload = await readJson(req);
  if (!payload || typeof payload !== "object") {
    return sendJson(res, 400, { ok: false, code: "bad_json", message: "JSON không hợp lệ." });
  }

  // --- Dang nhap bang ma 10 ky tu tu script
  if (payload.mode === "code") {
    const raw = String(payload.code || "").trim().toUpperCase();
    if (!/^[A-Z0-9]{8,12}$/.test(raw)) {
      return sendJson(res, 200, {
        ok: false,
        code: "bad_code_format",
        message: "Mã phải gồm 8–12 ký tự chữ/số (không dấu, không cách). Kiểm tra lại mã vừa sao chép.",
      });
    }
    sweepClaims();
    const rec = claims.get(raw);
    if (!rec) {
      return sendJson(res, 200, {
        ok: false,
        code: "unknown_code",
        message: "Mã không khớp hoặc đã hết hạn (30 phút). Mở lại olm.vn để script cấp mã mới rồi sao chép lại.",
      });
    }
    const jar = parseCookieString(rec.cookie);
    rememberJar(jar);
    const result = await verifyCookieSession(jar);
    return sendJson(res, 200, {
      ...result,
      cookies: jar,
      profile: rec.profile || result.profile,
      claim: { code: raw, expiresInMin: Math.max(0, Math.round((CLAIM_TTL_MS - (Date.now() - rec.ts)) / 60000)) },
    });
  }

  // --- Dang nhap bang cookie thu cong (nang cao)
  if (payload.mode === "cookie") {
    if (typeof payload.cookie !== "string" || !payload.cookie.trim()) {
      return sendJson(res, 400, { ok: false, code: "empty_cookie", message: "Thiếu chuỗi cookie." });
    }
    const jar = parseCookieString(payload.cookie);
    rememberJar(jar);
    const result = await verifyCookieSession(jar);
    return sendJson(res, 200, { ...result, cookies: jar });
  }

  // --- Mat khau: da thay the bang ma/script
  return sendJson(res, 200, {
    ok: false,
    code: "password_disabled",
    message:
      "Đăng nhập bằng tài khoản/mật khẩu đã được thay bằng mã 10 ký tự từ script. Cài script trên olm.vn, đăng nhập bình thường, sao chép mã rồi dán vào ô mã.",
  });
}

// ------------------------------------------------------------------ giai ma cau hoi o phia server (port crypto.js + answers.js + data.js)
const SECRET_KEY = "1047823200";
const QUESTION_FIELDS = ["content", "json_content", "question_content", "html", "body", "text"];
const TYPE_LABELS = { 1: "Trắc nghiệm", 4: "Điền từ", 6: "Nối cột", 13: "Đúng / Sai" };
const OPTION_LETTERS = "ABCDEFGH";

function cleanB64Server(text) {
  if (!text) return "";
  let s = String(text).replace(/\s+/g, "");
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return s;
}

function decryptOlmServer(text) {
  if (!text || typeof text !== "string") return null;
  const s = text.trim();
  if (!s) return null;
  const head = s.replace(/^\s+/, "")[0];
  if (head === "<" || head === "{" || head === "[") return s;
  let best = null;
  const keyBuf = Buffer.from(SECRET_KEY, "utf8");
  let bin;
  try {
    bin = Buffer.from(cleanB64Server(s), "base64");
  } catch {
    return null;
  }
  if (!bin.length) return null;
  const out = Buffer.alloc(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin[i] ^ keyBuf[i % keyBuf.length];
  let dec;
  try {
    dec = out.toString("utf8");
  } catch {
    return null;
  }
  if (/data-accept|correctAnswer|\|\||class=|<|{/.test(dec)) return dec;
  if (best == null) best = dec;
  return best;
}

function extractAnswersServer(html) {
  if (!html || typeof html !== "string") return null;
  const correct = [];
  const accepts = [];
  const matching = [];
  let m;
  const reC = /class="[^"]*correctAnswer[^"]*"[^>]*>([\s\S]*?)<\s*\//g;
  while ((m = reC.exec(html))) {
    const t = m[1].replace(/\|\|/g, "").replace(/<[^>]+>/g, "").trim();
    if (t) correct.push(t);
  }
  const reA = /data-accept="([^"]+)"/g;
  while ((m = reA.exec(html))) accepts.push(m[1]);
  const reL = /<li[^>]*>([\s\S]*?)<\/li>/g;
  while ((m = reL.exec(html))) {
    const t = m[1].replace(/<[^>]+>/g, "").trim();
    if (t.includes("||")) {
      const parts = t.split("||").map((p) => p.trim()).filter(Boolean);
      if (parts.length) matching.push(parts.join(" ➔ "));
    }
  }
  if (correct.length) return correct;
  if (accepts.length) return accepts;
  if (matching.length) return matching;
  return null;
}

function truthy(v) {
  return v === true || v === 1 || ["true", "1", "yes"].includes(String(v).trim().toLowerCase());
}

function findCorrectInfoServer(node) {
  const results = [];
  const traverse = (n) => {
    if (!n || typeof n !== "object") return;
    const subId = n.id || n._id || (n.props && n.props.id);
    const content = n.content;
    if ((n.type === "fillme-input" && content) || (typeof content === "string" && content.includes('data-accept='))) {
      if (typeof content === "string" && content.includes('data-accept=')) {
        const vals = [...content.matchAll(/data-accept="([^"]+)"/g)].map((x) => x[1]);
        results.push({ type: 4, ans: vals.length ? vals : [content], count: vals.length || 1, skill: n.id_skill, subId, isText: true });
      } else {
        results.push({ type: 4, ans: [content], count: 1, skill: n.id_skill, subId, isText: true });
      }
      return;
    }
    const children = n.children;
    if (n.type === "olm-list" || Array.isArray(children)) {
      const options = Array.isArray(children) ? children : [];
      if (n.name === "true-false" || n.listType === "true-false") {
        results.push({ type: 13, ans: options.map((o) => (truthy(o && o.correct) ? "1" : "0")), count: options.length, skill: n.id_skill, subId });
        return;
      }
      if (n.name === "link-list" || n.listType === "matching") {
        results.push({ type: 6, ans: options.map((_, i) => String(i)), count: options.length, skill: n.id_skill, subId });
        return;
      }
      if (options.some((o) => o && typeof o === "object" && "correct" in o)) {
        const ti = options.findIndex((o) => o && typeof o === "object" && truthy(o.correct));
        results.push({ type: 1, ans: [String(ti >= 0 ? ti : 0)], count: options.length, skill: n.id_skill, subId });
        return;
      }
    }
    for (const key of ["children", "questions", "items", "list"]) {
      const arr = n[key];
      if (Array.isArray(arr)) arr.forEach(traverse);
    }
    if (n.root && typeof n.root === "object") traverse(n.root);
  };

  let contentToParse = node.json_content || node.content;
  if (typeof contentToParse === "string" && !/^\s*[{[]/.test(contentToParse)) {
    const dec = decryptOlmServer(contentToParse);
    if (dec) contentToParse = dec;
  }
  let parsed = null;
  try {
    parsed = typeof contentToParse === "string" ? JSON.parse(contentToParse) : contentToParse;
  } catch {
    parsed = null;
  }
  if (parsed && typeof parsed === "object") traverse(Array.isArray(parsed) ? { root: parsed } : parsed);
  else traverse(node);

  if (!results.length) results.push({ type: 1, ans: ["0"], count: 4, skill: null, subId: null });
  return results;
}

function readableFromStructuredServer(results) {
  const out = [];
  for (const r of results) {
    const ans = r.ans || [];
    if (r.type === 1) {
      const i = parseInt(ans[0], 10);
      if (!Number.isNaN(i) && OPTION_LETTERS[i]) out.push(`Chọn ${OPTION_LETTERS[i]} (mục ${i + 1})`);
      else out.push(`Chọn mục ${ans[0]}`);
    } else if (r.type === 4) {
      ans.forEach((a) => out.push(String(a)));
    } else if (r.type === 13) {
      out.push(ans.map((a, i) => `C${i + 1}: ${a === "1" ? "Đúng" : "Sai"}`).join(" / "));
    } else if (r.type === 6) {
      out.push("Nối cột theo thứ tự: " + ans.join(", "));
    } else {
      ans.forEach((a) => out.push(String(a)));
    }
  }
  return out;
}

function buildQuestionServer(q, idx, sourceUrl = "") {
  const qid = String(q.id || q._id || "");
  const title = String(q.title || q.name || q.question_title || `Câu ${idx}`).trim();
  const qtype = q.q_type || q.type || q.type_question || null;
  let answers = null;
  let decHtml = null;
  let note = "";
  for (const field of QUESTION_FIELDS) {
    const val = q[field];
    if (typeof val !== "string" || !val.trim()) continue;
    const head = val.replace(/^\s+/, "")[0];
    decHtml = head === "<" || head === "{" ? val : decryptOlmServer(val);
    if (!decHtml) continue;
    answers = extractAnswersServer(decHtml);
    if (answers) break;
  }
  if (!answers) {
    const structured = findCorrectInfoServer(q);
    answers = readableFromStructuredServer(structured);
    if (answers.length) note = "Trích từ cấu trúc JSON";
  }
  if (!answers || !answers.length) {
    answers = ["Không tự động trích xuất được đáp án."];
    note = "Cần xem thủ công";
  }
  return { idx, qid: qid || null, title, qtype: qtype != null ? String(qtype) : null, answers, sourceUrl, decryptedHtml: decHtml, note };
}

function handleResponseServer(url, text) {
  if (!text || typeof text !== "string") return [];
  const looksJson = /^\s*[{[]/.test(text);
  if (!looksJson && url && !/(get-question|get-test)/i.test(url) && !text.includes("json_content") && !text.includes('"questions"')) return [];
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    return [];
  }
  let qlist;
  if (Array.isArray(data)) qlist = data;
  else if (data && typeof data === "object") {
    qlist = Array.isArray(data.questions)
      ? data.questions
      : Array.isArray(data.data)
        ? data.data
        : Array.isArray(data.data && data.data.questions)
          ? data.data.questions
          : [];
  } else return [];
  const questions = [];
  qlist.forEach((q, i) => {
    if (q && typeof q === "object") questions.push(buildQuestionServer(q, i + 1, url || ""));
  });
  return questions;
}

// ------------------------------------------------------------------ resolve: tu tim API cau hoi tu link bai tap
function parseIdsServer(urlText) {
  const ids = {};
  try {
    const u = new URL(urlText);
    const qp = u.searchParams;
    if (qp.get("i_c")) ids.id_courseware = qp.get("i_c");
    for (const k of ["id_cate", "id_courseware", "id_school", "id_group"]) {
      if (qp.get(k)) ids[k] = qp.get(k);
    }
  } catch {
    /* bo qua */
  }
  let m;
  if ((m = urlText.match(/\/lop\/[^/]+\.(\d+)/))) ids.id_group = m[1];
  if (!ids.id_cate && (m = urlText.match(/-(\d+)(?:\?|\/|#|$)/))) ids.id_cate = m[1];
  return ids;
}

function attachIds(url, ids) {
  if (!/(get-question|get-test)/i.test(url.pathname)) return;
  const q = url.searchParams;
  q.set("belongs", "1");
  if (ids.id_cate) q.set("id_cate", ids.id_cate);
  if (ids.id_courseware) {
    q.set("id_courseware", ids.id_courseware);
    q.set("i_c", ids.id_courseware);
  }
  if (ids.id_school) q.set("id_school", ids.id_school);
  if (ids.id_group) q.set("id_group", ids.id_group);
}

// Lay danh sach the bai tap that tu HTML trang lop hoc (loc rac, dedupe, lay nen mon/loai/diem).
const SUBJECT_RE = /(Địa lí|Địa lý|Tin học và Công nghệ|Tin học|Giáo dục Kinh tế và pháp luật|Giáo dục công dân|Kinh tế và pháp luật|Toán|Tiếng Anh|Ngữ văn|Văn|Lịch sử|Sử|Vật lý|Lý hóa?|Hóa học|Sinh học|Công nghệ|Âm nhạc|Mỹ thuật|Thể dục|Quốc phòng|Lý thuyết)/i;
const KIND_RE = /\[\s*(Luyện tập|Kiểm tra(?: PDF)?|Bài tập|Lý thuyết|Thuyết minh|Video|Bài giảng)\s*\]/i;
const SCORE_RE = /(\d+(?:[.,]\d+)?)\s*điểm/i;
const STATUS_RE = /(Đã hết hạn|Hết hạn|Đã hoàn thành|Hoàn thành|Đã làm|Đã xem|Chưa làm|Bài chưa làm)/i;

function cleanCardText(html) {
  return String(html || "")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function enrichExerciseCard(htmlBlock) {
  const text = cleanCardText(htmlBlock);
  const out = {};
  const km = text.match(KIND_RE);
  if (km) out.kind = km[1].trim();
  const sm = text.match(SCORE_RE);
  if (sm) out.score = `${sm[1]} điểm`;
  const tm = text.match(STATUS_RE);
  if (tm) out.status = tm[1].trim();
  const jm = text.match(SUBJECT_RE);
  if (jm) out.subject = jm[1].trim();
  return out;
}

function collectExerciseLinks(html) {
  const out = [];
  if (!html) return out;
  const re = /<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html))) {
    const norm = normalizeExerciseUrl(m[1]);
    if (!norm) continue;
    let title = cleanCardText(m[2]).slice(0, 140);
    if (/hướng dẫn/i.test(title)) continue; // loai the "Huong dan" khong phai bai tap
    // Lay ngu canh the bai (800 ky tu truoc + 500 sau) de doc nen mon / loai / diem.
    const block = html.slice(Math.max(0, m.index - 800), m.index + m[0].length + 500);
    const meta = enrichExerciseCard(block);
    if (title.length < 4) title = norm;
    out.push({ title, url: norm, ids: parseIdsServer(norm), ...meta });
  }
  return out;
}

function collectCandidates(html, ids) {
  const seen = new Set();
  const out = [];
  const push = (raw) => {
    try {
      const url = new URL(raw, BASE_URL + "/");
      if (!safeHost(url.href)) return;
      if (seen.has(url.href)) return;
      seen.add(url.href);
      attachIds(url, ids);
      out.push(url);
    } catch {
      /* bo qua */
    }
  };
  QUESTION_ENDPOINTS_GET.forEach(push);
  if (html) {
    let m;
    const reAbs = /https?:\/\/[^\s"'<>]*olm\.vn[^\s"'<>]*/gi;
    while ((m = reAbs.exec(html))) push(m[0].replace(/[).,;}\]]+$/, ""));
    const reRel = /\/(?:course|api|question)[\/\w-]*(?:get-question|get-test)[\w/?=&.-]*/gi;
    while ((m = reRel.exec(html))) push(m[0]);
  }
  return out;
}

// Lay danh sach bai tap cua dung tai khoan dang nhap tu /lop-hoc-cua-toi (quet ca cac trang phan trang).
async function classExercisesHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  const jar = Object.assign({}, p.cookies && typeof p.cookies === "object" ? p.cookies : {});
  if (typeof p.cookie === "string") Object.assign(jar, parseCookieString(p.cookie));
  if (!hasSessionCookie(jar)) {
    return sendJson(res, 200, { ok: false, code: "missing_session", exercises: [], message: "Thiếu phiên đăng nhập (user/access_token)." });
  }
  await warmup(jar);
  rememberJar(jar);

  const base = BASE_URL + "/lop-hoc-cua-toi";
  const out = [];
  const seen = new Set();
  const statuses = [];
  let blocked = false;
  let pagesScanned = 0;
  let emptyRun = 0;

  const collectFrom = (html) => {
    collectExerciseLinks(html).forEach((e) => {
      if (/hướng dẫn/i.test(e.title || "")) return; // loai the huong dan, khong phai bai tap
      if (seen.has(e.url)) return;
      seen.add(e.url);
      out.push(e);
    });
  };

  // Quet trang 1, cac trang ?page=N toi da 12, co giua delay nho giong nguoi doc (chong chan 403).
  const pagesToScan = [1];
  for (let pg = 2; pg <= 12; pg += 1) pagesToScan.push(pg);
  for (const pg of pagesToScan) {
    const url = pg === 1 ? base : `${base}?page=${pg}`;
    const r = await upstreamRetry(url, {
      cookie: serializeCookie(jar),
      referer: pg === 1 ? BASE_URL + "/" : base,
      redirect: "follow",
      secFetch: { site: "same-origin", mode: "navigate", dest: "document" },
    });
    mergeSetCookie(jar, r.setCookie);
    rememberJar(jar);
    pagesScanned += 1;
    statuses.push({ url, status: r.status, blocked: r.blocked });
    if (r.blocked || r.status === 403 || r.error || typeof r.body !== "string") {
      blocked = true;
      break;
    }
    const before = seen.size;
    collectFrom(r.body);
    if (seen.size === before) {
      emptyRun += 1;
      if (emptyRun >= 2) break; // 2 trang lien tiep khong co bai => het phan trang
    } else {
      emptyRun = 0;
    }
    if (pg < pagesToScan.length) await sleep(750 + Math.random() * 1250);
  }

  sendJson(res, 200, {
    ok: out.length > 0,
    code: out.length ? "ok" : blocked ? "cf_blocked" : "no_exercises",
    blocked,
    exercises: out,
    pagesScanned,
    total: out.length,
    statuses,
    cookies: jar,
    message: out.length
      ? `Tải được ${out.length} bài tập qua ${pagesScanned} trang của tài khoản.`
      : blocked
        ? "Cloudflare chặn server tải trang lớp; mở OLM tab thật (script tự quét toàn bộ danh sách rồi đẩy vào app)."
        : "Chưa nhận diện thẻ bài tập trên trang lớp.",
  });
}

async function resolveHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  if (!p || typeof p !== "object" || typeof p.url !== "string") {
    return sendJson(res, 400, { ok: false, code: "bad_json", message: "Thiếu url trong body JSON." });
  }
  if (!safeHost(p.url)) {
    return sendJson(res, 400, { ok: false, code: "bad_host", message: "url phải thuộc tên miền *.olm.vn.", url: p.url });
  }

  const jar = Object.assign({}, p.cookies || {});
  await warmup(jar);
  const log = [];

  const r = await upstreamRetry(p.url, {
    cookie: serializeCookie(jar),
    referer: p.referer || BASE_URL + "/",
    redirect: "follow",
    secFetch: { site: "same-origin", mode: "navigate", dest: "document" },
  });
  mergeSetCookie(jar, r.setCookie);
  log.push({ url: p.url, status: r.status, code: r.code, blocked: r.blocked });

  let questions = [];
  if (r.body && !r.error && !r.blocked) {
    if (/^\s*[{[]/.test(r.body)) questions = handleResponseServer(p.url, r.body);
    if (!questions.length) {
      const ids = parseIdsServer(p.url);
      const candidates = collectCandidates(r.body, ids);
      for (const c of candidates) {
        if (questions.length) break;
        const cr = await upstreamRetry(c.href, {
          cookie: serializeCookie(jar),
          referer: p.url,
          xhr: true,
          redirect: "follow",
        });
        mergeSetCookie(jar, cr.setCookie);
        log.push({ url: c.href, status: cr.status, code: cr.code, blocked: cr.blocked });
        if (cr.blocked || cr.error || typeof cr.body !== "string") continue;
        const qs = handleResponseServer(c.href, cr.body);
        if (qs.length) {
          questions = qs;
          break;
        }
      }
    }
  }

  const blocked = log.some((l) => l.blocked);
  sendJson(res, 200, {
    ok: questions.length > 0,
    blocked,
    code: questions.length > 0 ? "ok" : blocked ? "cf_blocked" : "no_questions",
    message:
      questions.length > 0
        ? `Tìm thấy ${questions.length} câu hỏi kèm đáp án.`
        : blocked
          ? "Cloudflare chặn một số request từ máy chủ. Dùng Nạp file HAR hoặc Dán JSON response (panel trái)."
          : "Chưa khớp API câu hỏi trên trang này; thử HAR/JSON response.",
    sourceUrl: p.url,
    candidates: log,
    questions,
    cookies: jar,
  });
}

// ------------------------------------------------------------------ fetch proxy thong thuong
async function fetchHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  if (!p || typeof p !== "object" || typeof p.url !== "string") {
    return sendJson(res, 400, { ok: false, code: "bad_json", message: "Thiếu url trong body JSON." });
  }
  if (!safeHost(p.url)) {
    return sendJson(res, 400, { ok: false, code: "bad_host", message: "url phải thuộc tên miền *.olm.vn.", url: p.url });
  }
  const method = (p.method || "GET").toUpperCase();
  if (!["GET", "POST"].includes(method)) {
    return sendJson(res, 400, { ok: false, code: "bad_method", message: "method chỉ hỗ trợ GET/POST." });
  }
  const jar = Object.assign({}, p.cookies || {});
  const r = await upstreamRetry(p.url, {
    method,
    cookie: serializeCookie(jar),
    referer: p.referer || BASE_URL + "/",
    origin: p.origin || undefined,
    form: typeof p.body === "string" ? p.body : undefined,
    json: p.body && typeof p.body === "object" ? p.body : undefined,
    xhr: p.xhr !== false,
    redirect: "follow",
  });
  mergeSetCookie(jar, r.setCookie);
  sendJson(res, 200, {
    ok: !r.blocked && r.status < 400 && !r.error,
    code: r.error ? "network_error" : r.blocked ? "cf_blocked" : r.status >= 400 ? "http_error" : "ok",
    blocked: r.blocked,
    status: r.status,
    finalUrl: r.finalUrl,
    contentType: r.contentType,
    body: (r.body || "").slice(0, MAX_BODY),
    setCookie: r.setCookie,
    cookies: jar,
    error: r.error || undefined,
  });
}

async function healthHandler(req, res) {
  sendJson(res, 200, {
    ok: true,
    service: "olm-web-v4.0.0",
    code: "ok",
    node: process.version,
    platform: process.env.VERCEL ? "vercel" : "local",
    time: new Date().toISOString(),
    endpoints: [
      "POST /api/claim",
      "POST /api/login",
      "POST /api/resolve",
      "POST /api/class-exercises",
      "POST /api/fetch",
      "POST /api/import-questions",
      "POST /api/import-exercises",
      "POST /api/client/hello",
      "POST /api/client/exercises",
      "POST /api/client/questions",
      "POST /api/client/status",
      "POST /api/client/select",
      "GET /api/client/poll",
      "GET /api/import-queue",
      "GET /api/health",
    ],
  });
}

// ------------------------------------------------------------------ hang cho du lieu tu userscript (cau hoi / bai tap)
const queue = [];
const QUEUE_TTL_MS = 20 * 60 * 1000;
function pushQueue(kind, payload) {
  const now = Date.now();
  for (let i = queue.length - 1; i >= 0; i -= 1) if (now - queue[i].ts > QUEUE_TTL_MS) queue.splice(i, 1);
  if (queue.length > 300) queue.shift();
  queue.push({ ts: now, kind, payload });
}

async function importQuestionsHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  const questions = Array.isArray(p && p.questions) ? p.questions : [];
  if (!questions.length) return sendJson(res, 200, { ok: false, code: "empty_questions", received: 0 });
  pushQueue("questions", { questions, sourceUrl: p.sourceUrl || "", count: questions.length });
  sendJson(res, 200, { ok: true, code: "ok", received: questions.length, total: queue.length });
}

function cleanExercises(raw) {
  const clean = [];
  const seen = new Set();
  (Array.isArray(raw) ? raw : []).forEach((ex) => {
    const norm = normalizeExerciseUrl(ex && ex.url);
    if (!norm || seen.has(norm)) return;
    if (/hướng dẫn/i.test(String((ex && ex.title) || ""))) return; // bo the huong dan, khong phai bai tap
    seen.add(norm);
    clean.push({
      title: String((ex && ex.title) || norm).trim().slice(0, 140),
      url: norm,
      ids: parseIdsServer(norm),
      subject: ex && ex.subject ? String(ex.subject).slice(0, 40) : null,
      kind: ex && ex.kind ? String(ex.kind).slice(0, 40) : null,
      score: ex && ex.score ? String(ex.score).slice(0, 30) : null,
      status: ex && ex.status ? String(ex.status).slice(0, 30) : null,
    });
  });
  return clean;
}

async function importExercisesHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  const clean = cleanExercises(p && p.exercises);
  if (!clean.length) {
    return sendJson(res, 200, { ok: false, code: "empty_exercises", received: Array.isArray(p && p.exercises) ? p.exercises.length : 0, kept: 0, message: "Không có link bài tập hợp lệ (đã lọc link ngoài/social/proxy)." });
  }
  pushQueue("exercises", { exercises: clean });
  sendJson(res, 200, { ok: true, code: "ok", kept: clean.length });
}

async function importQueueHandler(req, res) {
  const u = new URL(req.url, "http://localhost");
  const since = Number(u.searchParams.get("since") || 0);
  const items = queue.filter((q) => q.ts > since).map((q) => ({ ts: q.ts, kind: q.kind, payload: q.payload }));
  sendJson(res, 200, { ok: true, items, serverTime: Date.now() });
}

// ------------------------------------------------------------------ kenh client APK WebView (chi doc: xem bai, bat dap an doi chieu)
const clientState = { online: false, profile: null, cookies: {}, ts: 0, lastEvent: null, exercises: [] };
let pendingOpen = null; // {url,title,ts} — server gui lenh mo bai cho APK

async function clientHelloHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  const jar = Object.assign({}, p && p.cookies && typeof p.cookies === "object" ? p.cookies : {});
  if (typeof (p && p.cookie) === "string") Object.assign(jar, parseCookieString(p.cookie));
  if (Object.keys(jar).length) {
    rememberJar(jar);
    clientState.cookies = jar;
  }
  clientState.online = true;
  clientState.ts = Date.now();
  clientState.profile = (p && p.profile) || profileFromJar(jar) || clientState.profile;
  pushQueue("client", { event: "hello", profile: clientState.profile, ts: clientState.ts });
  sendJson(res, 200, {
    ok: true,
    code: "client_online",
    message: "APK client đã kết nối; phiên OLM đã nhận.",
    serverTime: clientState.ts,
    pendingOpen,
    exercises: clientState.exercises.slice(0, 300),
  });
}

async function clientExercisesHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  const clean = cleanExercises(p && p.exercises);
  clientState.exercises = clean;
  if (clean.length) pushQueue("exercises", { exercises: clean, from: "client" });
  sendJson(res, 200, { ok: clean.length > 0, code: clean.length ? "ok" : "empty_exercises", kept: clean.length, total: clean.length });
}

async function clientQuestionsHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  const questions = Array.isArray(p && p.questions) ? p.questions : [];
  if (!questions.length) return sendJson(res, 200, { ok: false, code: "empty_questions", received: 0 });
  pushQueue("questions", { questions, sourceUrl: p.sourceUrl || "", count: questions.length, from: "client" });
  sendJson(res, 200, { ok: true, code: "ok", received: questions.length, count: questions.length });
}

async function clientStatusHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  const event = String((p && p.event) || "status").slice(0, 40);
  clientState.lastEvent = { event, url: (p && p.url) || "", title: (p && p.title) || "", count: Number(p && p.count) || 0, ts: Date.now() };
  if (event === "opened" && pendingOpen && pendingOpen.url === clientState.lastEvent.url) pendingOpen = null;
  pushQueue("client", clientState.lastEvent);
  sendJson(res, 200, { ok: true, code: "ok", event, ts: clientState.lastEvent.ts });
}

async function clientSelectHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  if (!p || typeof p.url !== "string" || !safeHost(p.url)) {
    return sendJson(res, 400, { ok: false, code: "bad_host", message: "URL bài tập phải thuộc *.olm.vn." });
  }
  pendingOpen = { url: p.url, title: String(p.title || p.url).slice(0, 140), ts: Date.now() };
  sendJson(res, 200, { ok: true, code: "ok", pendingOpen, message: "Đã gửi lệnh mở bài tới APK client." });
}

async function clientPollHandler(req, res) {
  const u = new URL(req.url, "http://localhost");
  const since = Number(u.searchParams.get("since") || 0);
  sendJson(res, 200, {
    ok: true,
    online: clientState.online,
    profile: clientState.profile,
    ts: clientState.ts,
    lastEvent: clientState.lastEvent,
    pendingOpen: pendingOpen && pendingOpen.ts > since ? pendingOpen : null,
    serverTime: Date.now(),
  });
}


// ------------------------------------------------------------------ assets
const ASSETS = {
  "/": {
    "type": "text/html; charset=utf-8",
    "body": "<!DOCTYPE html>\n<html lang=\"vi\">\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <title>OLM Web — Đề &amp; Đáp án</title>\n  <link rel=\"icon\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath fill='%230b63ce' d='M12 3 1 8l11 5 9-4.09V17h2V8L12 3zm-7 9.25V17c0 1.66 3.13 3 7 3s7-1.34 7-3v-4.75l-7 3.18-7-3.18z'/%3E%3C/svg%3E\">\n  <link rel=\"stylesheet\" href=\"/css/styles.css\">\n</head>\n<body>\n<div id=\"app\">\n\n  <!-- ================= View: Đăng nhập (mã 10 ký tự) ================= -->\n  <section id=\"view-login\" class=\"login-view\">\n    <div class=\"login-card\">\n      <div class=\"brand\">\n        <svg viewBox=\"0 0 24 24\" width=\"34\" height=\"34\" aria-hidden=\"true\"><path fill=\"#0b63ce\" d=\"M12 3 1 8l11 5 9-4.09V17h2V8L12 3zm-7 9.25V17c0 1.66 3.13 3 7 3s7-1.34 7-3v-4.75l-7 3.18-7-3.18z\"/></svg>\n        <div>\n          <h1>OLM Web</h1>\n          <p>Đề bài &amp; đáp án tài khoản của bạn</p>\n        </div>\n      </div>\n\n      <form id=\"form-code\" class=\"tab-panel active\" novalidate>\n        <label class=\"field\">\n          <span>Mã 10 ký tự (từ script OLM Cookie Grabber)</span>\n          <input id=\"in-code\" type=\"text\" maxlength=\"10\" autocomplete=\"off\" spellcheck=\"false\"\n                 placeholder=\"VD: K7X2M9QA4T\" class=\"code-input\">\n        </label>\n        <button type=\"submit\" class=\"btn primary block\">Lấy cookie &amp; vào học</button>\n        <ol class=\"claim-steps\">\n          <li>Cài script <b>olm-cookie-grabber.user.js</b> (Violentmonkey/Tampermonkey) rồi mở <b>olm.vn</b>, đăng nhập như bình thường.</li>\n          <li>Panel script góc dưới hiện mã <b>10 ký tự</b> → bấm <b>Sao chép mã</b>.</li>\n          <li>Dán mã vào ô trên → bấm <b>Lấy cookie &amp; vào học</b> (mã sống 30 phút).</li>\n        </ol>\n      </form>\n\n      <details class=\"adv-cookie\">\n        <summary>Không dùng script? Nạp cookie thủ công</summary>\n        <form id=\"form-cookie\" novalidate>\n          <label class=\"field\">\n            <span>Chuỗi Cookie của phiên đã đăng nhập</span>\n            <textarea id=\"in-cookie\" rows=\"5\" placeholder=\"access_token=…; refresh_token=…; user=…\"></textarea>\n          </label>\n          <button type=\"submit\" class=\"btn small block\">Nạp cookie thủ công</button>\n          <p class=\"hint\">Đăng nhập olm.vn → F12 → <b>Network</b> → request bất kỳ tới <b>olm.vn</b> → copy header <b>Cookie</b>; cần có <b>user</b> hoặc <b>access_token</b>.</p>\n        </form>\n      </details>\n\n      <div id=\"login-status\" class=\"status-box hidden\"></div>\n\n      <details class=\"why-cookie\">\n        <summary>Vì sao dùng mã / cookie?</summary>\n        <p>OLM đặt Cloudflare chặn đăng nhập trực tiếp từ máy chủ. Script chạy ngay trên trình duyệt đã đăng nhập sẽ lấy phiên ổn định; mã 10 ký tự chỉ là khóa tạm (30 phút) để web app dùng lại cookie, cookie không lưu trên server. Khi gọi đề bị chặn 403, dùng “Nạp file HAR” hoặc “Dán JSON response”.</p>\n      </details>\n    </div>\n  </section>\n\n  <!-- ================= View: Ứng dụng ================= -->\n  <section id=\"view-app\" class=\"app-view hidden\">\n    <header class=\"topbar\">\n      <div class=\"brand-mini\">\n        <svg viewBox=\"0 0 24 24\" width=\"22\" height=\"22\" aria-hidden=\"true\"><path fill=\"#0b63ce\" d=\"M12 3 1 8l11 5 9-4.09V17h2V8L12 3zm-7 9.25V17c0 1.66 3.13 3 7 3s7-1.34 7-3v-4.75l-7 3.18-7-3.18z\"/></svg>\n        <span>OLM Web</span>\n      </div>\n      <div class=\"topbar-right\">\n        <span id=\"user-chip\" class=\"user-chip\"></span>\n        <button id=\"btn-logout\" class=\"btn ghost small\">Đăng xuất</button>\n      </div>\n    </header>\n\n    <main class=\"layout\">\n      <aside class=\"side\">\n        <div class=\"panel\">\n          <h2>Bài tập của tôi</h2>\n          <button id=\"btn-fetch-list\" class=\"btn primary small block\">\n            <svg viewBox=\"0 0 24 24\" width=\"15\" height=\"15\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M12 16l-6-6h12z\"/></svg>\n            Tải danh sách bài tập lớp học\n          </button>\n          <div class=\"row\">\n            <button id=\"btn-pull-queue\" class=\"btn small\">Lấy đáp án mới</button>\n          </div>\n          <p class=\"hint\" id=\"list-hint\">Tải toàn bộ bài tập của tài khoản (nhiều trang). Bấm “Mở bài &amp; bắt đáp án” để hook câu hỏi + đáp án.</p>\n          <form id=\"form-add-link\" class=\"add-link\" novalidate>\n            <input id=\"in-exercise-url\" type=\"url\" placeholder=\"Dán link bài tập OLM… (tự tìm đề + đáp án)\" inputmode=\"url\">\n            <button type=\"submit\" class=\"btn small\">Thêm &amp; tìm đề</button>\n          </form>\n          <div id=\"exercise-list\" class=\"exercise-list\"></div>\n        </div>\n\n        <div class=\"panel\">\n          <h2>Kết nối APK client (WebView OLM)</h2>\n          <div id=\"client-status\" class=\"client-status\">Chưa có APK kết nối.</div>\n          <div class=\"row\">\n            <button id=\"btn-client-refresh\" class=\"btn small\">Làm mới kết nối</button>\n          </div>\n          <p class=\"hint\">APK mở olm.vn ở chế độ <b>chỉ xem</b> bằng cookie phiên; tự gửi danh sách bài tập, câu hỏi + đáp án về đây. Công cụ không tự nộp bài, không chỉnh điểm/thời gian làm bài.</p>\n        </div>\n\n        <div class=\"panel\">\n          <h2>Công cụ lấy đề (khi bị Cloudflare chặn)</h2>\n          <div class=\"tool-grid\">\n            <button id=\"btn-har\" class=\"tool-btn\">\n              <svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6zm2 16H8v-2h8v2zm0-4H8v-2h8v2zm-3-9.5V9h5.5L13 4.5z\"/></svg>\n              Nạp file HAR\n            </button>\n            <button id=\"btn-paste\" class=\"tool-btn\">\n              <svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M19 3h-4.18C14.4 1.84 13.3 1 12 1s-2.4.84-2.82 2H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V5a2 2 0 0 0-2-2zm-7 0c.55 0 1 .45 1 1s-.45 1-1 1-1-.45-1-1 .45-1 1-1zm2 14H7v-2h7v2zm3-4H7v-2h10v2zm0-4H7V7h10v2z\"/></svg>\n              Dán JSON response\n            </button>\n            <button id=\"btn-decode\" class=\"tool-btn\">\n              <svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M15.73 3H8.27L3 8.27v7.46L8.27 21h7.46L21 15.73V8.27L15.73 3zM12 17.3c-.72 0-1.3-.58-1.3-1.3s.58-1.3 1.3-1.3 1.3.58 1.3 1.3-.58 1.3-1.3 1.3zm1-4.3h-2V7h2v6z\"/></svg>\n              Giải mã chuỗi\n            </button>\n          </div>\n          <input type=\"file\" id=\"file-har\" accept=\".har,application/json\" class=\"hidden\">\n        </div>\n      </aside>\n\n      <section class=\"content\">\n        <div id=\"notice\" class=\"notice hidden\"></div>\n\n        <div id=\"question-toolbar\" class=\"q-toolbar hidden\">\n          <span id=\"q-count\" class=\"q-count\"></span>\n          <div class=\"row\">\n            <button class=\"btn small\" data-export=\"txt\">TXT</button>\n            <button class=\"btn small\" data-export=\"json\">JSON</button>\n            <button class=\"btn small\" data-export=\"html\">HTML</button>\n          </div>\n        </div>\n\n        <div id=\"question-list\" class=\"question-list\"></div>\n\n        <div id=\"empty-state\" class=\"empty-state\">\n          <h2>Chưa có câu hỏi nào</h2>\n          <ol>\n            <li>Đăng nhập bằng <b>mã 10 ký tự</b> từ script (hoặc cookie thủ công).</li>\n            <li>Dán link bài tập OLM vào ô trên rồi bấm <b>Thêm &amp; tìm đề</b> — hệ thống tự tìm API câu hỏi và giải mã đáp án.</li>\n            <li>Đăng nhập xong app tự tải <b>toàn bộ bài tập của tài khoản</b> (mọi trang). Bấm <b>Mở bài &amp; bắt đáp án</b> trên thẻ.</li>\n            <li>Khi mở bài trong trình duyệt thật, script tự chặn API câu hỏi + đáp án và hiển thị ở đây; bấm <b>Lấy đáp án mới</b> nếu cần làm mới.</li>\n            <li>Nếu máy chủ bị Cloudflare chặn (403), dùng <b>Nạp file HAR</b> hoặc <b>Dán JSON response</b> ở panel trái.</li>\n          </ol>\n        </div>\n      </section>\n    </main>\n  </section>\n\n  <!-- ================= Modal công cụ ================= -->\n  <div id=\"modal\" class=\"modal hidden\">\n    <div class=\"modal-card\">\n      <header class=\"modal-head\">\n        <h3 id=\"modal-title\"></h3>\n        <button id=\"modal-close\" class=\"icon-btn\" aria-label=\"Đóng\">×</button>\n      </header>\n      <div id=\"modal-body\" class=\"modal-body\"></div>\n    </div>\n  </div>\n</div>\n\n<div id=\"toast\" class=\"toast hidden\"></div>\n\n<script type=\"module\" src=\"/js/app.js\"></script>\n</body>\n</html>\n"
  },
  "/index.html": {
    "type": "text/html; charset=utf-8",
    "body": "<!DOCTYPE html>\n<html lang=\"vi\">\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <title>OLM Web — Đề &amp; Đáp án</title>\n  <link rel=\"icon\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath fill='%230b63ce' d='M12 3 1 8l11 5 9-4.09V17h2V8L12 3zm-7 9.25V17c0 1.66 3.13 3 7 3s7-1.34 7-3v-4.75l-7 3.18-7-3.18z'/%3E%3C/svg%3E\">\n  <link rel=\"stylesheet\" href=\"/css/styles.css\">\n</head>\n<body>\n<div id=\"app\">\n\n  <!-- ================= View: Đăng nhập (mã 10 ký tự) ================= -->\n  <section id=\"view-login\" class=\"login-view\">\n    <div class=\"login-card\">\n      <div class=\"brand\">\n        <svg viewBox=\"0 0 24 24\" width=\"34\" height=\"34\" aria-hidden=\"true\"><path fill=\"#0b63ce\" d=\"M12 3 1 8l11 5 9-4.09V17h2V8L12 3zm-7 9.25V17c0 1.66 3.13 3 7 3s7-1.34 7-3v-4.75l-7 3.18-7-3.18z\"/></svg>\n        <div>\n          <h1>OLM Web</h1>\n          <p>Đề bài &amp; đáp án tài khoản của bạn</p>\n        </div>\n      </div>\n\n      <form id=\"form-code\" class=\"tab-panel active\" novalidate>\n        <label class=\"field\">\n          <span>Mã 10 ký tự (từ script OLM Cookie Grabber)</span>\n          <input id=\"in-code\" type=\"text\" maxlength=\"10\" autocomplete=\"off\" spellcheck=\"false\"\n                 placeholder=\"VD: K7X2M9QA4T\" class=\"code-input\">\n        </label>\n        <button type=\"submit\" class=\"btn primary block\">Lấy cookie &amp; vào học</button>\n        <ol class=\"claim-steps\">\n          <li>Cài script <b>olm-cookie-grabber.user.js</b> (Violentmonkey/Tampermonkey) rồi mở <b>olm.vn</b>, đăng nhập như bình thường.</li>\n          <li>Panel script góc dưới hiện mã <b>10 ký tự</b> → bấm <b>Sao chép mã</b>.</li>\n          <li>Dán mã vào ô trên → bấm <b>Lấy cookie &amp; vào học</b> (mã sống 30 phút).</li>\n        </ol>\n      </form>\n\n      <details class=\"adv-cookie\">\n        <summary>Không dùng script? Nạp cookie thủ công</summary>\n        <form id=\"form-cookie\" novalidate>\n          <label class=\"field\">\n            <span>Chuỗi Cookie của phiên đã đăng nhập</span>\n            <textarea id=\"in-cookie\" rows=\"5\" placeholder=\"access_token=…; refresh_token=…; user=…\"></textarea>\n          </label>\n          <button type=\"submit\" class=\"btn small block\">Nạp cookie thủ công</button>\n          <p class=\"hint\">Đăng nhập olm.vn → F12 → <b>Network</b> → request bất kỳ tới <b>olm.vn</b> → copy header <b>Cookie</b>; cần có <b>user</b> hoặc <b>access_token</b>.</p>\n        </form>\n      </details>\n\n      <div id=\"login-status\" class=\"status-box hidden\"></div>\n\n      <details class=\"why-cookie\">\n        <summary>Vì sao dùng mã / cookie?</summary>\n        <p>OLM đặt Cloudflare chặn đăng nhập trực tiếp từ máy chủ. Script chạy ngay trên trình duyệt đã đăng nhập sẽ lấy phiên ổn định; mã 10 ký tự chỉ là khóa tạm (30 phút) để web app dùng lại cookie, cookie không lưu trên server. Khi gọi đề bị chặn 403, dùng “Nạp file HAR” hoặc “Dán JSON response”.</p>\n      </details>\n    </div>\n  </section>\n\n  <!-- ================= View: Ứng dụng ================= -->\n  <section id=\"view-app\" class=\"app-view hidden\">\n    <header class=\"topbar\">\n      <div class=\"brand-mini\">\n        <svg viewBox=\"0 0 24 24\" width=\"22\" height=\"22\" aria-hidden=\"true\"><path fill=\"#0b63ce\" d=\"M12 3 1 8l11 5 9-4.09V17h2V8L12 3zm-7 9.25V17c0 1.66 3.13 3 7 3s7-1.34 7-3v-4.75l-7 3.18-7-3.18z\"/></svg>\n        <span>OLM Web</span>\n      </div>\n      <div class=\"topbar-right\">\n        <span id=\"user-chip\" class=\"user-chip\"></span>\n        <button id=\"btn-logout\" class=\"btn ghost small\">Đăng xuất</button>\n      </div>\n    </header>\n\n    <main class=\"layout\">\n      <aside class=\"side\">\n        <div class=\"panel\">\n          <h2>Bài tập của tôi</h2>\n          <button id=\"btn-fetch-list\" class=\"btn primary small block\">\n            <svg viewBox=\"0 0 24 24\" width=\"15\" height=\"15\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M12 16l-6-6h12z\"/></svg>\n            Tải danh sách bài tập lớp học\n          </button>\n          <div class=\"row\">\n            <button id=\"btn-pull-queue\" class=\"btn small\">Lấy đáp án mới</button>\n          </div>\n          <p class=\"hint\" id=\"list-hint\">Tải toàn bộ bài tập của tài khoản (nhiều trang). Bấm “Mở bài &amp; bắt đáp án” để hook câu hỏi + đáp án.</p>\n          <form id=\"form-add-link\" class=\"add-link\" novalidate>\n            <input id=\"in-exercise-url\" type=\"url\" placeholder=\"Dán link bài tập OLM… (tự tìm đề + đáp án)\" inputmode=\"url\">\n            <button type=\"submit\" class=\"btn small\">Thêm &amp; tìm đề</button>\n          </form>\n          <div id=\"exercise-list\" class=\"exercise-list\"></div>\n        </div>\n\n        <div class=\"panel\">\n          <h2>Kết nối APK client (WebView OLM)</h2>\n          <div id=\"client-status\" class=\"client-status\">Chưa có APK kết nối.</div>\n          <div class=\"row\">\n            <button id=\"btn-client-refresh\" class=\"btn small\">Làm mới kết nối</button>\n          </div>\n          <p class=\"hint\">APK mở olm.vn ở chế độ <b>chỉ xem</b> bằng cookie phiên; tự gửi danh sách bài tập, câu hỏi + đáp án về đây. Công cụ không tự nộp bài, không chỉnh điểm/thời gian làm bài.</p>\n        </div>\n\n        <div class=\"panel\">\n          <h2>Công cụ lấy đề (khi bị Cloudflare chặn)</h2>\n          <div class=\"tool-grid\">\n            <button id=\"btn-har\" class=\"tool-btn\">\n              <svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6zm2 16H8v-2h8v2zm0-4H8v-2h8v2zm-3-9.5V9h5.5L13 4.5z\"/></svg>\n              Nạp file HAR\n            </button>\n            <button id=\"btn-paste\" class=\"tool-btn\">\n              <svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M19 3h-4.18C14.4 1.84 13.3 1 12 1s-2.4.84-2.82 2H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V5a2 2 0 0 0-2-2zm-7 0c.55 0 1 .45 1 1s-.45 1-1 1-1-.45-1-1 .45-1 1-1zm2 14H7v-2h7v2zm3-4H7v-2h10v2zm0-4H7V7h10v2z\"/></svg>\n              Dán JSON response\n            </button>\n            <button id=\"btn-decode\" class=\"tool-btn\">\n              <svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M15.73 3H8.27L3 8.27v7.46L8.27 21h7.46L21 15.73V8.27L15.73 3zM12 17.3c-.72 0-1.3-.58-1.3-1.3s.58-1.3 1.3-1.3 1.3.58 1.3 1.3-.58 1.3-1.3 1.3zm1-4.3h-2V7h2v6z\"/></svg>\n              Giải mã chuỗi\n            </button>\n          </div>\n          <input type=\"file\" id=\"file-har\" accept=\".har,application/json\" class=\"hidden\">\n        </div>\n      </aside>\n\n      <section class=\"content\">\n        <div id=\"notice\" class=\"notice hidden\"></div>\n\n        <div id=\"question-toolbar\" class=\"q-toolbar hidden\">\n          <span id=\"q-count\" class=\"q-count\"></span>\n          <div class=\"row\">\n            <button class=\"btn small\" data-export=\"txt\">TXT</button>\n            <button class=\"btn small\" data-export=\"json\">JSON</button>\n            <button class=\"btn small\" data-export=\"html\">HTML</button>\n          </div>\n        </div>\n\n        <div id=\"question-list\" class=\"question-list\"></div>\n\n        <div id=\"empty-state\" class=\"empty-state\">\n          <h2>Chưa có câu hỏi nào</h2>\n          <ol>\n            <li>Đăng nhập bằng <b>mã 10 ký tự</b> từ script (hoặc cookie thủ công).</li>\n            <li>Dán link bài tập OLM vào ô trên rồi bấm <b>Thêm &amp; tìm đề</b> — hệ thống tự tìm API câu hỏi và giải mã đáp án.</li>\n            <li>Đăng nhập xong app tự tải <b>toàn bộ bài tập của tài khoản</b> (mọi trang). Bấm <b>Mở bài &amp; bắt đáp án</b> trên thẻ.</li>\n            <li>Khi mở bài trong trình duyệt thật, script tự chặn API câu hỏi + đáp án và hiển thị ở đây; bấm <b>Lấy đáp án mới</b> nếu cần làm mới.</li>\n            <li>Nếu máy chủ bị Cloudflare chặn (403), dùng <b>Nạp file HAR</b> hoặc <b>Dán JSON response</b> ở panel trái.</li>\n          </ol>\n        </div>\n      </section>\n    </main>\n  </section>\n\n  <!-- ================= Modal công cụ ================= -->\n  <div id=\"modal\" class=\"modal hidden\">\n    <div class=\"modal-card\">\n      <header class=\"modal-head\">\n        <h3 id=\"modal-title\"></h3>\n        <button id=\"modal-close\" class=\"icon-btn\" aria-label=\"Đóng\">×</button>\n      </header>\n      <div id=\"modal-body\" class=\"modal-body\"></div>\n    </div>\n  </div>\n</div>\n\n<div id=\"toast\" class=\"toast hidden\"></div>\n\n<script type=\"module\" src=\"/js/app.js\"></script>\n</body>\n</html>\n"
  },
  "/css/styles.css": {
    "type": "text/css; charset=utf-8",
    "body": "/* OLM Web — giao diện */\n:root {\n  --bg: #f3f6fb;\n  --card: #ffffff;\n  --ink: #1d2433;\n  --muted: #5c6779;\n  --line: #e3e8f0;\n  --primary: #0b63ce;\n  --primary-dark: #084a9c;\n  --primary-soft: #e8f2fc;\n  --success: #0a7d33;\n  --success-soft: #e7f6ec;\n  --warning: #b25c00;\n  --warning-soft: #fdf2e2;\n  --danger: #c0392b;\n  --radius: 14px;\n  --shadow: 0 1px 4px rgba(16, 42, 82, 0.08);\n}\n\n* { box-sizing: border-box; }\nhtml, body { margin: 0; padding: 0; }\nbody {\n  font-family: system-ui, -apple-system, \"Segoe UI\", Roboto, \"Helvetica Neue\", Arial, sans-serif;\n  background: var(--bg);\n  color: var(--ink);\n  line-height: 1.5;\n  font-size: 15px;\n}\n.hidden { display: none !important; }\nbutton { font-family: inherit; }\n\n/* ---------------- Nút ---------------- */\n.btn {\n  display: inline-flex; align-items: center; gap: 6px;\n  border: 1px solid var(--line); background: #fff; color: var(--ink);\n  padding: 9px 14px; border-radius: 10px; cursor: pointer;\n  font-size: 14px; font-weight: 600; text-decoration: none;\n  transition: background .15s, border-color .15s, color .15s;\n}\n.btn:hover { border-color: var(--primary); color: var(--primary); }\n.btn.primary { background: var(--primary); border-color: var(--primary); color: #fff; }\n.btn.primary:hover { background: var(--primary-dark); color: #fff; }\n.btn.ghost { background: transparent; }\n.btn.small { padding: 6px 10px; font-size: 13px; border-radius: 8px; }\n.btn.block { width: 100%; justify-content: center; }\n.btn:disabled { opacity: .55; cursor: not-allowed; }\n.icon-btn {\n  border: none; background: transparent; font-size: 22px; line-height: 1;\n  color: var(--muted); cursor: pointer; padding: 4px 8px; border-radius: 8px;\n}\n.icon-btn:hover { background: var(--bg); color: var(--ink); }\n\n/* ---------------- Đăng nhập ---------------- */\n.login-view { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; }\n.login-card {\n  width: 100%; max-width: 470px; background: var(--card);\n  border: 1px solid var(--line); border-radius: var(--radius);\n  box-shadow: var(--shadow); padding: 28px;\n}\n.brand { display: flex; gap: 14px; align-items: center; margin-bottom: 20px; }\n.brand h1 { font-size: 22px; margin: 0; }\n.brand p { margin: 2px 0 0; color: var(--muted); font-size: 13px; }\n\n.tabs { display: flex; background: var(--bg); border-radius: 10px; padding: 4px; margin-bottom: 18px; }\n.tab {\n  flex: 1; border: none; background: transparent; padding: 8px 10px;\n  border-radius: 8px; cursor: pointer; font-size: 13px; font-weight: 600; color: var(--muted);\n}\n.tab.active { background: #fff; color: var(--primary); box-shadow: var(--shadow); }\n\n.tab-panel { display: none; }\n.tab-panel.active { display: block; }\n.field { display: block; margin-bottom: 14px; }\n.field > span { display: block; font-size: 13px; font-weight: 600; margin-bottom: 6px; color: var(--muted); }\n.field input, .field textarea, .add-link input {\n  width: 100%; border: 1px solid var(--line); border-radius: 10px;\n  padding: 10px 12px; font-size: 14px; font-family: inherit; background: #fff; color: var(--ink);\n}\n.field input:focus, .field textarea:focus, .add-link input:focus {\n  outline: 2px solid var(--primary-soft); border-color: var(--primary);\n}\n.field textarea { resize: vertical; }\n.hint { font-size: 12.5px; color: var(--muted); margin: 10px 0 0; }\n\n.status-box { margin-top: 14px; padding: 10px 12px; border-radius: 10px; font-size: 13.5px; }\n.status-box.ok { background: var(--success-soft); color: var(--success); }\n.status-box.err { background: #fdecea; color: var(--danger); }\n.status-box .log { margin-top: 8px; font-size: 12px; color: var(--muted); white-space: pre-wrap; }\n\n.why-cookie { margin-top: 16px; font-size: 13px; color: var(--muted); }\n.why-cookie summary { cursor: pointer; font-weight: 600; color: var(--primary); }\n.why-cookie p { margin: 8px 0 0; }\n\n/* ---------------- Topbar ---------------- */\n.topbar {\n  position: sticky; top: 0; z-index: 20;\n  display: flex; align-items: center; justify-content: space-between;\n  background: var(--card); border-bottom: 1px solid var(--line); padding: 10px 18px;\n}\n.brand-mini { display: flex; align-items: center; gap: 8px; font-weight: 700; }\n.topbar-right { display: flex; align-items: center; gap: 12px; }\n.user-chip { font-size: 13px; color: var(--muted); max-width: 38vw; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }\n\n/* ---------------- Layout ---------------- */\n.layout {\n  display: grid; grid-template-columns: 360px 1fr; gap: 16px;\n  max-width: 1240px; margin: 0 auto; padding: 16px;\n}\n.panel {\n  background: var(--card); border: 1px solid var(--line);\n  border-radius: var(--radius); box-shadow: var(--shadow); padding: 16px; margin-bottom: 16px;\n}\n.panel h2 { font-size: 15px; margin: 0 0 12px; }\n\n.add-link { display: flex; gap: 8px; margin: 10px 0; }\n.add-link input { flex: 1; min-width: 0; }\n\n.exercise-list { display: flex; flex-direction: column; gap: 10px; margin-top: 12px; }\n.exercise-card {\n  border: 1px solid var(--line); border-radius: 12px; padding: 12px; background: #fff;\n}\n.exercise-card .ex-title { font-weight: 600; font-size: 13.5px; word-break: break-word; }\n.exercise-card .ex-url { font-size: 12px; color: var(--muted); word-break: break-all; margin: 4px 0 8px; }\n.exercise-card .ex-ids { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }\n.chip { font-size: 11.5px; background: var(--primary-soft); color: var(--primary-dark); border-radius: 999px; padding: 2px 9px; }\n.ex-meta { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 6px; }\n.ex-meta .chip-subject { background:#eef2ff; color:#3730a3; }\n.ex-meta .chip-kind { background:#ecfdf5; color:#047857; }\n.ex-meta .chip-score { background:#fff7ed; color:#9a3412; }\n.ex-meta .chip-status { background:#fef2f2; color:#b91c1c; }\n.ex-ids { display:flex; flex-wrap:wrap; gap:6px; margin:6px 0 10px; }\n.ex-ids .chip-id { font-size:10.5px; background:#f1f5f9; color:#64748b; }\n.client-status { font-size:13px; background:#f6f9fe; border:1px solid #e3e8f0; border-radius:10px; padding:9px 11px; margin-bottom:10px; color:#33415c; white-space:pre-line; }\n.client-status.online { background:#ecfdf5; border-color:#a7f3d0; color:#065f46; }\n.ex-actions { display: flex; gap: 8px; flex-wrap: wrap; }\n\n.tool-grid { display: grid; grid-template-columns: 1fr; gap: 8px; }\n.tool-btn {\n  display: flex; align-items: center; gap: 10px; text-align: left;\n  border: 1px solid var(--line); background: #fff; border-radius: 10px;\n  padding: 10px 12px; font-size: 13.5px; font-weight: 600; color: var(--ink); cursor: pointer;\n}\n.tool-btn:hover { border-color: var(--primary); color: var(--primary); }\n\n/* ---------------- Content ---------------- */\n.content { min-width: 0; }\n.notice { border-radius: 12px; padding: 12px 14px; margin-bottom: 14px; font-size: 13.5px; }\n.notice.info { background: var(--primary-soft); color: var(--primary-dark); }\n.notice.warn { background: var(--warning-soft); color: var(--warning); }\n.notice.err { background: #fdecea; color: var(--danger); }\n.notice.ok { background: var(--success-soft); color: var(--success); }\n\n.q-toolbar {\n  display: flex; align-items: center; justify-content: space-between; gap: 12px;\n  background: var(--card); border: 1px solid var(--line); border-radius: 12px;\n  padding: 10px 14px; margin-bottom: 14px; box-shadow: var(--shadow);\n}\n.q-count { font-weight: 700; font-size: 14px; }\n.q-toolbar .row { display: flex; gap: 8px; }\n\n.question-list { display: flex; flex-direction: column; gap: 14px; }\n.q-card {\n  background: var(--card); border: 1px solid var(--line); border-radius: var(--radius);\n  box-shadow: var(--shadow); padding: 16px;\n}\n.q-head { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; flex-wrap: wrap; }\n.q-num { font-weight: 800; color: var(--primary); }\n.q-badge { font-size: 12px; background: var(--primary-soft); color: var(--primary-dark); padding: 2px 10px; border-radius: 999px; }\n.q-title { margin: 0 0 10px; font-size: 14.5px; }\n.ans-list { margin: 0; padding: 0; list-style: none; }\n.ans-list li {\n  display: flex; gap: 8px; align-items: flex-start;\n  color: var(--success); font-weight: 600; font-size: 14px; padding: 6px 10px;\n  background: var(--success-soft); border-radius: 9px; margin-bottom: 6px;\n}\n.ans-list li svg { flex: 0 0 auto; margin-top: 2px; }\n.q-note { font-size: 12.5px; color: var(--warning); margin: 8px 0 0; }\n.q-detail { margin-top: 10px; }\n.q-detail summary { cursor: pointer; font-size: 12.5px; color: var(--muted); }\n.q-detail .raw {\n  margin-top: 10px; border: 1px solid var(--line); border-radius: 10px;\n  padding: 12px; font-size: 13px; overflow-x: auto; background: #fbfcfe;\n}\n.q-detail .raw img { max-width: 100%; }\n\n.empty-state {\n  background: var(--card); border: 1px dashed var(--line); border-radius: var(--radius);\n  padding: 26px; color: var(--muted);\n}\n.empty-state h2 { color: var(--ink); font-size: 16px; margin: 0 0 12px; }\n.empty-state ol { margin: 0; padding-left: 22px; }\n.empty-state li { margin-bottom: 8px; }\n\n/* ---------------- Modal ---------------- */\n.modal { position: fixed; inset: 0; background: rgba(20, 32, 54, .45); z-index: 40; display: flex; align-items: center; justify-content: center; padding: 18px; }\n.modal-card { background: #fff; border-radius: var(--radius); width: 100%; max-width: 640px; max-height: 86vh; display: flex; flex-direction: column; }\n.modal-head { display: flex; align-items: center; justify-content: space-between; padding: 14px 18px; border-bottom: 1px solid var(--line); }\n.modal-head h3 { margin: 0; font-size: 16px; }\n.modal-body { padding: 16px 18px; overflow-y: auto; }\n.modal-body textarea { width: 100%; min-height: 160px; border: 1px solid var(--line); border-radius: 10px; padding: 10px; font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 12.5px; resize: vertical; }\n.modal-body .row { display: flex; gap: 10px; margin-top: 12px; flex-wrap: wrap; }\n.modal-out { margin-top: 14px; border: 1px solid var(--line); border-radius: 10px; padding: 12px; white-space: pre-wrap; word-break: break-word; font-size: 13px; max-height: 40vh; overflow-y: auto; }\n\n/* ---------------- Toast ---------------- */\n.toast {\n  position: fixed; left: 50%; bottom: 26px; transform: translateX(-50%);\n  background: #1d2433; color: #fff; padding: 10px 18px; border-radius: 999px;\n  font-size: 13.5px; z-index: 60; max-width: 90vw; box-shadow: 0 6px 20px rgba(0,0,0,.25);\n}\n.toast.ok { background: var(--success); }\n.toast.err { background: var(--danger); }\n\n/* ---------------- Responsive ---------------- */\n@media (max-width: 900px) {\n  .layout { grid-template-columns: 1fr; }\n  .user-chip { display: none; }\n}\n\n/* ===== v3: dang nhap bang ma 10 ky tu ===== */\n.code-input{\n  font-family: ui-monospace, Menlo, Consolas, \"Liberation Mono\", monospace !important;\n  letter-spacing: 3px; text-transform: uppercase; font-weight: 800;\n  font-size: 17px; text-align: center;\n}\n.claim-steps{ margin: 12px 0 0; padding-left: 20px; color: #5c6779; font-size: 12.5px; line-height: 1.6; }\n.claim-steps li{ margin: 4px 0; }\n.adv-cookie{ margin-top: 14px; border-top: 1px dashed #d5deea; padding-top: 10px; }\n.adv-cookie summary{ cursor: pointer; color: #0b63ce; font-weight: 600; font-size: 13px; }\n.adv-cookie form{ margin-top: 10px; }\n.status-box .code-tag{ font-weight: 700; color: var(--danger, #c0392b); margin-bottom: 6px; font-size: 12.5px; letter-spacing: .3px; }\n.status-box.ok .code-tag{ color: var(--success, #0a7d33); }\n.ex-actions .btn{ margin-right: 6px; }\n\n/* ===== v3.1: webview iframe + queue ===== */\n.webview-frame{width:100%;height:64vh;min-height:380px;border:1px solid #e3e8f0;border-radius:10px;background:#fff}\n#modal-body .hint{margin-top:8px}\n.row{display:flex;gap:8px;flex-wrap:wrap}\n\n/* ===== v3.2 webview status bar ===== */\n.wv-bar{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px}\n.wv-status{font-size:12.5px;color:#5c6779}\n.wv-status.ok{color:#0a7d33;font-weight:600}\n.wv-status.warn{color:#9a3412;font-weight:600}\n.wv-actions{display:flex;gap:8px;flex-wrap:wrap}\n#modal-body .btn.small{padding:7px 11px;font-size:12.5px}\n.wv-actions a.btn{display:inline-block;text-decoration:none;line-height:1.4}\n"
  },
  "/js/crypto.js": {
    "type": "text/javascript; charset=utf-8",
    "body": "// -*- coding: utf-8 -*-\n// Giai ma / ma hoa noi dung cau hoi OLM.\n// Port chinh tu legacy-cli/olm_termux_tool/olm/crypto.py:\n//   base64 decode -> XOR tung byte voi khoa lap -> decode UTF-8.\n// Chay duoc ca o trinh duong (browser) lan Node (self-test).\n\nexport const SECRET_KEY = \"1047823200\";\n// Neu OLM doi khoa, them vao day de thu lan luot.\nexport const EXTRA_KEYS = [];\n\nexport function cleanB64(text) {\n  if (!text) return \"\";\n  let s = String(text).replace(/\\s+/g, \"\");\n  s = s.replace(/-/g, \"+\").replace(/_/g, \"/\");\n  while (s.length % 4) s += \"=\";\n  return s;\n}\n\nexport function xorBytes(data, key) {\n  const out = new Uint8Array(data.length);\n  for (let i = 0; i < data.length; i += 1) {\n    out[i] = data[i] ^ key[i % key.length];\n  }\n  return out;\n}\n\nfunction tryDecode(rawB64, keyText) {\n  let bin;\n  try {\n    bin = atob(rawB64);\n  } catch {\n    return null;\n  }\n  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));\n  const key = new TextEncoder().encode(keyText);\n  const out = xorBytes(bytes, key);\n  try {\n    return new TextDecoder(\"utf-8\").decode(out);\n  } catch {\n    return null;\n  }\n}\n\nexport function decryptOlm(text) {\n  if (!text || typeof text !== \"string\") return null;\n  const s = text.trim();\n  if (!s) return null;\n\n  // No dang la HTML/JSON ro rang -> dung luon.\n  const head = s.replace(/^\\s+/, \"\")[0];\n  if (head === \"<\" || head === \"{\" || head === \"[\") return s;\n\n  let best = null;\n  for (const key of [SECRET_KEY, ...EXTRA_KEYS]) {\n    const decoded = tryDecode(cleanB64(s), key);\n    if (decoded == null) continue;\n    if (/data-accept|correctAnswer|\\|\\||class=|<|{/.test(decoded)) return decoded;\n    if (best == null) best = decoded;\n  }\n  return best;\n}\n\nexport function encodeOlm(plainText, keyText = SECRET_KEY) {\n  const raw = new TextEncoder().encode(plainText);\n  const key = new TextEncoder().encode(keyText);\n  const xored = xorBytes(raw, key);\n  let bin = \"\";\n  xored.forEach((b) => {\n    bin += String.fromCharCode(b);\n  });\n  return btoa(bin);\n}\n"
  },
  "/js/answers.js": {
    "type": "text/javascript; charset=utf-8",
    "body": "// -*- coding: utf-8 -*-\n// Trich dap an tu noi dung cau hoi OLM.\n// Port olm/answers.py:\n//  1) extractAnswers: .correctAnswer, input[data-accept], <li>||</li>\n//  2) findCorrectInfo: cay JSON type 1 (trac nghiem), 4 (dien tu),\n//     6 (noi cot), 13 (dung/sai).\n\nimport { decryptOlm } from \"./crypto.js\";\n\nexport const OPTION_LETTERS = \"ABCDEFGH\";\n\n// ---------------------------------------------------------------- 1. HTML\nexport function extractAnswers(html) {\n  if (!html || typeof html !== \"string\") return null;\n  const correct = [];\n  const accepts = [];\n  const matching = [];\n\n  if (typeof DOMParser !== \"undefined\") {\n    const doc = new DOMParser().parseFromString(html, \"text/html\");\n    doc.querySelectorAll(\".correctAnswer\").forEach((el) => {\n      const t = el.textContent.replace(/\\|\\|/g, \"\").trim();\n      if (t) correct.push(t);\n    });\n    doc.querySelectorAll(\"input[data-accept]\").forEach((el) => {\n      const v = el.getAttribute(\"data-accept\");\n      if (v) accepts.push(v);\n    });\n    doc.querySelectorAll(\"li\").forEach((li) => {\n      const t = li.textContent.trim();\n      if (t.includes(\"||\")) {\n        const parts = t.split(\"||\").map((p) => p.trim()).filter(Boolean);\n        if (parts.length) matching.push(parts.join(\" ➔ \"));\n      }\n    });\n  } else {\n    // Regex fallback moi truong Node (self-test).\n    let m;\n    const reC = /class=\"[^\"]*correctAnswer[^\"]*\"[^>]*>([\\s\\S]*?)<\\s*\\//g;\n    while ((m = reC.exec(html))) {\n      const t = m[1].replace(/\\|\\|/g, \"\").replace(/<[^>]+>/g, \"\").trim();\n      if (t) correct.push(t);\n    }\n    const reA = /data-accept=\"([^\"]+)\"/g;\n    while ((m = reA.exec(html))) accepts.push(m[1]);\n    const reL = /<li[^>]*>([\\s\\S]*?)<\\/li>/g;\n    while ((m = reL.exec(html))) {\n      const t = m[1].replace(/<[^>]+>/g, \"\").trim();\n      if (t.includes(\"||\")) {\n        const parts = t.split(\"||\").map((p) => p.trim()).filter(Boolean);\n        if (parts.length) matching.push(parts.join(\" ➔ \"));\n      }\n    }\n  }\n\n  if (correct.length) return correct;\n  if (accepts.length) return accepts;\n  if (matching.length) return matching;\n  return null;\n}\n\n// ---------------------------------------------------------------- 2. Cay JSON\nfunction truthy(v) {\n  return v === true || v === 1 || [\"true\", \"1\", \"yes\"].includes(String(v).trim().toLowerCase());\n}\n\nexport function findCorrectInfo(node, decryptFn = decryptOlm) {\n  const results = [];\n\n  const traverse = (n) => {\n    if (!n || typeof n !== \"object\") return;\n    const subId = n.id || n._id || (n.props && n.props.id);\n    const content = n.content;\n\n    // Dien tu (fillme-input / data-accept)\n    if ((n.type === \"fillme-input\" && content) ||\n        (typeof content === \"string\" && content.includes('data-accept='))) {\n      if (typeof content === \"string\" && content.includes('data-accept=')) {\n        const vals = [...content.matchAll(/data-accept=\"([^\"]+)\"/g)].map((x) => x[1]);\n        results.push({\n          type: 4,\n          ans: vals.length ? vals : [content],\n          count: vals.length || 1,\n          skill: n.id_skill,\n          subId,\n          isText: true,\n        });\n      } else {\n        results.push({ type: 4, ans: [content], count: 1, skill: n.id_skill, subId, isText: true });\n      }\n      return;\n    }\n\n    const children = n.children;\n    if (n.type === \"olm-list\" || Array.isArray(children)) {\n      const options = Array.isArray(children) ? children : [];\n\n      // Dung/Sai\n      if (n.name === \"true-false\" || n.listType === \"true-false\") {\n        results.push({\n          type: 13,\n          ans: options.map((o) => (truthy(o && o.correct) ? \"1\" : \"0\")),\n          count: options.length,\n          skill: n.id_skill,\n          subId,\n        });\n        return;\n      }\n      // Noi cot\n      if (n.name === \"link-list\" || n.listType === \"matching\") {\n        results.push({\n          type: 6,\n          ans: options.map((_, i) => String(i)),\n          count: options.length,\n          skill: n.id_skill,\n          subId,\n        });\n        return;\n      }\n      // Trac nghiem 1 dap an\n      if (options.some((o) => o && typeof o === \"object\" && \"correct\" in o)) {\n        const ti = options.findIndex((o) => o && typeof o === \"object\" && truthy(o.correct));\n        results.push({\n          type: 1,\n          ans: [String(ti >= 0 ? ti : 0)],\n          count: options.length,\n          skill: n.id_skill,\n          subId,\n        });\n        return;\n      }\n    }\n\n    for (const key of [\"children\", \"questions\", \"items\", \"list\"]) {\n      const arr = n[key];\n      if (Array.isArray(arr)) arr.forEach(traverse);\n    }\n    if (n.root && typeof n.root === \"object\") traverse(n.root);\n  };\n\n  let contentToParse = node.json_content || node.content;\n  if (typeof contentToParse === \"string\" && !/^\\s*[{[]/.test(contentToParse)) {\n    const dec = decryptFn ? decryptFn(contentToParse) : null;\n    if (dec) contentToParse = dec;\n  }\n\n  let parsed = null;\n  try {\n    parsed = typeof contentToParse === \"string\" ? JSON.parse(contentToParse) : contentToParse;\n  } catch {\n    parsed = null;\n  }\n  if (parsed && typeof parsed === \"object\") {\n    traverse(Array.isArray(parsed) ? { root: parsed } : parsed);\n  } else {\n    traverse(node);\n  }\n\n  if (!results.length) {\n    results.push({ type: 1, ans: [\"0\"], count: 4, skill: null, subId: null });\n  }\n  return results;\n}\n\nexport function readableFromStructured(results) {\n  const out = [];\n  for (const r of results) {\n    const t = r.type;\n    const ans = r.ans || [];\n    if (t === 1) {\n      const i = parseInt(ans[0], 10);\n      if (!Number.isNaN(i) && OPTION_LETTERS[i]) {\n        out.push(`Chọn ${OPTION_LETTERS[i]} (mục ${i + 1})`);\n      } else {\n        out.push(`Chọn mục ${ans[0]}`);\n      }\n    } else if (t === 4) {\n      ans.forEach((a) => out.push(String(a)));\n    } else if (t === 13) {\n      out.push(ans.map((a, i) => `C${i + 1}: ${a === \"1\" ? \"Đúng\" : \"Sai\"}`).join(\" / \"));\n    } else if (t === 6) {\n      out.push(\"Nối cột theo thứ tự: \" + ans.join(\", \"));\n    } else {\n      ans.forEach((a) => out.push(String(a)));\n    }\n  }\n  return out;\n}\n"
  },
  "/js/data.js": {
    "type": "text/javascript; charset=utf-8",
    "body": "// -*- coding: utf-8 -*-\n// Xu ly du lieu OLM: cau hinh API, buildQuestion, handleResponse,\n// doc HAR, trich link bai tap tu HTML, xuat TXT/JSON/HTML.\n// Port olm/hook.py + olm/exporter.py + phan olm/client.py (parse_ids).\n\nimport { decryptOlm } from \"./crypto.js\";\nimport { extractAnswers, findCorrectInfo, readableFromStructured } from \"./answers.js\";\n\nexport const API_KEYWORDS = [\n  \"get-question-of-ids\",\n  \"get-question?belongs=1\",\n  \"get-question\",\n  \"get-test\",\n];\n\n// Endpoint lay de thu do (dong bo lib/config.js cho phia trinh duong).\nexport const QUESTION_ENDPOINTS_GET = [\n  \"https://olm.vn/course/get-question-of-ids\",\n  \"https://olm.vn/api/course/get-question-of-ids\",\n  \"https://olm.vn/course/get-question\",\n  \"https://olm.vn/api/question/get-question\",\n  \"https://olm.vn/course/get-test\",\n];\n\n// Trang sau dang nhap, dung de do danh sach bai tap.\nexport const EXERCISE_PAGES = [\n  \"https://olm.vn/lop-hoc-cua-toi\",\n  \"https://olm.vn/\",\n  \"https://olm.vn/thong-tin-tai-khoan/info\",\n];\n\nexport const OLM_BASE = \"https://olm.vn\";\n\nexport const QUESTION_FIELDS = [\n  \"content\",\n  \"json_content\",\n  \"question_content\",\n  \"html\",\n  \"body\",\n  \"text\",\n];\n\nexport const TYPE_LABELS = {\n  1: \"Trắc nghiệm\",\n  4: \"Điền từ\",\n  6: \"Nối cột\",\n  13: \"Đúng / Sai\",\n};\n\nexport const isQuestionUrl = (url) => !!url && API_KEYWORDS.some((k) => url.includes(k));\n\n// ---------------------------------------------------------------- cau hoi\nexport function buildQuestion(q, idx, sourceUrl = \"\") {\n  const qid = String(q.id || q._id || \"\");\n  const title = String(q.title || q.name || q.question_title || `Câu ${idx}`).trim();\n  const qtype = q.q_type || q.type || q.type_question || null;\n  let answers = null;\n  let decHtml = null;\n  let note = \"\";\n\n  for (const field of QUESTION_FIELDS) {\n    const val = q[field];\n    if (typeof val !== \"string\" || !val.trim()) continue;\n    const head = val.replace(/^\\s+/, \"\")[0];\n    decHtml = head === \"<\" || head === \"{\" ? val : decryptOlm(val);\n    if (!decHtml) continue;\n    answers = extractAnswers(decHtml);\n    if (answers) break;\n  }\n\n  if (!answers) {\n    const structured = findCorrectInfo(q, decryptOlm);\n    answers = readableFromStructured(structured);\n    if (answers.length) note = \"Trích từ cấu trúc JSON\";\n  }\n  if (!answers || !answers.length) {\n    answers = [\"Không tự động trích xuất được đáp án.\"];\n    note = \"Cần xem thủ công\";\n  }\n\n  return {\n    idx,\n    qid: qid || null,\n    title,\n    qtype: qtype != null ? String(qtype) : null,\n    answers,\n    sourceUrl,\n    decryptedHtml: decHtml,\n    note,\n  };\n}\n\nexport function handleResponse(url, text) {\n  if (!text || typeof text !== \"string\") return [];\n  if (url && !isQuestionUrl(url) && !text.includes(\"json_content\") && !text.includes('\"questions\"')) {\n    return [];\n  }\n\n  let data;\n  try {\n    data = JSON.parse(text);\n  } catch {\n    return [];\n  }\n\n  let qlist;\n  if (Array.isArray(data)) qlist = data;\n  else if (data && typeof data === \"object\") {\n    qlist = Array.isArray(data.questions)\n      ? data.questions\n      : Array.isArray(data.data)\n        ? data.data\n        : Array.isArray(data.data && data.data.questions)\n          ? data.data.questions\n          : [];\n  } else {\n    return [];\n  }\n\n  const questions = [];\n  qlist.forEach((q, i) => {\n    if (q && typeof q === \"object\") questions.push(buildQuestion(q, i + 1, url || \"\"));\n  });\n  return questions;\n}\n\n// ---------------------------------------------------------------- HAR\nexport function parseHar(text) {\n  let data;\n  try {\n    data = JSON.parse(text);\n  } catch {\n    return [];\n  }\n  const entries = (data.log && data.log.entries) || [];\n  const out = [];\n  for (const e of entries) {\n    const req = e.request || {};\n    const resp = e.response || {};\n    const url = req.url || \"\";\n    const content = resp.content || {};\n    const body = content.text;\n    if (body && (isQuestionUrl(url) || body.includes(\"json_content\") || body.includes('\"questions\"'))) {\n      out.push({ url, body });\n    }\n  }\n  return out;\n}\n\n// ---------------------------------------------------------------- link bai tap\nexport function parseExerciseUrl(url) {\n  const ids = {};\n  try {\n    const u = new URL(url);\n    const qp = u.searchParams;\n    if (qp.get(\"i_c\")) ids.id_courseware = qp.get(\"i_c\");\n    for (const k of [\"id_cate\", \"id_courseware\", \"id_school\", \"id_group\"]) {\n      if (qp.get(k)) ids[k] = qp.get(k);\n    }\n  } catch {\n    /* bo qua */\n  }\n  let m;\n  if ((m = url.match(/\\/lop\\/[^/]+\\.(\\d+)/))) ids.id_group = m[1];\n  if (!ids.id_cate && (m = url.match(/-(\\d+)(?:\\?|\\/|#|$)/))) ids.id_cate = m[1];\n  return ids;\n}\n\nconst LINK_PATTERN = /(\\/chu-de\\/|\\/course\\/|\\/hoc-lieu\\/|\\/luyen-tap\\/|\\/kiem-tra\\/|\\/bai-tap\\/|\\/test\\/|id_cate=|i_c=|id_courseware=)/i;\n\nexport function extractExerciseLinks(html, baseUrl) {\n  if (typeof DOMParser === \"undefined\" || !html) return [];\n  const doc = new DOMParser().parseFromString(html, \"text/html\");\n  const seen = new Set();\n  const out = [];\n  doc.querySelectorAll(\"a[href]\").forEach((a) => {\n    const href = a.getAttribute(\"href\") || \"\";\n    if (!href || href.startsWith(\"#\") || href.startsWith(\"javascript:\")) return;\n    if (!LINK_PATTERN.test(href)) return;\n    let abs = href;\n    try {\n      abs = new URL(href, baseUrl).href;\n    } catch {\n      return;\n    }\n    if (seen.has(abs)) return;\n    seen.add(abs);\n    const title = (a.textContent || \"\").replace(/\\s+/g, \" \").trim();\n    out.push({ title: title || abs, href: abs });\n  });\n  return out;\n}\n\n// ---------------------------------------------------------------- xuat file\nfunction escapeHtml(s) {\n  return String(s ?? \"\")\n    .replace(/&/g, \"&amp;\")\n    .replace(/</g, \"&lt;\")\n    .replace(/>/g, \"&gt;\")\n    .replace(/\"/g, \"&quot;\");\n}\n\nexport function exportTxt(questions) {\n  const lines = [\n    \"=\".repeat(60),\n    \"ĐỀ BÀI OLM — DANH SÁCH CÂU HỎI VÀ ĐÁP ÁN\",\n    \"=\".repeat(60),\n    \"\",\n  ];\n  for (const q of questions) {\n    lines.push(`Câu ${q.idx}${q.qid ? ` (ID: ${q.qid})` : \"\"}`);\n    if (q.title) lines.push(`  Tiêu đề: ${q.title}`);\n    q.answers.forEach((a) => lines.push(`  → ${a}`));\n    if (q.note) lines.push(`  (ghi chú: ${q.note})`);\n    lines.push(\"\");\n  }\n  return lines.join(\"\\n\");\n}\n\nexport function exportJson(questions) {\n  return JSON.stringify(\n    questions.map((q) => ({\n      idx: q.idx,\n      id: q.qid,\n      title: q.title,\n      type: q.qtype,\n      answers: q.answers,\n      source_url: q.sourceUrl,\n      note: q.note,\n    })),\n    null,\n    2,\n  );\n}\n\nexport function exportHtml(questions) {\n  const rows = questions\n    .map((q) => {\n      const ans = q.answers.map((a) => `<li>${escapeHtml(a)}</li>`).join(\"\");\n      return (\n        `<div class=\"q\"><h3>Câu ${q.idx}${q.qid ? ` <span class=\"qid\">#${escapeHtml(q.qid)}</span>` : \"\"}</h3>` +\n        `<p class=\"title\">${escapeHtml(q.title)}</p>` +\n        `<ul class=\"ans\">${ans}</ul>` +\n        (q.note ? `<p class=\"note\">${escapeHtml(q.note)}</p>` : \"\") +\n        `</div>`\n      );\n    })\n    .join(\"\");\n  return `<!DOCTYPE html><html lang=\"vi\"><head><meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Đáp án OLM</title>\n<style>\nbody{font-family:system-ui,Segoe UI,Roboto,sans-serif;background:#f5f7fb;margin:0;padding:16px;color:#1d2433}\n.q{background:#fff;border-radius:12px;padding:14px 16px;margin:12px 0;box-shadow:0 1px 4px rgba(0,0,0,.08)}\nh3{margin:0 0 6px;color:#0b63ce}.qid{color:#888;font-size:12px;font-weight:400}\n.title{margin:0 0 8px;color:#333}.ans{margin:0;padding-left:20px}\n.ans li{margin:4px 0;color:#0a7d33;font-weight:600}.note{color:#b25c00;font-size:12px;margin:6px 0 0}\n</style></head><body><h2>Đáp án OLM (${questions.length} câu)</h2>${rows}</body></html>`;\n}\n"
  },
  "/js/app.js": {
    "type": "text/javascript; charset=utf-8",
    "body": "// -*- coding: utf-8 -*-\n// OLM Web v3 — frontend: dang nhap bang ma 10 ky tu, tu tim de & dap an tu link bai tap.\n\nimport { decryptOlm } from \"./crypto.js\";\nimport { extractAnswers } from \"./answers.js\";\nimport {\n  handleResponse,\n  parseHar,\n  parseExerciseUrl,\n  extractExerciseLinks,\n  exportTxt,\n  exportJson,\n  exportHtml,\n  QUESTION_ENDPOINTS_GET,\n  EXERCISE_PAGES,\n  OLM_BASE,\n  TYPE_LABELS,\n} from \"./data.js\";\n\nconst $ = (sel) => document.querySelector(sel);\n\n// ------------------------------------------------------------- state\nconst STATE_KEY = \"olmweb.state.v3\";\nconst freshState = () => ({ cookies: {}, profile: null, exercises: [] });\n\nfunction loadState() {\n  try {\n    return JSON.parse(localStorage.getItem(STATE_KEY)) || freshState();\n  } catch {\n    return freshState();\n  }\n}\nlet state = loadState();\nlet questions = [];\n\nfunction saveState() {\n  localStorage.setItem(\n    STATE_KEY,\n    JSON.stringify({ cookies: state.cookies, profile: state.profile, exercises: state.exercises }),\n  );\n}\n\n// ------------------------------------------------------------- helpers\nasync function api(path, body) {\n  try {\n    const r = await fetch(path, {\n      method: \"POST\",\n      headers: { \"Content-Type\": \"application/json\" },\n      body: JSON.stringify(body),\n    });\n    return await r.json();\n  } catch (e) {\n    return { ok: false, error: String(e) };\n  }\n}\n\nfunction mergeServerCookies(data) {\n  if (!data || !data.cookies || typeof data.cookies !== \"object\") return;\n  state.cookies = Object.assign({}, state.cookies, data.cookies);\n  saveState();\n}\n\nfunction cookieHeader(jar) {\n  return Object.entries(jar || {})\n    .map(([k, v]) => {\n      let s = String(v == null ? \"\" : v);\n      if (/[^\\x20-\\x7E]/.test(s) && !(/^[%0-9A-Fa-f]+$/.test(s) && /%[0-9A-Fa-f]{2}/.test(s))) {\n        try { s = encodeURIComponent(s); } catch { /* giu nguyen */ }\n      }\n      return `${k}=${s}`;\n    })\n    .join(\"; \");\n}\n\nfunction safeOlmUrl(u) {\n  try {\n    const host = new URL(u).hostname.toLowerCase();\n    return host === \"olm.vn\" || host.endsWith(\".olm.vn\");\n  } catch {\n    return false;\n  }\n}\n\n// Lọc/chuẩn hóa link bài tập: bỏ link proxy wrapper, social/oauth, link không phải bài tập.\nfunction normalizeExerciseUrl(raw) {\n  if (!raw) return null;\n  let s = String(raw).trim();\n  try {\n    const u0 = new URL(s, \"https://olm.vn/\");\n    if (u0.pathname === \"/api/proxy\" && u0.searchParams.get(\"url\")) s = u0.searchParams.get(\"url\");\n  } catch { /* */ }\n  let u;\n  try { u = new URL(s, \"https://olm.vn/\"); } catch { return null; }\n  if (!safeOlmUrl(u.href)) return null;\n  if (/^\\/(api|social|account|oauth|login|auth)/i.test(u.pathname)) return null;\n  if (u.pathname.replace(/\\/+$/, \"\") === \"/chu-de/2202115361\") return null; // the Huong dan, khong phai bai tap\n  if (u.searchParams.get(\"redirect_url\") && !/olm\\.vn/i.test(u.searchParams.get(\"redirect_url\") || \"\")) u.searchParams.delete(\"redirect_url\");\n  const qOk = [\"i_c\", \"id_cate\", \"id_courseware\", \"id_lesson\", \"id_question\", \"courseware_id\", \"cate_id\", \"id_school\", \"id_group\"]\n    .some((k) => u.searchParams.get(k));\n  const pOk = /^\\/(chu-de|luyen-tap|kiem-tra|bai-tap|de-thi|course|lesson|tests?|exercise)(\\/|$)/i.test(u.pathname);\n  if (!qOk && !pOk) return null;\n  return u.origin + u.pathname + u.search;\n}\n\nfunction escapeHtml(s) {\n  return String(s ?? \"\").replace(/[&<>\"']/g, (c) => ({\n    \"&\": \"&amp;\", \"<\": \"&lt;\", \">\": \"&gt;\", '\"': \"&quot;\", \"'\": \"&#39;\",\n  }[c]));\n}\n\nlet toastTimer;\nfunction toast(msg, type = \"\") {\n  const t = $(\"#toast\");\n  t.textContent = msg;\n  t.className = `toast ${type}`;\n  clearTimeout(toastTimer);\n  toastTimer = setTimeout(() => t.classList.add(\"hidden\"), 3200);\n}\n\nfunction setNotice(msg, type = \"info\") {\n  const n = $(\"#notice\");\n  n.textContent = msg;\n  n.className = `notice ${type}`;\n}\nfunction clearNotice() {\n  $(\"#notice\").classList.add(\"hidden\");\n}\n\nfunction download(name, content, mime) {\n  const blob = new Blob([content], { type: mime });\n  const a = document.createElement(\"a\");\n  a.href = URL.createObjectURL(blob);\n  a.download = name;\n  document.body.appendChild(a);\n  a.click();\n  a.remove();\n  setTimeout(() => URL.revokeObjectURL(a.href), 1000);\n}\n\nfunction sanitize(dirty) {\n  if (typeof DOMParser === \"undefined\") return escapeHtml(dirty);\n  const doc = new DOMParser().parseFromString(dirty, \"text/html\");\n  doc.querySelectorAll(\"script,style,iframe,object,embed,link,meta,img,svg\").forEach((n) => n.remove());\n  doc.querySelectorAll(\"*\").forEach((el) => {\n    [...el.attributes].forEach((a) => {\n      const n = a.name.toLowerCase();\n      if (n.startsWith(\"on\") || ((n === \"href\" || n === \"src\") && !/^(https?:|data:)/.test(el.getAttribute(n) || \"\"))) {\n        el.removeAttribute(n);\n      }\n    });\n  });\n  return doc.body.innerHTML;\n}\n\n// ------------------------------------------------------------- views\nfunction showView(name) {\n  $(\"#view-login\").classList.toggle(\"hidden\", name !== \"login\");\n  $(\"#view-app\").classList.toggle(\"hidden\", name !== \"app\");\n  window.scrollTo(0, 0);\n}\n\nfunction setStatus(msg, type, attempts, code) {\n  const el = $(\"#login-status\");\n  el.className = `status-box ${type || \"\"}`;\n  el.innerHTML = \"\";\n  if (code) {\n    const tag = document.createElement(\"div\");\n    tag.className = \"code-tag\";\n    tag.textContent = \"Mã lỗi: \" + code;\n    el.appendChild(tag);\n  }\n  const line = document.createElement(\"div\");\n  line.textContent = msg;\n  el.appendChild(line);\n  if (attempts && attempts.length) {\n    const log = document.createElement(\"div\");\n    log.className = \"log\";\n    log.textContent = attempts\n      .map((a) => {\n        if (typeof a === \"string\") return a;\n        const parts = [(a.method || \"GET\") + \" \" + (a.endpoint || a.url || \"\") + \" → HTTP \" + (a.status || 0)];\n        if (a.code) parts.push(\"[\" + a.code + \"]\");\n        if (a.detail) parts.push(a.detail);\n        return parts.join(\" \");\n      })\n      .join(\"\\n\");\n    el.appendChild(log);\n  }\n}\n\nfunction renderUser() {\n  const p = state.profile;\n  $(\"#user-chip\").textContent = p && p.username ? `Đang nhập: ${p.username}` : \"Phiên cookie\";\n}\n\nfunction applySession(cookies, profile) {\n  state.cookies = cookies || {};\n  state.profile = profile || state.profile || { username: null };\n  saveState();\n  renderUser();\n  renderExercises();\n  renderQuestions();\n  showView(\"app\");\n  fetchClassExercises(true);\n}\n\n// Tải danh sách bài tập đúng của tài khoản đang đăng nhập từ /lop-hoc-cua-toi.\nasync function fetchClassExercises(auto) {\n  if (!Object.keys(state.cookies || {}).length) {\n    if (!auto) setNotice(\"Đăng nhập bằng mã/cookie trước khi tải danh sách bài tập.\", \"warn\");\n    return;\n  }\n  setNotice(\"Đang lấy danh sách bài tập của tài khoản trên olm.vn/lop-hoc-cua-toi (quét nhiều trang)…\");\n  const res = await api(\"/api/class-exercises\", { cookies: state.cookies });\n  mergeServerCookies(res);\n  const list = Array.isArray(res.exercises) ? res.exercises : [];\n  if (list.length) {\n    state.exercises = list;\n    saveState();\n    renderExercises();\n    setNotice(`Tải được ${list.length} bài tập qua ${res.pagesScanned || 1} trang. Bấm “Mở bài & bắt đáp án”.`, \"ok\");\n  } else {\n    // Don danh sach rac/huong dan cu con sot tren trinh duyet; script tab that se tu day bai that ve.\n    const kept = state.exercises.filter((x) => x && !/hướng dẫn/i.test(x.title || \"\"));\n    state.exercises = kept;\n    saveState();\n    renderExercises();\n    if (res.blocked) {\n      setNotice(\"Cloudflare chặn server tải trang lớp (anti-block đã bật). Mở olm.vn/lop-hoc-cua-toi trong trình duyệt thật có script: script quét toàn bộ bài tập và tự đẩy vào đây, rồi bấm Lấy đáp án mới.\", \"warn\");\n    } else {\n      setNotice(res.message || \"Chưa thấy bài tập; mở tab OLM thật để script tự quét danh sách.\", \"warn\");\n    }\n  }\n}\n\n// ------------------------------------------------------------- login: ma 10 ky tu\n$(\"#form-code\").addEventListener(\"submit\", async (e) => {\n  e.preventDefault();\n  const code = $(\"#in-code\").value.trim().toUpperCase();\n  if (!code) {\n    toast(\"Dán mã 10 ký tự từ script trước.\", \"err\");\n    return;\n  }\n  const btn = e.target.querySelector(\"button\");\n  btn.disabled = true;\n  setStatus(\"Đang đổi mã lấy cookie phiên…\", \"\");\n  const data = await api(\"/api/login\", { mode: \"code\", code });\n  btn.disabled = false;\n  mergeServerCookies(data);\n  if (data.ok) {\n    setStatus(data.message, \"ok\", data.attempts, data.code);\n    applySession(data.cookies, data.profile);\n    if (data.code === \"verify_blocked\") {\n      setNotice(\"Phiên đã nạp; OLM/Cloudflare chặn máy chủ tự kiểm tra nhưng cookie vẫn dùng được. Khi gọi đề bị chặn, dùng HAR/JSON response.\", \"warn\");\n    }\n  } else {\n    setStatus(data.message, \"err\", data.attempts, data.code);\n  }\n});\n\n// ------------------------------------------------------------- login: cookie thu cong (nang cao)\n$(\"#form-cookie\").addEventListener(\"submit\", async (e) => {\n  e.preventDefault();\n  const cookie = $(\"#in-cookie\").value.trim();\n  if (!cookie) {\n    toast(\"Dán chuỗi cookie trước.\", \"err\");\n    return;\n  }\n  const btn = e.target.querySelector(\"button\");\n  btn.disabled = true;\n  const data = await api(\"/api/login\", { mode: \"cookie\", cookie });\n  btn.disabled = false;\n  mergeServerCookies(data);\n  if (data.ok) {\n    setStatus(data.message, \"ok\", data.attempts, data.code);\n    applySession(data.cookies, data.profile);\n    if (data.code === \"verify_blocked\") {\n      setNotice(\"Cookie đã nạp; nếu gọi đề bị chặn hãy dùng Nạp file HAR / Dán JSON response.\", \"warn\");\n    }\n  } else {\n    setStatus(data.message, \"err\", data.attempts, data.code);\n    if (data.verify && data.verify.missing && data.verify.missing.length) {\n      const extra = document.createElement(\"div\");\n      extra.className = \"log\";\n      extra.textContent = \"Thiếu: \" + data.verify.missing.join(\", \") + \" | Có: \" + (data.verify.present || []).join(\", \");\n      $(\"#login-status\").appendChild(extra);\n    }\n  }\n});\n\n$(\"#btn-logout\").addEventListener(\"click\", () => {\n  state = freshState();\n  questions = [];\n  saveState();\n  $(\"#login-status\").className = \"status-box hidden\";\n  showView(\"login\");\n});\n\n// ------------------------------------------------------------- bài tập\n$(\"#btn-fetch-list\").addEventListener(\"click\", () => fetchClassExercises(false));\n\n// Tu giai quyet 1 link: them vao danh sach + goi /api/resolve lay de\nasync function resolveAndRender(url, exId) {\n  setNotice(\"Đang tự tìm API câu hỏi và giải mã đáp án…\");\n  const res = await api(\"/api/resolve\", { url, cookies: state.cookies, referer: OLM_BASE + \"/\" });\n  mergeServerCookies(res);\n  if (res && Array.isArray(res.questions) && res.questions.length) {\n    questions = res.questions;\n    renderQuestions();\n    clearNotice();\n    toast(`Tự tìm thấy ${questions.length} câu kèm đáp án.`);\n    return true;\n  }\n  if (res && res.blocked) {\n    setNotice(\"Cloudflare chặn request từ máy chủ. Dùng Nạp file HAR hoặc Dán JSON response của bài tập này.\", \"warn\");\n  } else {\n    setNotice(\"Chưa khớp API câu hỏi; thử công cụ HAR/JSON, hoặc bấm Xem đề trên thẻ bài tập.\", \"warn\");\n  }\n  return false;\n}\n\n$(\"#form-add-link\").addEventListener(\"submit\", async (e) => {\n  e.preventDefault();\n  const raw = $(\"#in-exercise-url\").value.trim();\n  if (!raw) {\n    toast(\"Dán link bài tập trước.\", \"err\");\n    return;\n  }\n  const url = normalizeExerciseUrl(raw);\n  if (!url) {\n    toast(\"Link này không phải bài tập OLM hợp lệ (bỏ qua link mạng xã hội/đăng nhập).\", \"err\");\n    return;\n  }\n  let ex = state.exercises.find((x) => x.url === url);\n  if (!ex) {\n    ex = { id: Date.now(), title: url.replace(/^https?:\\/\\//, \"\"), url, ids: parseExerciseUrl(url) };\n    state.exercises.unshift(ex);\n    saveState();\n    renderExercises();\n  }\n  $(\"#in-exercise-url\").value = \"\";\n  await resolveAndRender(url, ex.id);\n});\n\nfunction renderExercises() {\n  const box = $(\"#exercise-list\");\n  if (!state.exercises.length) {\n    box.innerHTML = '<p class=\"hint\">Chưa có bài tập. Đăng nhập để app tự tải toàn bộ bài tập của tài khoản, hoặc dán link bài tập rồi bấm “Thêm & tìm đề”.</p>';\n    return;\n  }\n  box.innerHTML = state.exercises\n    .map((ex) => {\n      const meta = [];\n      if (ex.subject) meta.push(`<span class=\"chip chip-subject\">${escapeHtml(ex.subject)}</span>`);\n      if (ex.kind) meta.push(`<span class=\"chip chip-kind\">${escapeHtml(ex.kind)}</span>`);\n      if (ex.score) meta.push(`<span class=\"chip chip-score\">${escapeHtml(ex.score)}</span>`);\n      if (ex.status) meta.push(`<span class=\"chip chip-status\">${escapeHtml(ex.status)}</span>`);\n      const chips = Object.entries(ex.ids || {})\n        .filter(([, v]) => v)\n        .slice(0, 3)\n        .map(([k, v]) => `<span class=\"chip chip-id\">${k}=${escapeHtml(String(v))}</span>`)\n        .join(\"\");\n      return `\n      <div class=\"exercise-card\" data-id=\"${ex.id}\">\n        <div class=\"ex-meta\">${meta.join(\"\")}</div>\n        <div class=\"ex-title\">${escapeHtml(ex.title)}</div>\n        <div class=\"ex-ids\">${chips}</div>\n        <div class=\"ex-actions\">\n          <button class=\"btn primary small\" data-act=\"open-hook\">Mở bài &amp; bắt đáp án</button>\n          <button class=\"btn small\" data-act=\"open-client\">Mở trên APK</button>\n          <button class=\"btn small\" data-act=\"view\">Xem đề &amp; đáp án</button>\n          <button class=\"btn small\" data-act=\"auto\">Tự tìm đề</button>\n        </div>\n      </div>`;\n    })\n    .join(\"\");\n}\n\n$(\"#exercise-list\").addEventListener(\"click\", async (e) => {\n  const hookBtn = e.target.closest(\"[data-act='open-hook']\");\n  const clientBtn = e.target.closest(\"[data-act='open-client']\");\n  const viewBtn = e.target.closest(\"[data-act='view']\");\n  const autoBtn = e.target.closest(\"[data-act='auto']\");\n  if (!hookBtn && !clientBtn && !viewBtn && !autoBtn) return;\n  const card = e.target.closest(\".exercise-card\");\n  const ex = state.exercises.find((x) => x.id === Number(card.dataset.id));\n  if (!ex) return;\n  if (hookBtn) {\n    setNotice(\"Đang mở bài trong trình duyệt thật; hook tự bắt API câu hỏi + đáp án và hiển thị bên phải…\");\n    window.open(ex.url, \"_blank\", \"noopener\");\n    await pollQueue();\n    return;\n  }\n  if (clientBtn) {\n    setNotice(\"Đang gửi lệnh mở bài sang APK client…\");\n    const r = await api(\"/api/client/select\", { url: ex.url, title: ex.title });\n    if (r && r.ok) setNotice(\"Đã gửi bài sang APK; client sẽ tự mở và bắt câu hỏi + đáp án về.\", \"ok\");\n    else setNotice(\"Chưa gửi được lệnh tới APK. Kiểm tra kết nối client.\", \"warn\");\n    return;\n  }\n  if (autoBtn) {\n    await resolveAndRender(ex.url, ex.id);\n    return;\n  }\n  openExercise(ex);\n});\n\nasync function openExercise(ex) {\n  setNotice(\"Đang tự tìm API câu hỏi…\");\n  // 1) Uu tien endpoint resolve cua server (tu phat hien + giai ma)\n  const res = await api(\"/api/resolve\", { url: ex.url, cookies: state.cookies, referer: ex.url });\n  mergeServerCookies(res);\n  if (res && Array.isArray(res.questions) && res.questions.length) {\n    questions = res.questions;\n    renderQuestions();\n    clearNotice();\n    toast(`Đã nạp ${questions.length} câu.`);\n    return;\n  }\n\n  // 2) Fallback: thu cac endpoint GET co dinh, giai ma o trinh duong\n  const ids = ex.ids || parseExerciseUrl(ex.url);\n  let collected = [];\n  for (const ep of QUESTION_ENDPOINTS_GET) {\n    const u = new URL(ep);\n    const q = u.searchParams;\n    q.set(\"belongs\", \"1\");\n    if (ids.id_cate) q.set(\"id_cate\", ids.id_cate);\n    if (ids.id_courseware) {\n      q.set(\"id_courseware\", ids.id_courseware);\n      q.set(\"i_c\", ids.id_courseware);\n    }\n    if (ids.id_school) q.set(\"id_school\", ids.id_school);\n    if (ids.id_group) q.set(\"id_group\", ids.id_group);\n    const fr = await api(\"/api/fetch\", { url: u.toString(), cookies: state.cookies, referer: ex.url });\n    mergeServerCookies(fr);\n    if (fr && !fr.blocked && typeof fr.body === \"string\" && (fr.body.includes(\"questions\") || fr.body.includes(\"json_content\"))) {\n      const qs = handleResponse(ep, fr.body);\n      if (qs.length) {\n        collected = qs;\n        break;\n      }\n    }\n  }\n  if (collected.length) {\n    questions = collected;\n    renderQuestions();\n    clearNotice();\n    toast(`Đã nạp ${questions.length} câu.`);\n  } else {\n    setNotice(\"Chưa lấy được đề trực tiếp (Cloudflare 403 hoặc route chưa khớp). Dùng “Dán JSON response” hoặc “Nạp file HAR”.\", \"warn\");\n    openPasteModal(ex.url);\n  }\n}\n\n// ------------------------------------------------------------- hang cho script (cau hoi + bai tap)\nasync function getQueue(since) {\n  try {\n    const r = await fetch(\"/api/import-queue?since=\" + encodeURIComponent(since));\n    return await r.json();\n  } catch {\n    return { items: [] };\n  }\n}\n\nlet queueSince = Date.now();\nasync function pollQueue() {\n  const r = await getQueue(queueSince);\n  if (!r || !Array.isArray(r.items)) return;\n  for (const it of r.items) {\n    if (it.ts <= queueSince) continue;\n    if (it.kind === \"questions\" && Array.isArray(it.payload.questions) && it.payload.questions.length) {\n      questions = it.payload.questions;\n      renderQuestions();\n      clearNotice();\n      toast(`Script gửi ${questions.length} câu kèm đáp án.`);\n    } else if (it.kind === \"exercises\" && Array.isArray(it.payload.exercises)) {\n      let added = 0;\n      it.payload.exercises.forEach((ex) => {\n        const norm = normalizeExerciseUrl(ex && ex.url);\n        if (!norm) return;\n        if (/hướng dẫn/i.test(String(ex && ex.title || \"\"))) return;\n        if (!state.exercises.some((x) => x.url === norm)) {\n          state.exercises.unshift({\n            id: Date.now() + added,\n            title: (ex.title || norm).slice(0, 140),\n            url: norm,\n            ids: parseExerciseUrl(norm),\n            subject: ex.subject || null,\n            kind: ex.kind || null,\n            score: ex.score || null,\n            status: ex.status || null,\n          });\n          added += 1;\n        }\n      });\n      if (added) {\n        saveState();\n        renderExercises();\n        toast(`Nhận thêm ${added} bài tập từ script.`);\n      }\n    } else if (it.kind === \"client\" && it.payload) {\n      clientInfo.lastEvent = it.payload;\n      clientInfo.online = true;\n      renderClientStatus();\n    }\n    queueSince = Math.max(queueSince, it.ts);\n  }\n}\n\n\n$(\"#btn-pull-queue\").addEventListener(\"click\", async () => {\n  setNotice(\"Đang lấy dữ liệu mới từ script trên OLM…\");\n  await pollQueue();\n  clearNotice();\n});\n\nsetInterval(pollQueue, 3500);\n\n// ------------------------------------------------------------- ket noi APK client (WebView OLM, chi xem)\nlet clientInfo = { online: false, profile: null, ts: 0, lastEvent: null };\nfunction renderClientStatus() {\n  const el = $(\"#client-status\");\n  if (!el) return;\n  const when = clientInfo.ts ? new Date(clientInfo.ts).toLocaleTimeString(\"vi-VN\") : \"\";\n  let text = clientInfo.online\n    ? `APK đang kết nối${clientInfo.profile && clientInfo.profile.username ? \" — \" + clientInfo.profile.username : \"\"} · ${when}`\n    : \"Chưa có APK kết nối. Chạy server-client (WebView OLM) và mở trang olm.vn.\";\n  if (clientInfo.lastEvent) {\n    const ev = clientInfo.lastEvent;\n    if (ev.event === \"opened\") text += `\\nClient đã mở bài: ${ev.title || ev.url}`;\n    else if (ev.event === \"questions\" && ev.count) text += `\\nClient gửi ${ev.count} câu hỏi + đáp án.`;\n    else if (ev.event === \"viewed\") text += `\\nClient đã xem: ${ev.title || ev.url}`;\n  }\n  el.textContent = text;\n  el.classList.toggle(\"online\", Boolean(clientInfo.online));\n}\nasync function pollClient() {\n  try {\n    const r = await (await fetch(\"/api/client/poll\")).json();\n    if (r) {\n      clientInfo = { online: Boolean(r.online), profile: r.profile || null, ts: r.ts || 0, lastEvent: r.lastEvent || clientInfo.lastEvent };\n      renderClientStatus();\n    }\n  } catch { /* server offline tam thoi */ }\n}\n$(\"#btn-client-refresh\").addEventListener(\"click\", async () => {\n  await pollClient();\n  toast(clientInfo.online ? \"APK đang kết nối.\" : \"Chưa thấy APK kết nối.\");\n});\nsetInterval(pollClient, 4000);\nrenderClientStatus();\n\n// ------------------------------------------------------------- modal công cụ\nfunction openModal(title, bodyHtml) {\n  $(\"#modal-title\").textContent = title;\n  $(\"#modal-body\").innerHTML = bodyHtml;\n  $(\"#modal\").classList.remove(\"hidden\");\n}\nfunction closeModal() {\n  $(\"#modal\").classList.add(\"hidden\");\n  $(\"#modal-body\").innerHTML = \"\";\n}\n$(\"#modal-close\").addEventListener(\"click\", closeModal);\n$(\"#modal\").addEventListener(\"click\", (e) => {\n  if (e.target.id === \"modal\") closeModal();\n});\n\n$(\"#btn-paste\").addEventListener(\"click\", () => openPasteModal(\"\"));\n\nfunction openPasteModal(hintUrl) {\n  openModal(\n    \"Dán JSON response của API câu hỏi\",\n    `<p class=\"hint\">Mở bài tập trên olm.vn → F12 → <b>Network</b> → tải lại trang → request <b>get-question…</b> → tab <b>Response</b> → copy JSON → dán vào ô dưới.\n     ${hintUrl ? `<br>Link bài tập: <code>${escapeHtml(hintUrl)}</code>` : \"\"}</p>\n     <textarea id=\"paste-json\" placeholder='{\"questions\":[ ... ]}'></textarea>\n     <div class=\"row\">\n       <button class=\"btn primary small\" id=\"btn-paste-go\">Giải mã &amp; hiển thị đáp án</button>\n     </div>`,\n  );\n  $(\"#btn-paste-go\").addEventListener(\"click\", () => {\n    const txt = $(\"#paste-json\").value;\n    if (!txt.trim()) {\n      toast(\"Chưa dán JSON.\", \"err\");\n      return;\n    }\n    const qs = handleResponse(\"\", txt);\n    if (qs.length) {\n      questions = qs;\n      renderQuestions();\n      closeModal();\n      clearNotice();\n      toast(`Đã nạp ${qs.length} câu.`);\n    } else {\n      toast(\"JSON này không chứa câu hỏi hợp lệ.\", \"err\");\n    }\n  });\n}\n\n$(\"#btn-har\").addEventListener(\"click\", () => $(\"#file-har\").click());\n$(\"#file-har\").addEventListener(\"change\", async (e) => {\n  const file = e.target.files[0];\n  if (!file) return;\n  const text = await file.text();\n  const entries = parseHar(text);\n  const qs = [];\n  for (const en of entries) qs.push(...handleResponse(en.url, en.body));\n  if (qs.length) {\n    questions = qs;\n    renderQuestions();\n    clearNotice();\n    toast(`Đã đọc ${entries.length} response, nạp ${qs.length} câu.`);\n  } else {\n    toast(\"File HAR không có response câu hỏi (get-question…).\", \"err\");\n  }\n  e.target.value = \"\";\n});\n\n$(\"#btn-decode\").addEventListener(\"click\", () => {\n  openModal(\n    \"Giải mã chuỗi nội dung OLM\",\n    `<p class=\"hint\">Dán chuỗi <code>content</code> / <code>json_content</code> (base64-XOR) để giải mã về HTML/JSON gốc.</p>\n     <textarea id=\"decode-in\" placeholder=\"Chuỗi mã hóa…\"></textarea>\n     <div class=\"row\">\n       <button class=\"btn primary small\" id=\"btn-decode-go\">Giải mã</button>\n       <button class=\"btn small\" id=\"btn-decode-dl\" disabled>Tải HTML</button>\n     </div>\n     <div id=\"decode-ans\"></div>\n     <pre id=\"decode-out\" class=\"modal-out hidden\"></pre>`,\n  );\n  let lastDec = \"\";\n  $(\"#btn-decode-go\").addEventListener(\"click\", () => {\n    const dec = decryptOlm($(\"#decode-in\").value.trim());\n    const out = $(\"#decode-out\");\n    if (!dec) {\n      toast(\"Giải mã thất bại — chuỗi rỗng hoặc sai khóa.\", \"err\");\n      return;\n    }\n    lastDec = dec;\n    out.textContent = dec;\n    out.classList.remove(\"hidden\");\n    $(\"#btn-decode-dl\").disabled = false;\n    const ans = extractAnswers(dec);\n    const box = $(\"#decode-ans\");\n    if (ans && ans.length) {\n      box.innerHTML =\n        '<ul class=\"ans-list\">' +\n        ans.map((a) => `<li><svg viewBox=\"0 0 24 24\" width=\"15\" height=\"15\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M9 16.17 4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z\"/></svg><span>${escapeHtml(a)}</span></li>`).join(\"\") +\n        \"</ul>\";\n    } else {\n      box.innerHTML = \"\";\n    }\n  });\n  $(\"#btn-decode-dl\").addEventListener(\"click\", () => {\n    if (!lastDec) return;\n    download(`decoded-${Date.now()}.html`, lastDec, \"text/html\");\n  });\n});\n\n// ------------------------------------------------------------- câu hỏi\nfunction typeBadge(q) {\n  if (q.qtype && TYPE_LABELS[q.qtype]) return TYPE_LABELS[q.qtype];\n  return \"Câu hỏi\";\n}\n\nfunction renderQuestions() {\n  const list = $(\"#question-list\");\n  if (!questions.length) {\n    list.innerHTML = \"\";\n    $(\"#question-toolbar\").classList.add(\"hidden\");\n    $(\"#empty-state\").classList.remove(\"hidden\");\n    return;\n  }\n  $(\"#empty-state\").classList.add(\"hidden\");\n  $(\"#question-toolbar\").classList.remove(\"hidden\");\n  $(\"#q-count\").textContent = `${questions.length} câu`;\n  const checkSvg = '<svg viewBox=\"0 0 24 24\" width=\"15\" height=\"15\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M9 16.17 4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z\"/></svg>';\n  list.innerHTML = questions\n    .map((q) => {\n      const answers = q.answers.map((a) => `<li>${checkSvg}<span>${escapeHtml(a)}</span></li>`).join(\"\");\n      const raw = q.decryptedHtml\n        ? `<details class=\"q-detail\"><summary>Xem nội dung gốc đã giải mã</summary><div class=\"raw\">${sanitize(q.decryptedHtml)}</div></details>`\n        : \"\";\n      return `\n      <article class=\"q-card\">\n        <div class=\"q-head\">\n          <span class=\"q-num\">Câu ${q.idx}</span>\n          <span class=\"q-badge\">${escapeHtml(typeBadge(q))}</span>\n          ${q.qid ? `<span class=\"chip\">#${escapeHtml(q.qid)}</span>` : \"\"}\n        </div>\n        <p class=\"q-title\">${escapeHtml(q.title)}</p>\n        <ul class=\"ans-list\">${answers}</ul>\n        ${q.note ? `<p class=\"q-note\">${escapeHtml(q.note)}</p>` : \"\"}\n        ${raw}\n      </article>`;\n    })\n    .join(\"\");\n}\n\ndocument.querySelectorAll(\"[data-export]\").forEach((btn) => {\n  btn.addEventListener(\"click\", () => {\n    if (!questions.length) return;\n    const kind = btn.dataset.export;\n    const map = {\n      txt: [exportTxt(questions), \"txt\", \"text/plain;charset=utf-8\"],\n      json: [exportJson(questions), \"json\", \"application/json;charset=utf-8\"],\n      html: [exportHtml(questions), \"html\", \"text/html;charset=utf-8\"],\n    };\n    const [content, ext, mime] = map[kind];\n    download(`dap-an-${Date.now()}.${ext}`, content, mime);\n    toast(\"Đã tải file đáp án.\");\n  });\n});\n\n// ------------------------------------------------------------- khởi động\nrenderExercises();\nrenderQuestions();\nif (state.cookies && Object.keys(state.cookies).length) {\n  applySession(state.cookies, state.profile);\n  setNotice(\"Đã khôi phục phiên đã lưu trên trình duyệt này.\", \"info\");\n} else {\n  showView(\"login\");\n}\n"
  }
};

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
  });
  res.end(body);
}

function sendAsset(res, path) {
  const entry = ASSETS[path];
  if (!entry) {
    sendJson(res, 404, { ok: false, code: "not_found", error: "Không tìm thấy tài nguyên." });
    return;
  }
  res.writeHead(200, {
    "Content-Type": entry.type,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
  });
  res.end(entry.body);
}

// ------------------------------------------------------------------ dispatch
async function handler(req, res) {
  let u;
  try {
    u = new URL(req.url || "/", "http://localhost");
  } catch {
    return sendJson(res, 400, { ok: false, code: "bad_url", error: "URL không hợp lệ." });
  }
  const p = u.pathname;
  try {
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Max-Age": "86400",
      });
      return res.end();
    }
    if (req.method === "GET" && p === "/api/health") return await healthHandler(req, res);
    if (req.method === "GET" && p === "/api/import-queue") return await importQueueHandler(req, res);
    if (req.method === "POST" && p === "/api/claim") return await claimHandler(req, res);
    if (req.method === "POST" && p === "/api/login") return await loginHandler(req, res);
    if (req.method === "POST" && p === "/api/resolve") return await resolveHandler(req, res);
    if (req.method === "POST" && p === "/api/class-exercises") return await classExercisesHandler(req, res);
    if (req.method === "POST" && p === "/api/import-questions") return await importQuestionsHandler(req, res);
    if (req.method === "POST" && p === "/api/import-exercises") return await importExercisesHandler(req, res);
    if (req.method === "POST" && p === "/api/client/hello") return await clientHelloHandler(req, res);
    if (req.method === "POST" && p === "/api/client/exercises") return await clientExercisesHandler(req, res);
    if (req.method === "POST" && p === "/api/client/questions") return await clientQuestionsHandler(req, res);
    if (req.method === "POST" && p === "/api/client/status") return await clientStatusHandler(req, res);
    if (req.method === "POST" && p === "/api/client/select") return await clientSelectHandler(req, res);
    if (req.method === "GET" && p === "/api/client/poll") return await clientPollHandler(req, res);
    if (req.method === "POST" && p === "/api/fetch") return await fetchHandler(req, res);
    if (p.startsWith("/api/")) {
      return sendJson(res, 404, { ok: false, code: "not_found", error: "API không tồn tại: " + p });
    }
    if (req.method === "GET" || req.method === "HEAD") {
      if (p === "/" || p === "/index.html") return sendAsset(res, "/");
      if (ASSETS[p]) return sendAsset(res, p);
      return sendAsset(res, "/");
    }
    return sendJson(res, 405, { ok: false, code: "method_not_allowed", error: "Chỉ hỗ trợ GET và POST." });
  } catch (e) {
    return sendJson(res, 500, { ok: false, code: "server_error", error: `Lỗi máy chủ: ${e.message}` });
  }
}

module.exports = handler;

if (require.main === module) {
  loadJarDisk();
  const port = Number(process.env.PORT) || 3000;
  const server = http.createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch((e) => {
      sendJson(res, 500, { ok: false, code: "server_error", error: String((e && e.message) || e) });
    });
  });
  server.on("clientError", (err, socket) => {
    socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
  });
  server.listen(port, () => {
    console.log(`OLM Web v3 đang chạy: http://localhost:${port}`);
    console.log("API: /api/claim  /api/login  /api/resolve  /api/fetch  /api/health");
  });
}
