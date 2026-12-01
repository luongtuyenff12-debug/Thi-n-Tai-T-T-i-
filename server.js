#!/usr/bin/env node
/* ============================================================================
   OLM Web — BAN GOP 1 FILE (server.js): giao dien + backend, KHONG thu vien ngoai.
   ----------------------------------------------------------------------------
   Chay tren may (Termux / VPS / May tinh) — Yeu cau Node.js 18+:
       node server.js            (mac dinh cong 3000; doi PORT: PORT=8080 node server.js)
   Deploy Vercel: dung kem package.json + vercel.json (3 file la du).

   API:
       POST /api/login   { mode:"password", username, password }
                         { mode:"cookie", cookie:"<chuoi cookie>" }
       POST /api/fetch   { url, method?, cookies?, referer?, body? }  (chi *.olm.vn)
       GET  /api/health
   Frontend: GET /  (va /js/*, /css/*) phuc vu truc tiep tu file nay.

   Ghi hoat dong:
   - Chan open-proxy: chi goi duoc ten mien *.olm.vn.
   - Cookie chi luu trong trinh duong nguoi dung (localStorage), khong luu server.
   - Chi doc du lieu phien dang nhap cua chinh tai khoan; khong nop bai, khong sua diem.

   MA LOI TRA VE (field "code" trong JSON, hien o man hinh dang nhap):
   - Dang nhap mat khau:
       ok               -> thanh cong
       cf_blocked       -> Cloudflare chan (HTTP 403 challenge) tu IP/datacenter; dung cookie trinh duyet
       bad_credentials  -> sai ten dang nhap / mat khau (OLM tu choi 401/403/redirect ve login)
       csrf_missing     -> khong lay duoc CSRF token (trang login rong/doi cau truc/bi chan)
       rate_limited     -> HTTP 429 thu qua nhanh; cho vai phut roi thu lai
       network_error    -> loi ket noi/timeout/DNS toi olm.vn
       http_error      -> HTTP 5xx tu OLM
       missing_credentials / bad_json / bad_mode -> thieu thong tin dau vao
   - Nap cookie:
       valid            -> phien con song (da xac minh tren trang tai khoan)
       verify_blocked   -> Cloudflare chan may chu kiem tra; cookie van dung neu lay tu trinh duyet
       invalid_session  -> cookie het han/sai: OLM van tra trang dang nhap
       missing_session  -> thieu user / access_token / refresh_token
       empty_cookie     -> chuoi cookie rong/sai dinh dang
       network_error    -> kiem tra that bai do mang; van giu cookie de thu HAR/JSON
   - Proxy /api/fetch: ok | cf_blocked | http_error | network_error | bad_host | bad_method.
   ============================================================================ */

"use strict";

const http = require("http");

// ------------------------------------------------------------------ config
const BASE_URL = "https://olm.vn";
const ACCOUNT_URL = "https://account.olm.vn";

const UA_DESKTOP =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
const UA_MOBILE =
  "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36";

// Chi proxy cac ten mien thuoc OLM (chan open-proxy tuy y).
const ALLOWED_HOST_SUFFIXES = ["olm.vn"];

// Endpoint dang nhap thu lan luot. mode "form" = x-www-form-urlencoded;
// mode "json" = application/json. csrf = lay CSRF tu GET trang dang nhap truoc.
const LOGIN_ENDPOINTS = [
  {
    url: "https://account.olm.vn/login",
    mode: "form",
    csrf: true,
    fields: {
      username: ["username", "email", "account", "taikhoan", "name", "user"],
      password: ["password", "pass", "mat_khau"],
    },
  },
  {
    url: "https://account.olm.vn/",
    mode: "form",
    csrf: true,
    fields: {
      username: ["username", "email", "account", "taikhoan", "name", "user"],
      password: ["password", "pass", "mat_khau"],
    },
  },
  {
    url: "https://olm.vn/dang-nhap",
    mode: "form",
    csrf: true,
    fields: {
      username: ["username", "email", "account", "taikhoan", "name"],
      password: ["password", "pass"],
    },
  },
  {
    url: "https://olm.vn/login",
    mode: "form",
    csrf: true,
    fields: {
      username: ["username", "email", "account", "taikhoan"],
      password: ["password", "pass"],
    },
  },
  {
    url: "https://account.olm.vn/api/login",
    mode: "json",
    csrf: false,
    fields: {
      username: ["username", "email", "account"],
      password: ["password", "pass"],
    },
  },
];

// Trang dung de kiem tra cookie con song (verify).
const VERIFY_PAGES = [
  "https://olm.vn/thong-tin-tai-khoan/info",
  "https://account.olm.vn/",
  "https://olm.vn/",
];

// Cookie phien bat buoc (it nhat mot trong nhom nay thi moi coi la co phien).
const SESSION_COOKIE_NAMES = ["user", "access_token", "refresh_token"];

const MAX_BODY = 900_000;
const REQUEST_TIMEOUT_MS = 20000;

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

// Chuyen "name=value; name2=value2" -> jar. Chiu duoc prefix "Cookie:",
// xuong dong, dau ngoay, va gia tri URL-encoded (cookie `user` la JSON encoded).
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

function serializeCookie(jar) {
  return Object.entries(jar || {})
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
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

function extractCsrf(html) {
  const text = String(html || "");
  let token = "";
  const m =
    text.match(/<meta[^>]+name=["']csrf-token["'][^>]+content=["']([^"']+)/i) ||
    text.match(/name=["']csrf-token["']\s+content=["']([^"']+)/i) ||
    text.match(/<meta[^>]+name=["']_token["'][^>]+content=["']([^"']+)/i);
  if (m) token = m[1];
  const hidden = {};
  const re = /<input[^>]+name=["']([^"']+)["'][^>]*?(?:value=["']([^"']*)["'])?[^>]*>/gi;
  let mm;
  while ((mm = re.exec(text))) {
    if (mm[1] && !(mm[1] in hidden)) hidden[mm[1]] = mm[2] || "";
  }
  if (!token && hidden._token) token = hidden._token;
  return { token, hidden };
}

// Nhan dien trang Cloudflare challenge (403 "Just a moment...").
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

function extractErrorText(html) {
  const text = String(html || "");
  const patterns = [
    /class=["'][^"']*(?:alert-danger|text-danger|error-message|login-error|has-error|invalid-feedback)[^"']*["'][^>]*>([\s\S]*?)<\s*\//i,
    /id=["'](?:error|alert|message|login-error)[^"']*["'][^>]*>([\s\S]*?)<\s*\//i,
  ];
  for (const re of patterns) {
    const m = re.exec(text);
    if (m && m[1]) {
      const s = m[1].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
      if (s) return s.slice(0, 180);
    }
  }
  const vm = text.match(
    /(?:sai|không đúng|không chính xác|sai mật khẩu|sai tài khoản|incorrect|invalid credentials|wrong (?:username|password)|login failed|thất bại)[^<]{0,140}/i,
  );
  if (vm) return vm[0].replace(/\s+/g, " ").trim().slice(0, 180);
  return "";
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

// ------------------------------------------------------------------ upstream
// opts: method, cookie, referer, origin, form, json, xhr, secFetch, redirect, accept, ua
async function upstream(url, opts = {}) {
  const method = (opts.method || "GET").toUpperCase();
  const headers = {
    "User-Agent": opts.ua || UA_DESKTOP,
    Accept:
      opts.accept ||
      "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.9,*/*;q=0.8",
    "Accept-Language": "vi-VN,vi;q=0.9,en;q=0.8",
  };
  if (opts.cookie) headers.Cookie = opts.cookie;
  if (opts.referer) headers.Referer = opts.referer;
  if (opts.origin) headers.Origin = opts.origin;
  if (opts.secFetch) {
    headers["Sec-Fetch-Site"] = opts.secFetch.site || "same-origin";
    headers["Sec-Fetch-Mode"] = opts.secFetch.mode || "navigate";
    headers["Sec-Fetch-Dest"] = opts.secFetch.dest || "document";
    headers["Upgrade-Insecure-Requests"] = "1";
  }
  if (opts.form !== undefined) {
    headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8";
  }
  if (opts.json !== undefined) {
    headers["Content-Type"] = "application/json;charset=UTF-8";
    headers.Accept = "application/json, text/plain, */*";
  }
  if (opts.xhr) headers["X-Requested-With"] = "XMLHttpRequest";
  Object.assign(headers, opts.extraHeaders || {});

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

// ------------------------------------------------------------------ login
function hasSessionCookie(jar) {
  return SESSION_COOKIE_NAMES.some((n) => jar && jar[n]);
}

async function loginPassword(payload) {
  const jar = {};
  const attempts = [];

  for (const ep of LOGIN_ENDPOINTS) {
    const a = { method: "GET", endpoint: ep.url, status: 0, code: "", detail: "" };
    try {
      let csrfToken = "";
      let hidden = {};

      if (ep.csrf) {
        const pre = await upstream(ep.url, {
          cookie: serializeCookie(jar),
          referer: ep.url,
          secFetch: { site: "same-origin", mode: "navigate", dest: "document" },
          redirect: "follow",
        });
        mergeSetCookie(jar, pre.setCookie);
        a.status = pre.status;

        if (pre.error) {
          a.code = "network_error";
          a.detail = pre.error;
          attempts.push(a);
          continue;
        }
        if (pre.blocked) {
          a.code = "cf_blocked";
          a.detail = `Trang GET đăng nhập bị Cloudflare chặn (HTTP ${pre.status}, challenge).`;
          attempts.push(a);
          continue;
        }
        if (pre.status >= 500) {
          a.code = "http_error";
          a.detail = `GET trả HTTP ${pre.status} (lỗi máy chủ OLM).`;
          attempts.push(a);
          continue;
        }
        const c = extractCsrf(pre.body);
        csrfToken = c.token;
        hidden = c.hidden;
        if (!csrfToken) {
          a.code = "csrf_missing";
          a.detail = "Không thấy CSRF token trong HTML trang đăng nhập (trang rỗng hoặc đã đổi cấu trúc).";
        }
      }

      a.method = "POST";
      const origin = new URL(ep.url).origin;
      let r;

      if (ep.mode === "json") {
        const payloadObj = {};
        for (const [std, cands] of Object.entries(ep.fields)) {
          const value = std === "username" ? payload.username : payload.password;
          cands.forEach((n) => {
            if (payloadObj[n] === undefined) payloadObj[n] = value;
          });
        }
        r = await upstream(ep.url, {
          method: "POST",
          cookie: serializeCookie(jar),
          referer: ep.url,
          origin,
          json: payloadObj,
          xhr: true,
          redirect: "manual",
        });
      } else {
        const form = new URLSearchParams(hidden);
        if (csrfToken) {
          ["_token", "csrf-token", "csrf_token", "X-CSRF-TOKEN"].forEach((n) => form.set(n, csrfToken));
        }
        for (const [std, cands] of Object.entries(ep.fields)) {
          const value = std === "username" ? payload.username : payload.password;
          cands.forEach((n) => form.set(n, value));
        }
        form.set("remember", "1");
        r = await upstream(ep.url, {
          method: "POST",
          cookie: serializeCookie(jar),
          referer: ep.url,
          origin,
          form: form.toString(),
          secFetch: { site: "same-origin", mode: "navigate", dest: "document" },
          redirect: "manual",
        });
      }

      mergeSetCookie(jar, r.setCookie);
      a.status = r.status;
      a.location = r.location || undefined;

      const successCookies = jar.user || jar.access_token || jar.refresh_token;
      let json = null;
      try {
        json = r.body ? JSON.parse(r.body) : null;
      } catch {
        /* HTML */
      }
      const jsonOk =
        json &&
        (json.success === true ||
          json.valid === true ||
          json.logged_in === true ||
          json.authenticated === true ||
          json.redirect ||
          json.url);
      const jsonFail =
        json &&
        (json.success === false || json.error || json.message || json.valid === false);

      let code = "";
      let detail = "";

      if (r.error) {
        code = "network_error";
        detail = r.error;
      } else if (r.blocked) {
        code = "cf_blocked";
        detail = `POST bị Cloudflare challenge (HTTP ${r.status}).`;
      } else if (r.status === 429) {
        code = "rate_limited";
        detail = "HTTP 429 Too Many Requests (thử đăng nhập quá nhanh).";
      } else if (r.status === 401 || r.status === 403) {
        code = "bad_credentials";
        detail = `HTTP ${r.status}${jsonFail && json.message ? " — " + String(json.message) : ""}.`;
      } else if (r.status === 301 || r.status === 302 || r.status === 303) {
        const loc = (r.location || "").toLowerCase();
        if (successCookies || /lop-hoc|thong-tin|dashboard|home|trang-chu|profile/i.test(loc)) {
          code = "ok";
          detail = `Chuyển hướng tới ${r.location || "(trang trong)"}.`;
        } else if (/login|dang-nhap|auth|signin/i.test(loc)) {
          code = "bad_credentials";
          detail = `OLM quay về trang đăng nhập (${r.location || "location"}); tài khoản/mật khẩu không được chấp nhận.`;
        } else {
          code = "unknown";
          detail = `Redirect ${r.location || "(không rõ)"}; chưa thấy cookie phiên.`;
        }
      } else if (jsonOk) {
        code = "ok";
        detail = "JSON phản hồi báo thành công.";
      } else if (jsonFail) {
        code = "bad_credentials";
        detail = `OLM trả: ${String(json.message || json.error || "success=false").slice(0, 160)}.`;
      } else if (successCookies) {
        code = "ok";
        detail = "Nhận cookie phiên (user/access_token) sau POST.";
      } else if (r.status === 200 && /name=["']password["']|dang-nhap|login-form|auth-form/i.test(r.body || "")) {
        const errText = extractErrorText(r.body);
        code = "bad_credentials";
        detail = errText
          ? `Vẫn ở trang đăng nhập; OLM báo: ${errText}.`
          : "Vẫn ở trang đăng nhập (tài khoản/mật khẩu sai hoặc phiên chưa được tạo).";
      } else if (r.status >= 400) {
        code = "http_error";
        detail = `HTTP ${r.status}.`;
      } else {
        code = "unknown";
        detail = `HTTP ${r.status}, không nhận diện được kết quả.`;
      }

      a.code = code;
      a.detail = detail;
      attempts.push(a);

      if (code === "ok") {
        return {
          ok: true,
          verified: true,
          code: "ok",
          message: "Đăng nhập thành công.",
          attempts,
          cookies: jar,
          profile: profileFromJar(jar, payload.username),
        };
      }
    } catch (e) {
      a.method = a.method || "GET";
      a.code = "network_error";
      a.detail = e && e.message ? e.message : String(e);
      attempts.push(a);
    }
    await sleep(350);
  }

  const codes = attempts.map((x) => x.code);
  let code = "unknown";
  let message =
    "Đăng nhập trực tiếp chưa thành công. Xem mã lỗi và log từng bước bên dưới; thường do Cloudflare chặn IP máy chủ — hãy dùng tab Cookie trình duyệt.";
  if (codes.includes("cf_blocked")) {
    code = "cf_blocked";
    message =
      "OLM/Cloudflare chặn đăng nhập trực tiếp từ máy chủ/IP này (HTTP 403 — trang kiểm tra 'Just a moment…'). " +
      "Cách khắc phục: đăng nhập trên trình duyệt Chrome đã qua kiểm tra, rồi sang tab 'Cookie trình duyệt' dán cookie.";
  } else if (codes.includes("bad_credentials")) {
    code = "bad_credentials";
    message =
      "Sai tên đăng nhập hoặc mật khẩu (OLM từ chối yêu cầu). Kiểm tra lại chính xác tài khoản/mật khẩu; nếu chắc đúng mà vẫn lỗi, hãy dùng cookie trình duyệt.";
  } else if (codes.includes("rate_limited")) {
    code = "rate_limited";
    message = "OLM trả 429 (thử quá nhanh). Chờ 1–2 phút rồi thử lại, hoặc dùng cookie trình duyệt.";
  } else if (codes.includes("csrf_missing")) {
    code = "csrf_missing";
    message = "Không lấy được mã CSRF của trang đăng nhập (trang rỗng/bị chặn). Thử lại sau ít phút, hoặc dùng cookie trình duyệt.";
  } else if (codes.includes("network_error")) {
    code = "network_error";
    message = "Lỗi kết nối tới OLM (timeout/DNS/mạng). Kiểm tra kết nối mạng rồi thử lại.";
  } else if (codes.includes("http_error")) {
    code = "http_error";
    message = "OLM trả lỗi máy chủ (HTTP 5xx) ở một số bước. Thử lại sau ít phút hoặc dùng cookie trình duyệt.";
  }

  return {
    ok: false,
    verified: false,
    code,
    message,
    attempts,
    cookies: jar,
    profile: profileFromJar(jar, payload.username),
  };
}

async function loginCookie(payload) {
  const jar = parseCookieString(payload.cookie);
  const present = Object.keys(jar);

  if (!present.length) {
    return {
      ok: false,
      verified: false,
      code: "empty_cookie",
      message:
        "Không nhận được cookie hợp lệ: chuỗi rỗng hoặc thiếu định dạng name=value. Hãy dán nguyên header Cookie (ví dụ: access_token=…; refresh_token=…; user=…).",
      attempts: [],
      cookies: {},
      profile: null,
      verify: { status: 0, blocked: false, code: "empty_cookie", present: [], missing: SESSION_COOKIE_NAMES },
    };
  }

  const missing = SESSION_COOKIE_NAMES.filter((n) => !jar[n]);
  const sessionOk = hasSessionCookie(jar);

  const verify = { status: 0, blocked: false, code: "not_checked", present, missing, location: "", detail: "" };

  if (!sessionOk) {
    verify.code = "missing_session";
    return {
      ok: false,
      verified: false,
      code: "missing_session",
      message:
        `Chuỗi cookie thiếu phiên đăng nhập: cần ít nhất một trong ${SESSION_COOKIE_NAMES.join(", ")} ` +
        `(hiện có: ${present.slice(0, 10).join(", ") || "(không có)"}). ` +
        "Hãy đăng nhập lại trên olm.vn, F12 → Network → chọn request bất kỳ tới olm.vn → copy toàn bộ header Cookie.",
      attempts: [],
      cookies: jar,
      profile: null,
      verify,
    };
  }

  let decided = null;
  const vAttempts = [];
  for (const page of VERIFY_PAGES) {
    const r = await upstream(page, {
      cookie: serializeCookie(jar),
      referer: BASE_URL + "/",
      redirect: "manual",
      ua: UA_MOBILE,
    });
    vAttempts.push({ endpoint: page, status: r.status, code: r.code, blocked: r.blocked, detail: r.error || "" });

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
    const loggedIn = /Đăng xuất|logout|user-menu|Tài khoản của tôi|Hồ sơ|thông tin tài khoản|my-account/i.test(head);
    const loginForm = /name=["']password["']|id=["'](?:login|form-login)|form dang nhập|đăng nhập tài khoản/i.test(head);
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
      attempts: vAttempts,
      cookies: jar,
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
        `Đã nạp ${n} cookie (${present.slice(0, 8).join(", ")}). ` +
        "OLM/Cloudflare chặn máy chủ tự kiểm tra (HTTP challenge) nên không xác nhận được phiên, nhưng cookie vẫn dùng được nếu bạn copy từ trình duyệt đã đăng nhập. Khi gọi đề bị chặn, hãy dùng Nạp file HAR hoặc Dán JSON response.",
      attempts: vAttempts,
      cookies: jar,
      profile,
      verify,
    };
  }
  if (decided === "invalid_session") {
    return {
      ok: false,
      verified: false,
      code: "invalid_session",
      message:
        "Cookie không hợp lệ hoặc đã hết hạn: OLM vẫn trả trang đăng nhập/redirect về login. Hãy đăng nhập lại trên trình duyệt rồi copy cookie mới (access_token/refresh_token thường thay đổi sau mỗi phiên).",
      attempts: vAttempts,
      cookies: jar,
      profile,
      verify,
    };
  }
  if (verify.code === "network_error") {
    return {
      ok: true,
      verified: false,
      code: "network_error",
      message: `Đã nạp ${n} cookie nhưng kiểm tra lỗi mạng: ${verify.detail}. Thử lại hoặc dùng công cụ HAR/JSON.`,
      attempts: vAttempts,
      cookies: jar,
      profile,
      verify,
    };
  }
  // Không kết luận được: vẫn nạp cookie, đánh dấu chưa xác minh.
  return {
    ok: true,
    verified: false,
    code: "unknown_verify",
    message: `Đã nạp ${n} cookie nhưng không đối chiếu được trang tài khoản. Nếu dùng được bài thì tiếp tục; ngược lại hãy lấy cookie mới.`,
    attempts: vAttempts,
    cookies: jar,
    profile,
    verify,
  };
}

async function loginHandler(req, res) {
  if (req.method !== "POST") {
    return sendJson(res, 405, { ok: false, code: "method_not_allowed", message: "Chỉ hỗ trợ POST." });
  }
  const payload = await readJson(req);
  if (!payload || typeof payload !== "object") {
    return sendJson(res, 400, { ok: false, code: "bad_json", message: "JSON không hợp lệ." });
  }
  try {
    if (payload.mode === "cookie") {
      if (typeof payload.cookie !== "string" || !payload.cookie.trim()) {
        return sendJson(res, 400, { ok: false, code: "empty_cookie", message: "Thiếu chuỗi cookie." });
      }
      return sendJson(res, 200, await loginCookie(payload));
    }
    if (payload.mode === "password") {
      if (!payload.username || !payload.password) {
        return sendJson(res, 400, {
          ok: false,
          code: "missing_credentials",
          message: "Thiếu tên đăng nhập hoặc mật khẩu.",
        });
      }
      return sendJson(res, 200, await loginPassword(payload));
    }
    return sendJson(res, 400, {
      ok: false,
      code: "bad_mode",
      message: "mode phải là 'password' hoặc 'cookie'.",
    });
  } catch (e) {
    return sendJson(res, 500, { ok: false, code: "server_error", message: `Lỗi máy chủ: ${e.message}` });
  }
}

// ------------------------------------------------------------------ fetch proxy
async function fetchHandler(req, res) {
  if (req.method !== "POST") {
    return sendJson(res, 405, { ok: false, code: "method_not_allowed", message: "Chỉ hỗ trợ POST." });
  }
  const p = await readJson(req);
  if (!p || typeof p !== "object" || typeof p.url !== "string") {
    return sendJson(res, 400, { ok: false, code: "bad_json", message: "Thiếu url trong body JSON." });
  }
  if (!safeHost(p.url)) {
    return sendJson(res, 400, {
      ok: false,
      code: "bad_host",
      message: "url phải thuộc tên miền *.olm.vn (chỉ proxy nội bộ OLM).",
      url: p.url,
    });
  }
  const method = (p.method || "GET").toUpperCase();
  if (!["GET", "POST"].includes(method)) {
    return sendJson(res, 400, { ok: false, code: "bad_method", message: "method chỉ hỗ trợ GET/POST." });
  }

  try {
    const r = await upstream(p.url, {
      method,
      cookie: serializeCookie(p.cookies || {}),
      referer: p.referer || BASE_URL + "/",
      origin: p.origin || undefined,
      form: typeof p.body === "string" ? p.body : undefined,
      json: p.body && typeof p.body === "object" ? p.body : undefined,
      xhr: p.xhr !== false,
      redirect: "follow",
    });
    const merged = Object.assign({}, p.cookies || {});
    mergeSetCookie(merged, r.setCookie);
    sendJson(res, 200, {
      ok: !r.blocked && r.status < 400 && !r.error,
      code: r.error ? "network_error" : r.blocked ? "cf_blocked" : r.status >= 400 ? "http_error" : "ok",
      blocked: r.blocked,
      status: r.status,
      finalUrl: r.finalUrl,
      contentType: r.contentType,
      body: (r.body || "").slice(0, MAX_BODY),
      setCookie: r.setCookie,
      cookies: merged,
      error: r.error || undefined,
    });
  } catch (e) {
    sendJson(res, 502, { ok: false, code: "upstream_error", error: `Lỗi gọi olm.vn: ${e.message}` });
  }
}

async function healthHandler(req, res) {
  sendJson(res, 200, {
    ok: true,
    service: "olm-web-single",
    code: "ok",
    node: process.version,
    platform: process.env.VERCEL ? "vercel" : "local",
    time: new Date().toISOString(),
    endpoints: ["POST /api/login", "POST /api/fetch", "GET /api/health"],
  });
}

// ------------------------------------------------------------------ assets
const ASSETS = {
  "/": {
    "type": "text/html; charset=utf-8",
    "body": "<!DOCTYPE html>\n<html lang=\"vi\">\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <title>OLM Web — Đề &amp; Đáp án</title>\n  <link rel=\"icon\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath fill='%230b63ce' d='M12 3 1 8l11 5 9-4.09V17h2V8L12 3zm-7 9.25V17c0 1.66 3.13 3 7 3s7-1.34 7-3v-4.75l-7 3.18-7-3.18z'/%3E%3C/svg%3E\">\n  <link rel=\"stylesheet\" href=\"/css/styles.css\">\n</head>\n<body>\n<div id=\"app\">\n\n  <!-- ================= View: Đăng nhập ================= -->\n  <section id=\"view-login\" class=\"login-view\">\n    <div class=\"login-card\">\n      <div class=\"brand\">\n        <svg viewBox=\"0 0 24 24\" width=\"34\" height=\"34\" aria-hidden=\"true\"><path fill=\"#0b63ce\" d=\"M12 3 1 8l11 5 9-4.09V17h2V8L12 3zm-7 9.25V17c0 1.66 3.13 3 7 3s7-1.34 7-3v-4.75l-7 3.18-7-3.18z\"/></svg>\n        <div>\n          <h1>OLM Web</h1>\n          <p>Đề bài &amp; đáp án tài khoản của bạn</p>\n        </div>\n      </div>\n\n      <div class=\"tabs\" role=\"tablist\">\n        <button type=\"button\" class=\"tab active\" data-tab=\"password\" role=\"tab\">Tài khoản / Mật khẩu</button>\n        <button type=\"button\" class=\"tab\" data-tab=\"cookie\" role=\"tab\">Cookie trình duyệt</button>\n      </div>\n\n      <form id=\"form-password\" class=\"tab-panel active\" novalidate>\n        <label class=\"field\">\n          <span>Tên đăng nhập / email</span>\n          <input id=\"in-username\" type=\"text\" autocomplete=\"username\" placeholder=\"vd: hsc2ql_nguyenvana\">\n        </label>\n        <label class=\"field\">\n          <span>Mật khẩu</span>\n          <input id=\"in-password\" type=\"password\" autocomplete=\"current-password\" placeholder=\"Mật khẩu OLM\">\n        </label>\n        <button type=\"submit\" class=\"btn primary block\">Đăng nhập</button>\n        <p class=\"hint\">Nếu báo mã <b>cf_blocked</b> / <b>csrf_missing</b> / <b>rate_limited</b> (Cloudflare chặn hoặc quá nhiều request), hãy chuyển sang tab <b>Cookie trình duyệt</b>.</p>\n      </form>\n\n      <form id=\"form-cookie\" class=\"tab-panel\" novalidate>\n        <label class=\"field\">\n          <span>Chuỗi Cookie của phiên đã đăng nhập</span>\n          <textarea id=\"in-cookie\" rows=\"5\" placeholder=\"name1=value1; name2=value2; ...\"></textarea>\n        </label>\n        <button type=\"submit\" class=\"btn primary block\">Nạp cookie &amp; vào học</button>\n        <p class=\"hint\">Lấy cookie: đăng nhập olm.vn trên trình duyệt → F12 → <b>Network</b> → chọn request bất kỳ tới <b>olm.vn</b> → copy toàn bộ header <b>Cookie</b>. Phiên cần có: <b>user</b> hoặc <b>access_token</b> / <b>refresh_token</b>.</p>\n      </form>\n\n      <div id=\"login-status\" class=\"status-box hidden\"></div>\n\n      <details class=\"why-cookie\">\n        <summary>Vì sao nên dùng cookie?</summary>\n        <p>OLM đặt Cloudflare; máy chủ (Vercel) có thể bị chặn khi đăng nhập bằng mật khẩu. Cookie lấy từ chính trình duyệt đã vào được OLM sẽ ổn định hơn. Cookie chỉ được lưu trên trình duyệt của bạn (localStorage), không gửi đi đâu khác ngoài việc gọi olm.vn.</p>\n      </details>\n    </div>\n  </section>\n\n  <!-- ================= View: Ứng dụng ================= -->\n  <section id=\"view-app\" class=\"app-view hidden\">\n    <header class=\"topbar\">\n      <div class=\"brand-mini\">\n        <svg viewBox=\"0 0 24 24\" width=\"22\" height=\"22\" aria-hidden=\"true\"><path fill=\"#0b63ce\" d=\"M12 3 1 8l11 5 9-4.09V17h2V8L12 3zm-7 9.25V17c0 1.66 3.13 3 7 3s7-1.34 7-3v-4.75l-7 3.18-7-3.18z\"/></svg>\n        <span>OLM Web</span>\n      </div>\n      <div class=\"topbar-right\">\n        <span id=\"user-chip\" class=\"user-chip\"></span>\n        <button id=\"btn-logout\" class=\"btn ghost small\">Đăng xuất</button>\n      </div>\n    </header>\n\n    <main class=\"layout\">\n      <aside class=\"side\">\n        <div class=\"panel\">\n          <h2>Bài tập của tôi</h2>\n          <button id=\"btn-fetch-list\" class=\"btn primary small block\">\n            <svg viewBox=\"0 0 24 24\" width=\"15\" height=\"15\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M12 16l-6-6h12z\"/></svg>\n            Tải danh sách từ trang lớp học\n          </button>\n          <form id=\"form-add-link\" class=\"add-link\" novalidate>\n            <input id=\"in-exercise-url\" type=\"url\" placeholder=\"Dán link bài tập OLM…\" inputmode=\"url\">\n            <button type=\"submit\" class=\"btn small\">Thêm</button>\n          </form>\n          <div id=\"exercise-list\" class=\"exercise-list\"></div>\n        </div>\n\n        <div class=\"panel\">\n          <h2>Công cụ lấy đề (khi bị Cloudflare chặn)</h2>\n          <div class=\"tool-grid\">\n            <button id=\"btn-har\" class=\"tool-btn\">\n              <svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6zm2 16H8v-2h8v2zm0-4H8v-2h8v2zm-3-9.5V9h5.5L13 4.5z\"/></svg>\n              Nạp file HAR\n            </button>\n            <button id=\"btn-paste\" class=\"tool-btn\">\n              <svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M19 3h-4.18C14.4 1.84 13.3 1 12 1s-2.4.84-2.82 2H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V5a2 2 0 0 0-2-2zm-7 0c.55 0 1 .45 1 1s-.45 1-1 1-1-.45-1-1 .45-1 1-1zm2 14H7v-2h7v2zm3-4H7v-2h10v2zm0-4H7V7h10v2z\"/></svg>\n              Dán JSON response\n            </button>\n            <button id=\"btn-decode\" class=\"tool-btn\">\n              <svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M15.73 3H8.27L3 8.27v7.46L8.27 21h7.46L21 15.73V8.27L15.73 3zM12 17.3c-.72 0-1.3-.58-1.3-1.3s.58-1.3 1.3-1.3 1.3.58 1.3 1.3-.58 1.3-1.3 1.3zm1-4.3h-2V7h2v6z\"/></svg>\n              Giải mã chuỗi\n            </button>\n          </div>\n          <input type=\"file\" id=\"file-har\" accept=\".har,application/json\" class=\"hidden\">\n        </div>\n      </aside>\n\n      <section class=\"content\">\n        <div id=\"notice\" class=\"notice hidden\"></div>\n\n        <div id=\"question-toolbar\" class=\"q-toolbar hidden\">\n          <span id=\"q-count\" class=\"q-count\"></span>\n          <div class=\"row\">\n            <button class=\"btn small\" data-export=\"txt\">TXT</button>\n            <button class=\"btn small\" data-export=\"json\">JSON</button>\n            <button class=\"btn small\" data-export=\"html\">HTML</button>\n          </div>\n        </div>\n\n        <div id=\"question-list\" class=\"question-list\"></div>\n\n        <div id=\"empty-state\" class=\"empty-state\">\n          <h2>Chưa có câu hỏi nào</h2>\n          <ol>\n            <li>Đăng nhập tài khoản OLM (mật khẩu hoặc cookie trình duyệt).</li>\n            <li>Nhấn <b>Tải danh sách từ trang lớp học</b>, hoặc dán link bài tập rồi bấm <b>Thêm</b>.</li>\n            <li>Bấm <b>Xem đề &amp; đáp án</b> trên thẻ bài tập. Hệ thống tự giải mã câu hỏi và trích đáp án.</li>\n            <li>Nếu máy chủ bị Cloudflare chặn (báo 403), dùng <b>Nạp file HAR</b> hoặc <b>Dán JSON response</b> ở panel bên trái — cách này không cần gọi mạng.</li>\n          </ol>\n        </div>\n      </section>\n    </main>\n  </section>\n\n  <!-- ================= Modal công cụ ================= -->\n  <div id=\"modal\" class=\"modal hidden\">\n    <div class=\"modal-card\">\n      <header class=\"modal-head\">\n        <h3 id=\"modal-title\"></h3>\n        <button id=\"modal-close\" class=\"icon-btn\" aria-label=\"Đóng\">×</button>\n      </header>\n      <div id=\"modal-body\" class=\"modal-body\"></div>\n    </div>\n  </div>\n</div>\n\n<div id=\"toast\" class=\"toast hidden\"></div>\n\n<script type=\"module\" src=\"/js/app.js\"></script>\n</body>\n</html>\n"
  },
  "/index.html": {
    "type": "text/html; charset=utf-8",
    "body": "<!DOCTYPE html>\n<html lang=\"vi\">\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <title>OLM Web — Đề &amp; Đáp án</title>\n  <link rel=\"icon\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath fill='%230b63ce' d='M12 3 1 8l11 5 9-4.09V17h2V8L12 3zm-7 9.25V17c0 1.66 3.13 3 7 3s7-1.34 7-3v-4.75l-7 3.18-7-3.18z'/%3E%3C/svg%3E\">\n  <link rel=\"stylesheet\" href=\"/css/styles.css\">\n</head>\n<body>\n<div id=\"app\">\n\n  <!-- ================= View: Đăng nhập ================= -->\n  <section id=\"view-login\" class=\"login-view\">\n    <div class=\"login-card\">\n      <div class=\"brand\">\n        <svg viewBox=\"0 0 24 24\" width=\"34\" height=\"34\" aria-hidden=\"true\"><path fill=\"#0b63ce\" d=\"M12 3 1 8l11 5 9-4.09V17h2V8L12 3zm-7 9.25V17c0 1.66 3.13 3 7 3s7-1.34 7-3v-4.75l-7 3.18-7-3.18z\"/></svg>\n        <div>\n          <h1>OLM Web</h1>\n          <p>Đề bài &amp; đáp án tài khoản của bạn</p>\n        </div>\n      </div>\n\n      <div class=\"tabs\" role=\"tablist\">\n        <button type=\"button\" class=\"tab active\" data-tab=\"password\" role=\"tab\">Tài khoản / Mật khẩu</button>\n        <button type=\"button\" class=\"tab\" data-tab=\"cookie\" role=\"tab\">Cookie trình duyệt</button>\n      </div>\n\n      <form id=\"form-password\" class=\"tab-panel active\" novalidate>\n        <label class=\"field\">\n          <span>Tên đăng nhập / email</span>\n          <input id=\"in-username\" type=\"text\" autocomplete=\"username\" placeholder=\"vd: hsc2ql_nguyenvana\">\n        </label>\n        <label class=\"field\">\n          <span>Mật khẩu</span>\n          <input id=\"in-password\" type=\"password\" autocomplete=\"current-password\" placeholder=\"Mật khẩu OLM\">\n        </label>\n        <button type=\"submit\" class=\"btn primary block\">Đăng nhập</button>\n        <p class=\"hint\">Nếu báo mã <b>cf_blocked</b> / <b>csrf_missing</b> / <b>rate_limited</b> (Cloudflare chặn hoặc quá nhiều request), hãy chuyển sang tab <b>Cookie trình duyệt</b>.</p>\n      </form>\n\n      <form id=\"form-cookie\" class=\"tab-panel\" novalidate>\n        <label class=\"field\">\n          <span>Chuỗi Cookie của phiên đã đăng nhập</span>\n          <textarea id=\"in-cookie\" rows=\"5\" placeholder=\"name1=value1; name2=value2; ...\"></textarea>\n        </label>\n        <button type=\"submit\" class=\"btn primary block\">Nạp cookie &amp; vào học</button>\n        <p class=\"hint\">Lấy cookie: đăng nhập olm.vn trên trình duyệt → F12 → <b>Network</b> → chọn request bất kỳ tới <b>olm.vn</b> → copy toàn bộ header <b>Cookie</b>. Phiên cần có: <b>user</b> hoặc <b>access_token</b> / <b>refresh_token</b>.</p>\n      </form>\n\n      <div id=\"login-status\" class=\"status-box hidden\"></div>\n\n      <details class=\"why-cookie\">\n        <summary>Vì sao nên dùng cookie?</summary>\n        <p>OLM đặt Cloudflare; máy chủ (Vercel) có thể bị chặn khi đăng nhập bằng mật khẩu. Cookie lấy từ chính trình duyệt đã vào được OLM sẽ ổn định hơn. Cookie chỉ được lưu trên trình duyệt của bạn (localStorage), không gửi đi đâu khác ngoài việc gọi olm.vn.</p>\n      </details>\n    </div>\n  </section>\n\n  <!-- ================= View: Ứng dụng ================= -->\n  <section id=\"view-app\" class=\"app-view hidden\">\n    <header class=\"topbar\">\n      <div class=\"brand-mini\">\n        <svg viewBox=\"0 0 24 24\" width=\"22\" height=\"22\" aria-hidden=\"true\"><path fill=\"#0b63ce\" d=\"M12 3 1 8l11 5 9-4.09V17h2V8L12 3zm-7 9.25V17c0 1.66 3.13 3 7 3s7-1.34 7-3v-4.75l-7 3.18-7-3.18z\"/></svg>\n        <span>OLM Web</span>\n      </div>\n      <div class=\"topbar-right\">\n        <span id=\"user-chip\" class=\"user-chip\"></span>\n        <button id=\"btn-logout\" class=\"btn ghost small\">Đăng xuất</button>\n      </div>\n    </header>\n\n    <main class=\"layout\">\n      <aside class=\"side\">\n        <div class=\"panel\">\n          <h2>Bài tập của tôi</h2>\n          <button id=\"btn-fetch-list\" class=\"btn primary small block\">\n            <svg viewBox=\"0 0 24 24\" width=\"15\" height=\"15\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M12 16l-6-6h12z\"/></svg>\n            Tải danh sách từ trang lớp học\n          </button>\n          <form id=\"form-add-link\" class=\"add-link\" novalidate>\n            <input id=\"in-exercise-url\" type=\"url\" placeholder=\"Dán link bài tập OLM…\" inputmode=\"url\">\n            <button type=\"submit\" class=\"btn small\">Thêm</button>\n          </form>\n          <div id=\"exercise-list\" class=\"exercise-list\"></div>\n        </div>\n\n        <div class=\"panel\">\n          <h2>Công cụ lấy đề (khi bị Cloudflare chặn)</h2>\n          <div class=\"tool-grid\">\n            <button id=\"btn-har\" class=\"tool-btn\">\n              <svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6zm2 16H8v-2h8v2zm0-4H8v-2h8v2zm-3-9.5V9h5.5L13 4.5z\"/></svg>\n              Nạp file HAR\n            </button>\n            <button id=\"btn-paste\" class=\"tool-btn\">\n              <svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M19 3h-4.18C14.4 1.84 13.3 1 12 1s-2.4.84-2.82 2H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V5a2 2 0 0 0-2-2zm-7 0c.55 0 1 .45 1 1s-.45 1-1 1-1-.45-1-1 .45-1 1-1zm2 14H7v-2h7v2zm3-4H7v-2h10v2zm0-4H7V7h10v2z\"/></svg>\n              Dán JSON response\n            </button>\n            <button id=\"btn-decode\" class=\"tool-btn\">\n              <svg viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M15.73 3H8.27L3 8.27v7.46L8.27 21h7.46L21 15.73V8.27L15.73 3zM12 17.3c-.72 0-1.3-.58-1.3-1.3s.58-1.3 1.3-1.3 1.3.58 1.3 1.3-.58 1.3-1.3 1.3zm1-4.3h-2V7h2v6z\"/></svg>\n              Giải mã chuỗi\n            </button>\n          </div>\n          <input type=\"file\" id=\"file-har\" accept=\".har,application/json\" class=\"hidden\">\n        </div>\n      </aside>\n\n      <section class=\"content\">\n        <div id=\"notice\" class=\"notice hidden\"></div>\n\n        <div id=\"question-toolbar\" class=\"q-toolbar hidden\">\n          <span id=\"q-count\" class=\"q-count\"></span>\n          <div class=\"row\">\n            <button class=\"btn small\" data-export=\"txt\">TXT</button>\n            <button class=\"btn small\" data-export=\"json\">JSON</button>\n            <button class=\"btn small\" data-export=\"html\">HTML</button>\n          </div>\n        </div>\n\n        <div id=\"question-list\" class=\"question-list\"></div>\n\n        <div id=\"empty-state\" class=\"empty-state\">\n          <h2>Chưa có câu hỏi nào</h2>\n          <ol>\n            <li>Đăng nhập tài khoản OLM (mật khẩu hoặc cookie trình duyệt).</li>\n            <li>Nhấn <b>Tải danh sách từ trang lớp học</b>, hoặc dán link bài tập rồi bấm <b>Thêm</b>.</li>\n            <li>Bấm <b>Xem đề &amp; đáp án</b> trên thẻ bài tập. Hệ thống tự giải mã câu hỏi và trích đáp án.</li>\n            <li>Nếu máy chủ bị Cloudflare chặn (báo 403), dùng <b>Nạp file HAR</b> hoặc <b>Dán JSON response</b> ở panel bên trái — cách này không cần gọi mạng.</li>\n          </ol>\n        </div>\n      </section>\n    </main>\n  </section>\n\n  <!-- ================= Modal công cụ ================= -->\n  <div id=\"modal\" class=\"modal hidden\">\n    <div class=\"modal-card\">\n      <header class=\"modal-head\">\n        <h3 id=\"modal-title\"></h3>\n        <button id=\"modal-close\" class=\"icon-btn\" aria-label=\"Đóng\">×</button>\n      </header>\n      <div id=\"modal-body\" class=\"modal-body\"></div>\n    </div>\n  </div>\n</div>\n\n<div id=\"toast\" class=\"toast hidden\"></div>\n\n<script type=\"module\" src=\"/js/app.js\"></script>\n</body>\n</html>\n"
  },
  "/css/styles.css": {
    "type": "text/css; charset=utf-8",
    "body": "/* OLM Web — giao diện */\n:root {\n  --bg: #f3f6fb;\n  --card: #ffffff;\n  --ink: #1d2433;\n  --muted: #5c6779;\n  --line: #e3e8f0;\n  --primary: #0b63ce;\n  --primary-dark: #084a9c;\n  --primary-soft: #e8f2fc;\n  --success: #0a7d33;\n  --success-soft: #e7f6ec;\n  --warning: #b25c00;\n  --warning-soft: #fdf2e2;\n  --danger: #c0392b;\n  --radius: 14px;\n  --shadow: 0 1px 4px rgba(16, 42, 82, 0.08);\n}\n\n* { box-sizing: border-box; }\nhtml, body { margin: 0; padding: 0; }\nbody {\n  font-family: system-ui, -apple-system, \"Segoe UI\", Roboto, \"Helvetica Neue\", Arial, sans-serif;\n  background: var(--bg);\n  color: var(--ink);\n  line-height: 1.5;\n  font-size: 15px;\n}\n.hidden { display: none !important; }\nbutton { font-family: inherit; }\n\n/* ---------------- Nút ---------------- */\n.btn {\n  display: inline-flex; align-items: center; gap: 6px;\n  border: 1px solid var(--line); background: #fff; color: var(--ink);\n  padding: 9px 14px; border-radius: 10px; cursor: pointer;\n  font-size: 14px; font-weight: 600; text-decoration: none;\n  transition: background .15s, border-color .15s, color .15s;\n}\n.btn:hover { border-color: var(--primary); color: var(--primary); }\n.btn.primary { background: var(--primary); border-color: var(--primary); color: #fff; }\n.btn.primary:hover { background: var(--primary-dark); color: #fff; }\n.btn.ghost { background: transparent; }\n.btn.small { padding: 6px 10px; font-size: 13px; border-radius: 8px; }\n.btn.block { width: 100%; justify-content: center; }\n.btn:disabled { opacity: .55; cursor: not-allowed; }\n.icon-btn {\n  border: none; background: transparent; font-size: 22px; line-height: 1;\n  color: var(--muted); cursor: pointer; padding: 4px 8px; border-radius: 8px;\n}\n.icon-btn:hover { background: var(--bg); color: var(--ink); }\n\n/* ---------------- Đăng nhập ---------------- */\n.login-view { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; }\n.login-card {\n  width: 100%; max-width: 470px; background: var(--card);\n  border: 1px solid var(--line); border-radius: var(--radius);\n  box-shadow: var(--shadow); padding: 28px;\n}\n.brand { display: flex; gap: 14px; align-items: center; margin-bottom: 20px; }\n.brand h1 { font-size: 22px; margin: 0; }\n.brand p { margin: 2px 0 0; color: var(--muted); font-size: 13px; }\n\n.tabs { display: flex; background: var(--bg); border-radius: 10px; padding: 4px; margin-bottom: 18px; }\n.tab {\n  flex: 1; border: none; background: transparent; padding: 8px 10px;\n  border-radius: 8px; cursor: pointer; font-size: 13px; font-weight: 600; color: var(--muted);\n}\n.tab.active { background: #fff; color: var(--primary); box-shadow: var(--shadow); }\n\n.tab-panel { display: none; }\n.tab-panel.active { display: block; }\n.field { display: block; margin-bottom: 14px; }\n.field > span { display: block; font-size: 13px; font-weight: 600; margin-bottom: 6px; color: var(--muted); }\n.field input, .field textarea, .add-link input {\n  width: 100%; border: 1px solid var(--line); border-radius: 10px;\n  padding: 10px 12px; font-size: 14px; font-family: inherit; background: #fff; color: var(--ink);\n}\n.field input:focus, .field textarea:focus, .add-link input:focus {\n  outline: 2px solid var(--primary-soft); border-color: var(--primary);\n}\n.field textarea { resize: vertical; }\n.hint { font-size: 12.5px; color: var(--muted); margin: 10px 0 0; }\n\n.status-box { margin-top: 14px; padding: 10px 12px; border-radius: 10px; font-size: 13.5px; }\n.status-box.ok { background: var(--success-soft); color: var(--success); }\n.status-box.err { background: #fdecea; color: var(--danger); }\n.status-box .log { margin-top: 8px; font-size: 12px; color: var(--muted); white-space: pre-wrap; }\n\n.why-cookie { margin-top: 16px; font-size: 13px; color: var(--muted); }\n.why-cookie summary { cursor: pointer; font-weight: 600; color: var(--primary); }\n.why-cookie p { margin: 8px 0 0; }\n\n/* ---------------- Topbar ---------------- */\n.topbar {\n  position: sticky; top: 0; z-index: 20;\n  display: flex; align-items: center; justify-content: space-between;\n  background: var(--card); border-bottom: 1px solid var(--line); padding: 10px 18px;\n}\n.brand-mini { display: flex; align-items: center; gap: 8px; font-weight: 700; }\n.topbar-right { display: flex; align-items: center; gap: 12px; }\n.user-chip { font-size: 13px; color: var(--muted); max-width: 38vw; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }\n\n/* ---------------- Layout ---------------- */\n.layout {\n  display: grid; grid-template-columns: 360px 1fr; gap: 16px;\n  max-width: 1240px; margin: 0 auto; padding: 16px;\n}\n.panel {\n  background: var(--card); border: 1px solid var(--line);\n  border-radius: var(--radius); box-shadow: var(--shadow); padding: 16px; margin-bottom: 16px;\n}\n.panel h2 { font-size: 15px; margin: 0 0 12px; }\n\n.add-link { display: flex; gap: 8px; margin: 10px 0; }\n.add-link input { flex: 1; min-width: 0; }\n\n.exercise-list { display: flex; flex-direction: column; gap: 10px; margin-top: 12px; }\n.exercise-card {\n  border: 1px solid var(--line); border-radius: 12px; padding: 12px; background: #fff;\n}\n.exercise-card .ex-title { font-weight: 600; font-size: 13.5px; word-break: break-word; }\n.exercise-card .ex-url { font-size: 12px; color: var(--muted); word-break: break-all; margin: 4px 0 8px; }\n.exercise-card .ex-ids { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }\n.chip { font-size: 11.5px; background: var(--primary-soft); color: var(--primary-dark); border-radius: 999px; padding: 2px 9px; }\n.ex-actions { display: flex; gap: 8px; flex-wrap: wrap; }\n\n.tool-grid { display: grid; grid-template-columns: 1fr; gap: 8px; }\n.tool-btn {\n  display: flex; align-items: center; gap: 10px; text-align: left;\n  border: 1px solid var(--line); background: #fff; border-radius: 10px;\n  padding: 10px 12px; font-size: 13.5px; font-weight: 600; color: var(--ink); cursor: pointer;\n}\n.tool-btn:hover { border-color: var(--primary); color: var(--primary); }\n\n/* ---------------- Content ---------------- */\n.content { min-width: 0; }\n.notice { border-radius: 12px; padding: 12px 14px; margin-bottom: 14px; font-size: 13.5px; }\n.notice.info { background: var(--primary-soft); color: var(--primary-dark); }\n.notice.warn { background: var(--warning-soft); color: var(--warning); }\n.notice.err { background: #fdecea; color: var(--danger); }\n.notice.ok { background: var(--success-soft); color: var(--success); }\n\n.q-toolbar {\n  display: flex; align-items: center; justify-content: space-between; gap: 12px;\n  background: var(--card); border: 1px solid var(--line); border-radius: 12px;\n  padding: 10px 14px; margin-bottom: 14px; box-shadow: var(--shadow);\n}\n.q-count { font-weight: 700; font-size: 14px; }\n.q-toolbar .row { display: flex; gap: 8px; }\n\n.question-list { display: flex; flex-direction: column; gap: 14px; }\n.q-card {\n  background: var(--card); border: 1px solid var(--line); border-radius: var(--radius);\n  box-shadow: var(--shadow); padding: 16px;\n}\n.q-head { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; flex-wrap: wrap; }\n.q-num { font-weight: 800; color: var(--primary); }\n.q-badge { font-size: 12px; background: var(--primary-soft); color: var(--primary-dark); padding: 2px 10px; border-radius: 999px; }\n.q-title { margin: 0 0 10px; font-size: 14.5px; }\n.ans-list { margin: 0; padding: 0; list-style: none; }\n.ans-list li {\n  display: flex; gap: 8px; align-items: flex-start;\n  color: var(--success); font-weight: 600; font-size: 14px; padding: 6px 10px;\n  background: var(--success-soft); border-radius: 9px; margin-bottom: 6px;\n}\n.ans-list li svg { flex: 0 0 auto; margin-top: 2px; }\n.q-note { font-size: 12.5px; color: var(--warning); margin: 8px 0 0; }\n.q-detail { margin-top: 10px; }\n.q-detail summary { cursor: pointer; font-size: 12.5px; color: var(--muted); }\n.q-detail .raw {\n  margin-top: 10px; border: 1px solid var(--line); border-radius: 10px;\n  padding: 12px; font-size: 13px; overflow-x: auto; background: #fbfcfe;\n}\n.q-detail .raw img { max-width: 100%; }\n\n.empty-state {\n  background: var(--card); border: 1px dashed var(--line); border-radius: var(--radius);\n  padding: 26px; color: var(--muted);\n}\n.empty-state h2 { color: var(--ink); font-size: 16px; margin: 0 0 12px; }\n.empty-state ol { margin: 0; padding-left: 22px; }\n.empty-state li { margin-bottom: 8px; }\n\n/* ---------------- Modal ---------------- */\n.modal { position: fixed; inset: 0; background: rgba(20, 32, 54, .45); z-index: 40; display: flex; align-items: center; justify-content: center; padding: 18px; }\n.modal-card { background: #fff; border-radius: var(--radius); width: 100%; max-width: 640px; max-height: 86vh; display: flex; flex-direction: column; }\n.modal-head { display: flex; align-items: center; justify-content: space-between; padding: 14px 18px; border-bottom: 1px solid var(--line); }\n.modal-head h3 { margin: 0; font-size: 16px; }\n.modal-body { padding: 16px 18px; overflow-y: auto; }\n.modal-body textarea { width: 100%; min-height: 160px; border: 1px solid var(--line); border-radius: 10px; padding: 10px; font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 12.5px; resize: vertical; }\n.modal-body .row { display: flex; gap: 10px; margin-top: 12px; flex-wrap: wrap; }\n.modal-out { margin-top: 14px; border: 1px solid var(--line); border-radius: 10px; padding: 12px; white-space: pre-wrap; word-break: break-word; font-size: 13px; max-height: 40vh; overflow-y: auto; }\n\n/* ---------------- Toast ---------------- */\n.toast {\n  position: fixed; left: 50%; bottom: 26px; transform: translateX(-50%);\n  background: #1d2433; color: #fff; padding: 10px 18px; border-radius: 999px;\n  font-size: 13.5px; z-index: 60; max-width: 90vw; box-shadow: 0 6px 20px rgba(0,0,0,.25);\n}\n.toast.ok { background: var(--success); }\n.toast.err { background: var(--danger); }\n\n/* ---------------- Responsive ---------------- */\n@media (max-width: 900px) {\n  .layout { grid-template-columns: 1fr; }\n  .user-chip { display: none; }\n}\n\n.status-box .code-tag { font-weight: 700; color: var(--danger); margin-bottom: 6px; font-size: 12.5px; }\n.status-box.ok .code-tag { color: var(--success); }\n"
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
    "body": "// -*- coding: utf-8 -*-\n// OLM Web — frontend: dang nhap, danh sach bai tap, xem cau hoi + dap an.\n\nimport { decryptOlm } from \"./crypto.js\";\nimport { extractAnswers } from \"./answers.js\";\nimport {\n  handleResponse,\n  parseHar,\n  parseExerciseUrl,\n  extractExerciseLinks,\n  exportTxt,\n  exportJson,\n  exportHtml,\n  QUESTION_ENDPOINTS_GET,\n  EXERCISE_PAGES,\n  OLM_BASE,\n  TYPE_LABELS,\n} from \"./data.js\";\n\nconst $ = (sel) => document.querySelector(sel);\n\n// ------------------------------------------------------------- state\nconst STATE_KEY = \"olmweb.state.v1\";\nconst freshState = () => ({ cookies: {}, profile: null, exercises: [] });\n\nfunction loadState() {\n  try {\n    return JSON.parse(localStorage.getItem(STATE_KEY)) || freshState();\n  } catch {\n    return freshState();\n  }\n}\nlet state = loadState();\nlet questions = [];\n\nfunction saveState() {\n  localStorage.setItem(\n    STATE_KEY,\n    JSON.stringify({ cookies: state.cookies, profile: state.profile, exercises: state.exercises }),\n  );\n}\n\n// ------------------------------------------------------------- helpers\nasync function api(path, body) {\n  try {\n    const r = await fetch(path, {\n      method: \"POST\",\n      headers: { \"Content-Type\": \"application/json\" },\n      body: JSON.stringify(body),\n    });\n    return await r.json();\n  } catch (e) {\n    return { ok: false, error: String(e) };\n  }\n}\n\nfunction mergeServerCookies(data) {\n  if (!data || !data.cookies || typeof data.cookies !== \"object\") return;\n  state.cookies = Object.assign({}, state.cookies, data.cookies);\n  saveState();\n}\n\nfunction escapeHtml(s) {\n  return String(s ?? \"\").replace(/[&<>\"']/g, (c) => ({\n    \"&\": \"&amp;\", \"<\": \"&lt;\", \">\": \"&gt;\", '\"': \"&quot;\", \"'\": \"&#39;\",\n  }[c]));\n}\n\nlet toastTimer;\nfunction toast(msg, type = \"\") {\n  const t = $(\"#toast\");\n  t.textContent = msg;\n  t.className = `toast ${type}`;\n  clearTimeout(toastTimer);\n  toastTimer = setTimeout(() => t.classList.add(\"hidden\"), 3200);\n}\n\nfunction setNotice(msg, type = \"info\") {\n  const n = $(\"#notice\");\n  n.textContent = msg;\n  n.className = `notice ${type}`;\n}\nfunction clearNotice() {\n  $(\"#notice\").classList.add(\"hidden\");\n}\n\nfunction download(name, content, mime) {\n  const blob = new Blob([content], { type: mime });\n  const a = document.createElement(\"a\");\n  a.href = URL.createObjectURL(blob);\n  a.download = name;\n  document.body.appendChild(a);\n  a.click();\n  a.remove();\n  setTimeout(() => URL.revokeObjectURL(a.href), 1000);\n}\n\nfunction sanitize(dirty) {\n  if (typeof DOMParser === \"undefined\") return escapeHtml(dirty);\n  const doc = new DOMParser().parseFromString(dirty, \"text/html\");\n  doc.querySelectorAll(\"script,style,iframe,object,embed,link,meta,img,svg\").forEach((n) => n.remove());\n  doc.querySelectorAll(\"*\").forEach((el) => {\n    [...el.attributes].forEach((a) => {\n      const n = a.name.toLowerCase();\n      if (n.startsWith(\"on\") || ((n === \"href\" || n === \"src\") && !/^(https?:|data:)/.test(el.getAttribute(n) || \"\"))) {\n        el.removeAttribute(n);\n      }\n    });\n  });\n  return doc.body.innerHTML;\n}\n\n// ------------------------------------------------------------- views\nfunction showView(name) {\n  $(\"#view-login\").classList.toggle(\"hidden\", name !== \"login\");\n  $(\"#view-app\").classList.toggle(\"hidden\", name !== \"app\");\n  window.scrollTo(0, 0);\n}\n\n// Tabs đăng nhập\ndocument.querySelectorAll(\".tab\").forEach((btn) => {\n  btn.addEventListener(\"click\", () => {\n    document.querySelectorAll(\".tab\").forEach((b) => b.classList.remove(\"active\"));\n    document.querySelectorAll(\".tab-panel\").forEach((p) => p.classList.remove(\"active\"));\n    btn.classList.add(\"active\");\n    $(`#form-${btn.dataset.tab}`).classList.add(\"active\");\n  });\n});\n\nfunction setStatus(msg, type, attempts, code) {\n  const el = $(\"#login-status\");\n  el.className = `status-box ${type || \"\"}`;\n  el.innerHTML = \"\";\n  if (code) {\n    const tag = document.createElement(\"div\");\n    tag.className = \"code-tag\";\n    tag.textContent = \"Mã lỗi: \" + code;\n    el.appendChild(tag);\n  }\n  const line = document.createElement(\"div\");\n  line.textContent = msg;\n  el.appendChild(line);\n  if (attempts && attempts.length) {\n    const log = document.createElement(\"div\");\n    log.className = \"log\";\n    log.textContent = attempts\n      .map((a) => {\n        if (typeof a === \"string\") return a;\n        const parts = [(a.method || \"?\") + \" \" + (a.endpoint || \"\") + \" → HTTP \" + (a.status || 0)];\n        if (a.code) parts.push(\"[\" + a.code + \"]\");\n        if (a.detail) parts.push(a.detail);\n        if (a.location) parts.push(\"redirect: \" + a.location);\n        return parts.join(\" \");\n      })\n      .join(\"\\n\");\n    el.appendChild(log);\n  }\n}\n\nfunction renderUser() {\n  const p = state.profile;\n  $(\"#user-chip\").textContent = p && p.username ? `Đang nhập: ${p.username}` : \"Phiên cookie\";\n}\n\nfunction applySession(cookies, profile) {\n  state.cookies = cookies || {};\n  state.profile = profile || state.profile || { username: null };\n  saveState();\n  renderUser();\n  renderExercises();\n  renderQuestions();\n  showView(\"app\");\n}\n\n// ------------------------------------------------------------- login\n$(\"#form-password\").addEventListener(\"submit\", async (e) => {\n  e.preventDefault();\n  const username = $(\"#in-username\").value.trim();\n  const password = $(\"#in-password\").value;\n  if (!username || !password) {\n    toast(\"Nhập đủ tài khoản và mật khẩu.\", \"err\");\n    return;\n  }\n  const btn = e.target.querySelector(\"button\");\n  btn.disabled = true;\n  setStatus(\"Đang đăng nhập…\", \"\");\n  const data = await api(\"/api/login\", { mode: \"password\", username, password });\n  btn.disabled = false;\n  mergeServerCookies(data);\n  if (data.ok) {\n    setStatus(data.message, \"ok\", data.attempts, data.code);\n    applySession(data.cookies, data.profile);\n  } else {\n    setStatus(data.message, \"err\", data.attempts, data.code);\n    if ([\"cf_blocked\", \"csrf_missing\", \"rate_limited\", \"http_error\"].includes(data.code)) {\n      document.querySelector('.tab[data-tab=\"cookie\"]').click();\n      toast(\"Đăng nhập mật khẩu không thành công (\" + data.code + \") — hãy dùng tab Cookie trình duyệt.\", \"err\");\n    }\n  }\n});\n\n$(\"#form-cookie\").addEventListener(\"submit\", async (e) => {\n  e.preventDefault();\n  const cookie = $(\"#in-cookie\").value.trim();\n  if (!cookie) {\n    toast(\"Dán chuỗi cookie trước.\", \"err\");\n    return;\n  }\n  const btn = e.target.querySelector(\"button\");\n  btn.disabled = true;\n  const data = await api(\"/api/login\", { mode: \"cookie\", cookie });\n  btn.disabled = false;\n  mergeServerCookies(data);\n  if (data.ok) {\n    setStatus(data.message, \"ok\", data.attempts, data.code);\n    applySession(data.cookies, data.profile);\n    if (data.code === \"verify_blocked\") {\n      setNotice(\"Đã nạp cookie nhưng OLM/Cloudflare chặn máy chủ tự kiểm tra (HTTP \" + ((data.verify && data.verify.status) || \"?\") + \"). Cookie vẫn dùng được nếu lấy từ trình duyệt đã đăng nhập; khi gọi đề bị chặn hãy dùng Nạp file HAR / Dán JSON response.\", \"warn\");\n    } else if (data.code === \"valid\") {\n      toast(\"Xác thực cookie thành công.\", \"ok\");\n    }\n  } else {\n    setStatus(data.message, \"err\", data.attempts, data.code);\n    if (data.verify && data.verify.missing && data.verify.missing.length) {\n      const extra = document.createElement(\"div\");\n      extra.className = \"log\";\n      extra.textContent = \"Thiếu: \" + data.verify.missing.join(\", \") + \" | Có: \" + (data.verify.present || []).join(\", \");\n      $(\"#login-status\").appendChild(extra);\n    }\n  }\n});\n\n$(\"#btn-logout\").addEventListener(\"click\", () => {\n  state = freshState();\n  questions = [];\n  saveState();\n  $(\"#login-status\").className = \"status-box hidden\";\n  showView(\"login\");\n});\n\n// ------------------------------------------------------------- bài tập\n$(\"#btn-fetch-list\").addEventListener(\"click\", async () => {\n  const btn = $(\"#btn-fetch-list\");\n  btn.disabled = true;\n  setNotice(\"Đang tải trang lớp học…\");\n  let added = 0;\n  let blocked = 0;\n  for (const page of EXERCISE_PAGES) {\n    const res = await api(\"/api/fetch\", { url: page, cookies: state.cookies, referer: `${OLM_BASE}/` });\n    mergeServerCookies(res);\n    if (!res || res.blocked || !res.ok || typeof res.body !== \"string\") {\n      blocked += 1;\n      continue;\n    }\n    const links = extractExerciseLinks(res.body, page);\n    for (const l of links) {\n      if (!state.exercises.some((x) => x.url === l.href)) {\n        state.exercises.unshift({\n          id: Date.now() + added,\n          title: l.title,\n          url: l.href,\n          ids: parseExerciseUrl(l.href),\n        });\n        added += 1;\n      }\n    }\n  }\n  saveState();\n  renderExercises();\n  if (added > 0) {\n    setNotice(`Đã tìm thấy ${added} bài tập. Bấm “Xem đề & đáp án” trên thẻ bài tập.`, \"ok\");\n  } else if (blocked === EXERCISE_PAGES.length) {\n    setNotice(\"Cloudflare chặn tải trực tiếp từ máy chủ. Hãy dùng “Nạp file HAR” hoặc “Dán JSON response”, hoặc dán link bài tập rồi dùng response của bài đó.\", \"warn\");\n  } else {\n    setNotice(\"Không thấy link bài tập trên trang; hãy dán link bài tập vào ô phía trên.\", \"warn\");\n  }\n  btn.disabled = false;\n});\n\n$(\"#form-add-link\").addEventListener(\"submit\", (e) => {\n  e.preventDefault();\n  const url = $(\"#in-exercise-url\").value.trim();\n  if (!url) {\n    toast(\"Dán link bài tập trước.\", \"err\");\n    return;\n  }\n  if (!/^https?:\\/\\/([\\w-]+\\.)*olm\\.vn/i.test(url)) {\n    toast(\"Link phải thuộc tên miền olm.vn.\", \"err\");\n    return;\n  }\n  if (!state.exercises.some((x) => x.url === url)) {\n    state.exercises.unshift({\n      id: Date.now(),\n      title: url.replace(/^https?:\\/\\//, \"\"),\n      url,\n      ids: parseExerciseUrl(url),\n    });\n    saveState();\n  }\n  $(\"#in-exercise-url\").value = \"\";\n  renderExercises();\n  toast(\"Đã thêm bài tập.\");\n});\n\nfunction renderExercises() {\n  const box = $(\"#exercise-list\");\n  if (!state.exercises.length) {\n    box.innerHTML = '<p class=\"hint\">Chưa có bài tập. Tải danh sách hoặc dán link bài tập.</p>';\n    return;\n  }\n  box.innerHTML = state.exercises\n    .map((ex) => {\n      const chips = Object.entries(ex.ids || {})\n        .map(([k, v]) => `<span class=\"chip\">${k}=${escapeHtml(String(v))}</span>`)\n        .join(\"\");\n      return `\n      <div class=\"exercise-card\" data-id=\"${ex.id}\">\n        <div class=\"ex-title\">${escapeHtml(ex.title)}</div>\n        <div class=\"ex-url\">${escapeHtml(ex.url)}</div>\n        <div class=\"ex-ids\">${chips}</div>\n        <div class=\"ex-actions\">\n          <button class=\"btn primary small\" data-act=\"view\">Xem đề &amp; đáp án</button>\n          <a class=\"btn small\" href=\"${escapeHtml(ex.url)}\" target=\"_blank\" rel=\"noopener\">Mở trên OLM</a>\n        </div>\n      </div>`;\n    })\n    .join(\"\");\n}\n\n$(\"#exercise-list\").addEventListener(\"click\", (e) => {\n  const btn = e.target.closest(\"[data-act='view']\");\n  if (!btn) return;\n  const card = btn.closest(\".exercise-card\");\n  openExercise(Number(card.dataset.id));\n});\n\nasync function openExercise(id) {\n  const ex = state.exercises.find((x) => x.id === id);\n  if (!ex) return;\n  setNotice(\"Đang thử gọi API lấy câu hỏi…\");\n  const ids = ex.ids || parseExerciseUrl(ex.url);\n  let collected = [];\n\n  for (const ep of QUESTION_ENDPOINTS_GET) {\n    const u = new URL(ep);\n    const q = u.searchParams;\n    q.set(\"belongs\", \"1\");\n    if (ids.id_cate) q.set(\"id_cate\", ids.id_cate);\n    if (ids.id_courseware) {\n      q.set(\"id_courseware\", ids.id_courseware);\n      q.set(\"i_c\", ids.id_courseware);\n    }\n    if (ids.id_school) q.set(\"id_school\", ids.id_school);\n    if (ids.id_group) q.set(\"id_group\", ids.id_group);\n\n    const res = await api(\"/api/fetch\", { url: u.toString(), cookies: state.cookies, referer: ex.url });\n    mergeServerCookies(res);\n    if (\n      res &&\n      !res.blocked &&\n      typeof res.body === \"string\" &&\n      (res.body.includes(\"questions\") || res.body.includes(\"json_content\"))\n    ) {\n      const qs = handleResponse(ep, res.body);\n      if (qs.length) {\n        collected = qs;\n        break;\n      }\n    }\n  }\n\n  if (collected.length) {\n    questions = collected;\n    renderQuestions();\n    clearNotice();\n    toast(`Đã nạp ${questions.length} câu.`);\n  } else {\n    setNotice(\"Chưa lấy được đề trực tiếp (Cloudflare 403 hoặc route chưa khớp). Dùng “Dán JSON response” hoặc “Nạp file HAR” ở panel bên trái.\", \"warn\");\n    openPasteModal(ex.url);\n  }\n}\n\n// ------------------------------------------------------------- modal công cụ\nfunction openModal(title, bodyHtml) {\n  $(\"#modal-title\").textContent = title;\n  $(\"#modal-body\").innerHTML = bodyHtml;\n  $(\"#modal\").classList.remove(\"hidden\");\n}\nfunction closeModal() {\n  $(\"#modal\").classList.add(\"hidden\");\n  $(\"#modal-body\").innerHTML = \"\";\n}\n$(\"#modal-close\").addEventListener(\"click\", closeModal);\n$(\"#modal\").addEventListener(\"click\", (e) => {\n  if (e.target.id === \"modal\") closeModal();\n});\n\n$(\"#btn-paste\").addEventListener(\"click\", () => openPasteModal(\"\"));\n\nfunction openPasteModal(hintUrl) {\n  openModal(\n    \"Dán JSON response của API câu hỏi\",\n    `<p class=\"hint\">Mở bài tập trên olm.vn → F12 → <b>Network</b> → tải lại trang → tìm request <b>get-question…</b> → tab <b>Response</b> → copy toàn bộ JSON → dán vào ô dưới.\n     ${hintUrl ? `<br>Link bài tập: <code>${escapeHtml(hintUrl)}</code>` : \"\"}</p>\n     <textarea id=\"paste-json\" placeholder='{\"questions\":[ ... ]}'></textarea>\n     <div class=\"row\">\n       <button class=\"btn primary small\" id=\"btn-paste-go\">Giải mã &amp; hiển thị đáp án</button>\n     </div>`,\n  );\n  $(\"#btn-paste-go\").addEventListener(\"click\", () => {\n    const txt = $(\"#paste-json\").value;\n    if (!txt.trim()) {\n      toast(\"Chưa dán JSON.\", \"err\");\n      return;\n    }\n    const qs = handleResponse(\"\", txt);\n    if (qs.length) {\n      questions = qs;\n      renderQuestions();\n      closeModal();\n      clearNotice();\n      toast(`Đã nạp ${qs.length} câu.`);\n    } else {\n      toast(\"JSON này không chứa câu hỏi hợp lệ.\", \"err\");\n    }\n  });\n}\n\n$(\"#btn-har\").addEventListener(\"click\", () => $(\"#file-har\").click());\n$(\"#file-har\").addEventListener(\"change\", async (e) => {\n  const file = e.target.files[0];\n  if (!file) return;\n  const text = await file.text();\n  const entries = parseHar(text);\n  const qs = [];\n  for (const en of entries) qs.push(...handleResponse(en.url, en.body));\n  if (qs.length) {\n    questions = qs;\n    renderQuestions();\n    clearNotice();\n    toast(`Đã đọc ${entries.length} response, nạp ${qs.length} câu.`);\n  } else {\n    toast(\"File HAR không có response câu hỏi (get-question…).\", \"err\");\n  }\n  e.target.value = \"\";\n});\n\n$(\"#btn-decode\").addEventListener(\"click\", () => {\n  openModal(\n    \"Giải mã chuỗi nội dung OLM\",\n    `<p class=\"hint\">Dán chuỗi <code>content</code> / <code>json_content</code> (base64-XOR) để giải mã về HTML/JSON gốc.</p>\n     <textarea id=\"decode-in\" placeholder=\"Chuỗi mã hóa…\"></textarea>\n     <div class=\"row\">\n       <button class=\"btn primary small\" id=\"btn-decode-go\">Giải mã</button>\n       <button class=\"btn small\" id=\"btn-decode-dl\" disabled>Tải HTML</button>\n     </div>\n     <div id=\"decode-ans\"></div>\n     <pre id=\"decode-out\" class=\"modal-out hidden\"></pre>`,\n  );\n  let lastDec = \"\";\n  $(\"#btn-decode-go\").addEventListener(\"click\", () => {\n    const dec = decryptOlm($(\"#decode-in\").value.trim());\n    const out = $(\"#decode-out\");\n    if (!dec) {\n      toast(\"Giải mã thất bại — chuỗi rỗng hoặc sai khóa.\", \"err\");\n      return;\n    }\n    lastDec = dec;\n    out.textContent = dec;\n    out.classList.remove(\"hidden\");\n    $(\"#btn-decode-dl\").disabled = false;\n    const ans = extractAnswers(dec);\n    const box = $(\"#decode-ans\");\n    if (ans && ans.length) {\n      box.innerHTML =\n        '<ul class=\"ans-list\">' +\n        ans.map((a) => `<li><svg viewBox=\"0 0 24 24\" width=\"15\" height=\"15\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M9 16.17 4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z\"/></svg><span>${escapeHtml(a)}</span></li>`).join(\"\") +\n        \"</ul>\";\n    } else {\n      box.innerHTML = \"\";\n    }\n  });\n  $(\"#btn-decode-dl\").addEventListener(\"click\", () => {\n    if (!lastDec) return;\n    download(`decoded-${Date.now()}.html`, lastDec, \"text/html\");\n  });\n});\n\n// ------------------------------------------------------------- câu hỏi\nfunction typeBadge(q) {\n  if (q.qtype && TYPE_LABELS[q.qtype]) return TYPE_LABELS[q.qtype];\n  return \"Câu hỏi\";\n}\n\nfunction renderQuestions() {\n  const list = $(\"#question-list\");\n  if (!questions.length) {\n    list.innerHTML = \"\";\n    $(\"#question-toolbar\").classList.add(\"hidden\");\n    $(\"#empty-state\").classList.remove(\"hidden\");\n    return;\n  }\n  $(\"#empty-state\").classList.add(\"hidden\");\n  $(\"#question-toolbar\").classList.remove(\"hidden\");\n  $(\"#q-count\").textContent = `${questions.length} câu`;\n  const checkSvg = '<svg viewBox=\"0 0 24 24\" width=\"15\" height=\"15\" aria-hidden=\"true\"><path fill=\"currentColor\" d=\"M9 16.17 4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z\"/></svg>';\n  list.innerHTML = questions\n    .map((q) => {\n      const answers = q.answers.map((a) => `<li>${checkSvg}<span>${escapeHtml(a)}</span></li>`).join(\"\");\n      const raw = q.decryptedHtml\n        ? `<details class=\"q-detail\"><summary>Xem nội dung gốc đã giải mã</summary><div class=\"raw\">${sanitize(q.decryptedHtml)}</div></details>`\n        : \"\";\n      return `\n      <article class=\"q-card\">\n        <div class=\"q-head\">\n          <span class=\"q-num\">Câu ${q.idx}</span>\n          <span class=\"q-badge\">${escapeHtml(typeBadge(q))}</span>\n          ${q.qid ? `<span class=\"chip\">#${escapeHtml(q.qid)}</span>` : \"\"}\n        </div>\n        <p class=\"q-title\">${escapeHtml(q.title)}</p>\n        <ul class=\"ans-list\">${answers}</ul>\n        ${q.note ? `<p class=\"q-note\">${escapeHtml(q.note)}</p>` : \"\"}\n        ${raw}\n      </article>`;\n    })\n    .join(\"\");\n}\n\ndocument.querySelectorAll(\"[data-export]\").forEach((btn) => {\n  btn.addEventListener(\"click\", () => {\n    if (!questions.length) return;\n    const kind = btn.dataset.export;\n    const map = {\n      txt: [exportTxt(questions), \"txt\", \"text/plain;charset=utf-8\"],\n      json: [exportJson(questions), \"json\", \"application/json;charset=utf-8\"],\n      html: [exportHtml(questions), \"html\", \"text/html;charset=utf-8\"],\n    };\n    const [content, ext, mime] = map[kind];\n    download(`dap-an-${Date.now()}.${ext}`, content, mime);\n    toast(\"Đã tải file đáp án.\");\n  });\n});\n\n// ------------------------------------------------------------- khởi động\nrenderExercises();\nrenderQuestions();\nif (state.cookies && Object.keys(state.cookies).length) {\n  applySession(state.cookies, state.profile);\n  setNotice(\"Đã khôi phục phiên đã lưu trên trình duyệt này.\", \"info\");\n} else {\n  showView(\"login\");\n}\n"
  }
};

const MIME_BY_EXT = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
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
    if (req.method === "GET" && p === "/api/health") return await healthHandler(req, res);
    if (req.method === "POST" && p === "/api/login") return await loginHandler(req, res);
    if (req.method === "POST" && p === "/api/fetch") return await fetchHandler(req, res);
    if (p.startsWith("/api/")) {
      return sendJson(res, 404, { ok: false, code: "not_found", error: "API không tồn tại: " + p });
    }
    if (req.method === "GET" || req.method === "HEAD") {
      if (p === "/" || p === "/index.html") return sendAsset(res, "/");
      if (ASSETS[p]) return sendAsset(res, p);
      return sendAsset(res, "/"); // SPA fallback
    }
    return sendJson(res, 405, { ok: false, code: "method_not_allowed", error: "Chỉ hỗ trợ GET và POST." });
  } catch (e) {
    return sendJson(res, 500, { ok: false, code: "server_error", error: `Lỗi máy chủ: ${e.message}` });
  }
}

module.exports = handler;

// Chay doc lap: node server.js  (Termux / local)
if (require.main === module) {
  const port = Number(process.env.PORT) || 3000;
  const server = http.createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch((e) => {
      sendJson(res, 500, { ok: false, code: "server_error", error: String(e && e.message || e) });
    });
  });
  server.on("clientError", (err, socket) => {
    socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
  });
  server.listen(port, () => {
    console.log(`OLM Web dang chay: http://localhost:${port}`);
    console.log("Nhan Ctrl+C de dung. API: POST /api/login, POST /api/fetch, GET /api/health");
  });
}
