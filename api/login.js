// -*- coding: utf-8 -*-
// POST /api/login
// Body: { mode:"password", username, password } | { mode:"cookie", cookie:"..." }
// Tra ve: { ok, message, attempts?, cookies, profile, verify? }
// Port olm/client.py: login_password() + import_cookie_string() + whoami().

import { LOGIN_ENDPOINTS, BASE_URL } from "../lib/config.js";
import {
  readJson,
  parseCookieString,
  serializeCookie,
  mergeSetCookie,
  extractCsrf,
  looksBlocked,
  profileFromJar,
  upstreamFetch,
} from "./_util.js";

async function loginPassword(payload) {
  const jar = {};
  const attempts = [];

  for (const ep of LOGIN_ENDPOINTS) {
    try {
      let csrfToken = "";
      let hidden = {};
      if (ep.csrf) {
        const pre = await upstreamFetch(ep.url, {
          cookie: serializeCookie(jar),
          referer: ep.url,
        });
        mergeSetCookie(jar, pre.setCookie);
        attempts.push(`GET ${ep.url} -> ${pre.status}`);
        const c = extractCsrf(pre.body);
        csrfToken = c.token;
        hidden = c.hidden;
      }

      const body = new URLSearchParams(hidden);
      if (csrfToken) {
        body.set("_token", csrfToken);
        body.set("csrf-token", csrfToken);
        body.set("X-CSRF-TOKEN", csrfToken);
      }
      for (const [stdName, candidates] of Object.entries(ep.fields)) {
        const value = stdName === "username" ? payload.username : payload.password;
        for (const fieldName of candidates) body.set(fieldName, value);
      }

      const origin = new URL(ep.url).origin;
      const r = await upstreamFetch(ep.url, {
        method: "POST",
        cookie: serializeCookie(jar),
        referer: ep.url,
        form: body.toString(),
        extraHeaders: { Origin: origin },
      });
      mergeSetCookie(jar, r.setCookie);
      attempts.push(`POST ${ep.url} -> ${r.status}`);

      let data = null;
      try {
        data = JSON.parse(r.body);
      } catch {
        /* HTML response */
      }
      const okJson =
        data &&
        (data.success === true ||
          data.valid === true ||
          data.logged_in === true ||
          data.redirect ||
          data.url);

      if (jar.user || okJson) {
        return {
          ok: true,
          message: "Đăng nhập thành công.",
          attempts,
          cookies: jar,
          profile: profileFromJar(jar),
        };
      }
      if (looksBlocked(r.status, r.body)) {
        attempts.push("Cloudflare chặn request (403/429) — nên dùng cookie trình duyệt.");
        continue;
      }
    } catch (e) {
      attempts.push(`lỗi: ${e.message}`);
    }
  }

  return {
    ok: false,
    message:
      "Đăng nhập trực tiếp thất bại (Cloudflare thường chặn request không phải trình duyệt). Hãy dùng tab Nạp cookie trình duyệt.",
    attempts,
    cookies: jar,
    profile: profileFromJar(jar),
  };
}

async function loginCookie(payload) {
  const jar = parseCookieString(payload.cookie);
  if (!Object.keys(jar).length) {
    return { ok: false, message: "Không nhận được cookie hợp lệ.", cookies: {} };
  }

  let verify = { status: 0, blocked: true, body: "" };
  try {
    const r = await upstreamFetch(`${BASE_URL}/thong-tin-tai-khoan/info`, {
      cookie: serializeCookie(jar),
      referer: `${BASE_URL}/`,
    });
    verify = { status: r.status, blocked: looksBlocked(r.status, r.body), body: r.body };
  } catch (e) {
    verify.error = e.message;
  }

  return {
    ok: true,
    message: `Đã nạp ${Object.keys(jar).length} cookie (${Object.keys(jar).slice(0, 8).join(", ")}).`,
    cookies: jar,
    profile: profileFromJar(jar),
    verify: { status: verify.status, blocked: verify.blocked },
  };
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.status(405).json({ ok: false, message: "Method not allowed" });
    return;
  }
  const payload = await readJson(req);
  if (!payload) {
    res.status(400).json({ ok: false, message: "JSON không hợp lệ" });
    return;
  }

  try {
    if (payload.mode === "cookie") {
      res.json(await loginCookie(payload));
      return;
    }
    if (payload.mode === "password") {
      if (!payload.username || !payload.password) {
        res.status(400).json({ ok: false, message: "Thiếu tên đăng nhập hoặc mật khẩu." });
        return;
      }
      res.json(await loginPassword(payload));
      return;
    }
    res.status(400).json({ ok: false, message: "mode phải là 'password' hoặc 'cookie'." });
  } catch (e) {
    res.status(500).json({ ok: false, message: `Lỗi máy chủ: ${e.message}` });
  }
}
