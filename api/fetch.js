// -*- coding: utf-8 -*-
// POST /api/fetch — proxy HTTP giup trinh duong goi olm.vn (tranh CORS,
// giup gan cookie phien). Chi cho phep ten mien thuoc olm.vn.
// Body: { url, method?, cookies?, referer?, body? }
// Tra ve: { ok, status, finalUrl, contentType, body, blocked, setCookie }

import { BASE_URL } from "../lib/config.js";
import {
  readJson,
  safeHost,
  serializeCookie,
  looksBlocked,
  upstreamFetch,
} from "./_util.js";

const MAX_BODY = 800_000;

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.status(405).json({ ok: false, message: "Method not allowed" });
    return;
  }
  const p = await readJson(req);
  if (!p || !p.url || !safeHost(p.url)) {
    res.status(400).json({
      ok: false,
      error: "url không hợp lệ hoặc không thuộc tên miền olm.vn",
    });
    return;
  }

  const method = (p.method || "GET").toUpperCase();
  if (!["GET", "POST"].includes(method)) {
    res.status(400).json({ ok: false, error: "method chỉ hỗ trợ GET/POST" });
    return;
  }

  try {
    const r = await upstreamFetch(p.url, {
      method,
      cookie: serializeCookie(p.cookies || {}),
      referer: p.referer || `${BASE_URL}/`,
      form: typeof p.body === "string" ? p.body : undefined,
    });
    const blocked = looksBlocked(r.status, r.body);
    res.json({
      ok: !blocked,
      status: r.status,
      finalUrl: r.finalUrl,
      contentType: r.contentType,
      body: r.body.slice(0, MAX_BODY),
      blocked,
      setCookie: r.setCookie,
    });
  } catch (e) {
    res.status(502).json({ ok: false, error: `Lỗi gọi olm.vn: ${e.message}` });
  }
}
