// -*- coding: utf-8 -*-
// Dung chung cho cac serverless function: doc body, cookie jar, CSRF,
// chan proxy theo ten mien, goi upstream kiem Cloudflare.

import { USER_AGENT, ALLOWED_HOST_SUFFIXES } from "../lib/config.js";

export async function readBody(req) {
  let raw = "";
  for await (const chunk of req.body) raw += chunk;
  return raw;
}

export async function readJson(req) {
  const raw = await readBody(req);
  try {
    return JSON.parse(raw || "{}");
  } catch {
    return null;
  }
}

export function parseCookieString(str) {
  const jar = {};
  String(str || "")
    .split(";")
    .forEach((part) => {
      const i = part.indexOf("=");
      if (i <= 0) return;
      const name = part.slice(0, i).trim();
      const value = part.slice(i + 1).trim();
      if (name) jar[name] = value;
    });
  return jar;
}

export function serializeCookie(jar) {
  return Object.entries(jar || {})
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
}

export function mergeSetCookie(jar, setCookieHeaders) {
  for (const sc of setCookieHeaders || []) {
    const first = String(sc).split(";")[0];
    const i = first.indexOf("=");
    if (i > 0) jar[first.slice(0, i).trim()] = first.slice(i + 1).trim();
  }
}

export function safeHost(url) {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return ALLOWED_HOST_SUFFIXES.some((s) => host === s || host.endsWith("." + s));
  } catch {
    return false;
  }
}

export function extractCsrf(html) {
  let token = "";
  const m = String(html || "").match(/name="csrf-token"\s+content="([^"]+)"/i);
  if (m) token = m[1];
  const hidden = {};
  const re = /<input[^>]+name="([^"]+)"[^>]+value="([^"]*)"/gi;
  let mm;
  while ((mm = re.exec(String(html || "")))) hidden[mm[1]] = mm[2];
  return { token, hidden };
}

export function looksBlocked(status, body) {
  return (
    status === 403 ||
    status === 429 ||
    /just a moment|cf-challenge|cloudflare/i.test((body || "").slice(0, 2000))
  );
}

export function profileFromJar(jar) {
  if (!jar || !jar.user) return null;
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

export async function upstreamFetch(url, options = {}) {
  const { method = "GET", cookie, referer, form, extraHeaders } = options;
  const headers = {
    "User-Agent": USER_AGENT,
    Accept: "application/json, text/plain, text/html, */*",
    "Accept-Language": "vi-VN,vi;q=0.9,en;q=0.8",
    "X-Requested-With": "XMLHttpRequest",
    ...(cookie ? { Cookie: cookie } : {}),
    ...(referer ? { Referer: referer } : {}),
    ...(extraHeaders || {}),
  };
  if (form !== undefined) {
    headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8";
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 20000);
  try {
    const res = await fetch(url, {
      method,
      headers,
      body: form,
      redirect: "follow",
      signal: ctrl.signal,
    });
    const body = await res.text();
    const setCookie =
      typeof res.headers.getSetCookie === "function"
        ? res.headers.getSetCookie()
        : [res.headers.get("set-cookie")].filter(Boolean);
    return {
      status: res.status,
      finalUrl: res.url,
      contentType: res.headers.get("content-type") || "",
      body,
      setCookie,
    };
  } finally {
    clearTimeout(timer);
  }
}
