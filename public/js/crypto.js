// -*- coding: utf-8 -*-
// Giai ma / ma hoa noi dung cau hoi OLM.
// Port chinh tu legacy-cli/olm_termux_tool/olm/crypto.py:
//   base64 decode -> XOR tung byte voi khoa lap -> decode UTF-8.
// Chay duoc ca o trinh duong (browser) lan Node (self-test).

export const SECRET_KEY = "1047823200";
// Neu OLM doi khoa, them vao day de thu lan luot.
export const EXTRA_KEYS = [];

export function cleanB64(text) {
  if (!text) return "";
  let s = String(text).replace(/\s+/g, "");
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return s;
}

export function xorBytes(data, key) {
  const out = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i += 1) {
    out[i] = data[i] ^ key[i % key.length];
  }
  return out;
}

function tryDecode(rawB64, keyText) {
  let bin;
  try {
    bin = atob(rawB64);
  } catch {
    return null;
  }
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  const key = new TextEncoder().encode(keyText);
  const out = xorBytes(bytes, key);
  try {
    return new TextDecoder("utf-8").decode(out);
  } catch {
    return null;
  }
}

export function decryptOlm(text) {
  if (!text || typeof text !== "string") return null;
  const s = text.trim();
  if (!s) return null;

  // No dang la HTML/JSON ro rang -> dung luon.
  const head = s.replace(/^\s+/, "")[0];
  if (head === "<" || head === "{" || head === "[") return s;

  let best = null;
  for (const key of [SECRET_KEY, ...EXTRA_KEYS]) {
    const decoded = tryDecode(cleanB64(s), key);
    if (decoded == null) continue;
    if (/data-accept|correctAnswer|\|\||class=|<|{/.test(decoded)) return decoded;
    if (best == null) best = decoded;
  }
  return best;
}

export function encodeOlm(plainText, keyText = SECRET_KEY) {
  const raw = new TextEncoder().encode(plainText);
  const key = new TextEncoder().encode(keyText);
  const xored = xorBytes(raw, key);
  let bin = "";
  xored.forEach((b) => {
    bin += String.fromCharCode(b);
  });
  return btoa(bin);
}
