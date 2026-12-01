# -*- coding: utf-8 -*-
"""Giải mã / mã hóa nội dung câu hỏi OLM.

Port chính xác từ hàm `decryptOLM` trong userscript:

    function decryptOLM(base64Str) {
        let rawData = atob(base64Str);
        let decrypted = "";
        for (let i = 0; i < rawData.length; i++) {
            decrypted += String.fromCharCode(
                rawData.charCodeAt(i) ^ SECRET_KEY.charCodeAt(i % SECRET_KEY.length)
            );
        }
        return new TextDecoder('utf-8').decode(Uint8Array.from(decrypted, ...));
    }

Tức là: base64 decode -> XOR từng byte với khóa lặp lại -> decode UTF-8.
"""

import base64

from .config import SECRET_KEY, EXTRA_KEYS


def clean_b64(text: str) -> str:
    """Chuẩn hóa chuỗi base64: bỏ khoảng trắng, hỗ trợ base64url, tự thêm padding."""
    if not text:
        return ""
    s = "".join(str(text).split())
    s = s.replace("-", "+").replace("_", "/")
    if len(s) % 4:
        s += "=" * (4 - len(s) % 4)
    return s


def xor_bytes(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def _try_decode(raw_b64: str, key_text: str):
    try:
        raw = base64.b64decode(raw_b64, validate=False)
    except Exception:
        return None
    out = xor_bytes(raw, key_text.encode("utf-8"))
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return out.decode("utf-8", errors="replace")


def decrypt_olm(text: str):
    """Giải chuỗi nội dung OLM (base64-XOR) về HTML/JSON gốc.

    Thử lần lượt SECRET_KEY và EXTRA_KEYS; trả về chuỗi giải mã đầu tiên
    hợp lý (chứa ký tự HTML/JSON) hoặc None nếu thất bại hoàn toàn.
    """
    if not text or not isinstance(text, str):
        return None
    s = text.strip()
    if not s:
        return None

    # Nếu bản thân đã là HTML/JSON rõ ràng thì dùng luôn (không phải mã hóa).
    stripped = s.lstrip()
    if stripped[:1] in ("<", "{", "["):
        return s

    best = None
    for key in [SECRET_KEY] + list(EXTRA_KEYS):
        decoded = _try_decode(clean_b64(s), key)
        if decoded is None:
            continue
        if any(ch in decoded for ch in ("<", "{", "data-accept", "correctAnswer", "||", "class=")):
            return decoded
        if best is None:
            best = decoded
    return best


def encode_olm(plain_text: str, key_text: str = SECRET_KEY) -> str:
    """Chiều ngược lại (dùng cho kiểm thử / debug): mã hóa HTML/JSON -> base64-XOR."""
    raw = plain_text.encode("utf-8")
    return base64.b64encode(xor_bytes(raw, key_text.encode("utf-8"))).decode("ascii")
