# -*- coding: utf-8 -*-
"""Thay thế cơ chế hook XHR/fetch của userscript trên môi trường server/Termux.

Userscript gốc chặn XMLHttpRequest.open/send và window.fetch, rồi gọi
`handleResponse(url, text)` mỗi khi response khớp API_KEYWORDS. Trên Termux
không có DOM, nên mô phỏng bằng 3 nguồn dữ liệu request đã ghi lại:

1. File HAR  (Chrome/Edge: DevTools > Network > Save all as HAR)
2. JSON dump từ mitmproxy /抓 packet (tùy chọn)
3. Dán thẳng JSON response (copy từ tab Network > Response)

Mọi nguồn đều quy về `handle_response(url, text)` giống hàm gốc.
"""

import hashlib
import json
import os
import sys

from . import config
from .crypto import decrypt_olm
from .answers import extract_answers, find_correct_info, readable_from_structured
from .models import Question


def is_question_url(url: str) -> bool:
    if not url:
        return False
    return any(k in url for k in config.API_KEYWORDS)


# =====================================================================
# Xử lý 1 response (port handleResponse + renderQuestionsInPanel phần dữ liệu)
# =====================================================================
def build_question(q: dict, idx: int, source_url: str) -> Question:
    qid = str(q.get("id") or q.get("_id") or "")
    title = (q.get("title") or q.get("name") or q.get("question_title")
             or f"Câu {idx}")
    qtype = q.get("q_type") or q.get("type") or q.get("type_question")
    answers = None
    dec_html = None
    note = ""

    # Thử lần lượt các field nội dung mã hóa
    for field in config.QUESTION_FIELDS:
        val = q.get(field)
        if not isinstance(val, str) or not val.strip():
            continue
        stripped = val.lstrip()
        if stripped[:1] in ("<", "{"):
            dec_html = val
        else:
            dec_html = decrypt_olm(val)
        if not dec_html:
            continue
        answers = extract_answers(dec_html)
        if answers:
            break

    # Fallback: cây JSON cấu trúc (port findCorrectInfo)
    if not answers:
        structured = find_correct_info(q, decrypt_fn=decrypt_olm)
        answers = readable_from_structured(structured)
        if answers:
            note = "Trích từ cấu trúc JSON"

    if not answers:
        answers = ["Không tự động trích xuất được đáp án."]
        note = "Cần xem thủ công"

    return Question(
        idx=idx,
        qid=qid or None,
        title=title.strip(),
        qtype=str(qtype) if qtype is not None else None,
        answers=answers,
        source_url=source_url,
        decrypted_html=dec_html,
        note=note,
    )


def handle_response(url: str, text: str):
    """Port `handleResponse(url, text)`: trả về list[Question] hoặc []."""
    if not text or not isinstance(text, str):
        return []
    if url and not is_question_url(url):
        if "json_content" not in text and '"questions"' not in text:
            return []

    try:
        data = json.loads(text)
    except Exception:
        return []

    if isinstance(data, dict):
        qlist = data.get("questions")
        if qlist is None:
            qlist = data.get("data")
        if not isinstance(qlist, list):
            qlist = []
    elif isinstance(data, list):
        qlist = data
    else:
        return []

    questions = []
    for i, q in enumerate(qlist, 1):
        if isinstance(q, dict):
            questions.append(build_question(q, i, url or ""))
    return questions


def cache_raw(text: str, tag: str = "resp"):
    try:
        os.makedirs(config.CACHE_DIR, exist_ok=True)
        digest = hashlib.sha1(text.encode("utf-8", "ignore")).hexdigest()[:12]
        path = os.path.join(config.CACHE_DIR, f"{tag}_{digest}.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path
    except Exception:
        return None


# =====================================================================
# Nguồn dữ liệu: HAR / mitm / paste
# =====================================================================
def load_har(path: str):
    """Đọc file HAR -> list[(url, text)] các response khớp API câu hỏi."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    entries = data.get("log", {}).get("entries", [])
    out = []
    for e in entries:
        req = e.get("request", {})
        resp = e.get("response", {})
        url = req.get("url", "")
        content = resp.get("content", {}) or {}
        text = content.get("text")
        if text and (is_question_url(url) or "json_content" in text or '"questions"' in text):
            out.append((url, text))
    return out


def load_mitm_dump(path: str):
    """Đọc JSON dump từ mitmproxy (flows list) -> list[(url, text)].

    Hỗ trợ hình thức: list[flow] với flow.request.url + flow.response.content.text,
    hoặc dict {"flows": [...]}.
    """
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    flows = data.get("flows", data) if isinstance(data, dict) else data
    out = []
    if not isinstance(flows, list):
        return out
    for flow in flows:
        if not isinstance(flow, dict):
            continue
        req = flow.get("request", {}) or {}
        resp = flow.get("response", {}) or {}
        url = req.get("url", "")
        text = (resp.get("content", {}) or {}).get("text") or resp.get("text")
        if text and (is_question_url(url) or "json_content" in text or '"questions"' in text):
            out.append((url, text))
    return out


def load_paste_file(path: str):
    """Đọc 1 file chứa JSON response thô (URL không bắt buộc)."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    return [("", text)]


def read_paste_stdin():
    """Đọc JSON response dán từ bàn phím (kết thúc bằng dòng 'END')."""
    print("Dán JSON response lấy từ tab Network (gõ END ở dòng trống để kết thúc):")
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip().upper() == "END":
            break
        lines.append(line)
    return [("", "\n".join(lines))]
