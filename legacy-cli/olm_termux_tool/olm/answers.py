# -*- coding: utf-8 -*-
"""Trích xuất đáp án từ nội dung câu hỏi OLM.

Port 2 nhóm hàm từ userscript gốc:
1. `extractAnswers(htmlContent)` — đáp án trong HTML đã giải mã:
   - Trắc nghiệm: phần tử .correctAnswer
   - Điền từ:     input[data-accept]
   - Nối chéo:    <li> chứa dấu ||
2. `findCorrectInfo(node)` — đáp án trong cây JSON cấu trúc câu hỏi
   (dùng khi API trả json_content dạng cây component):
   - type 1  : trắc nghiệm 1 lựa chọn (children[].correct)
   - type 4  : điền từ (fillme-input / data-accept)
   - type 6  : nối cột (link-list / matching)
   - type 13 : đúng-sai (true-false)
"""

import json
import re
from html.parser import HTMLParser

from .config import OPTION_LETTERS


# =====================================================================
# 1. Trích xuất từ HTML (port extractAnswers)
# =====================================================================
class _AnswerHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []          # [{"tag", "classes", "text"}]
        self.correct = []        # text các node .correctAnswer
        self.accepts = []        # giá trị data-accept
        self.matching = []       # text các <li> chứa ||

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        node = {"tag": tag, "classes": attr.get("class", "").split(), "text": []}
        self.stack.append(node)
        if tag == "input" and "data-accept" in attr:
            self.accepts.append(attr["data-accept"])

    def handle_startendtag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "input" and "data-accept" in attr:
            self.accepts.append(attr["data-accept"])

    def handle_data(self, data):
        if self.stack:
            self.stack[-1]["text"].append(data)

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            node = self.stack[i]
            if node["tag"] != tag:
                continue
            text = "".join(node["text"]).strip()
            if tag == "li" and "||" in text:
                parts = [p.strip() for p in text.split("||") if p.strip()]
                if parts:
                    self.matching.append(" ➔ ".join(parts))
            if "correctAnswer" in node["classes"] and text:
                cleaned = text.replace("||", "").strip()
                if cleaned:
                    self.correct.append(cleaned)
            del self.stack[i:]
            break


def extract_answers(html: str):
    """Trả về list đáp án, hoặc None nếu không trích được.

    Thứ tự ưu tiên giống JS: correctAnswer -> data-accept -> li nối chéo.
    """
    if not html or not isinstance(html, str):
        return None
    parser = _AnswerHTMLParser()
    try:
        parser.feed(html)
    except Exception:
        return None
    if parser.correct:
        return parser.correct
    if parser.accepts:
        return parser.accepts
    if parser.matching:
        return parser.matching
    return None


# =====================================================================
# 2. Trích xuất từ cây JSON (port findCorrectInfo)
# =====================================================================
def _truthy(v):
    return v is True or v == 1 or str(v).strip().lower() in ("true", "1", "yes")


def find_correct_info(node, decrypt_fn=None):
    """Port `findCorrectInfo` — trả về list dict mô tả đáp án từng câu con.

    Mỗi dict: {type, ans, count, skill, subId, isText?}
    """
    results = []

    def traverse(n):
        if not isinstance(n, dict):
            return
        sub_id = n.get("id") or n.get("_id") or (n.get("props") or {}).get("id")
        content = n.get("content")

        # --- Điền từ (fillme-input / data-accept) ------------------
        if (n.get("type") == "fillme-input" and content) or (
            isinstance(content, str) and "data-accept=" in content
        ):
            if isinstance(content, str) and "data-accept=" in content:
                vals = re.findall(r'data-accept="([^"]+)"', content)
                results.append({
                    "type": 4,
                    "ans": vals or [content],
                    "count": len(vals) or 1,
                    "skill": n.get("id_skill"),
                    "subId": sub_id,
                    "isText": True,
                })
            else:
                results.append({
                    "type": 4,
                    "ans": [content],
                    "count": 1,
                    "skill": n.get("id_skill"),
                    "subId": sub_id,
                    "isText": True,
                })
            return

        children = n.get("children")
        if n.get("type") == "olm-list" or isinstance(children, list):
            options = children or []
            # --- Đúng/Sai (true-false) ------------------------------
            if n.get("name") == "true-false" or n.get("listType") == "true-false":
                results.append({
                    "type": 13,
                    "ans": ["1" if _truthy(o.get("correct")) else "0"
                            for o in options if isinstance(o, dict)],
                    "count": len(options),
                    "skill": n.get("id_skill"),
                    "subId": sub_id,
                })
                return
            # --- Nối cột (link-list / matching) --------------------
            if n.get("name") == "link-list" or n.get("listType") == "matching":
                results.append({
                    "type": 6,
                    "ans": [str(i) for i in range(len(options))],
                    "count": len(options),
                    "skill": n.get("id_skill"),
                    "subId": sub_id,
                })
                return
            # --- Trắc nghiệm 1 đáp án --------------------------------
            if any(isinstance(o, dict) and "correct" in o for o in options):
                ti = next((i for i, o in enumerate(options)
                           if isinstance(o, dict) and _truthy(o.get("correct"))), -1)
                results.append({
                    "type": 1,
                    "ans": [str(ti if ti >= 0 else 0)],
                    "count": len(options),
                    "skill": n.get("id_skill"),
                    "subId": sub_id,
                })
                return

        for key in ("children", "questions", "items", "list"):
            arr = n.get(key)
            if isinstance(arr, list):
                for child in arr:
                    traverse(child)
        if isinstance(n.get("root"), dict):
            traverse(n["root"])

    content_to_parse = node.get("json_content") or node.get("content")
    if isinstance(content_to_parse, str) and content_to_parse.lstrip()[:1] not in ("{", "["):
        if decrypt_fn:
            dec = decrypt_fn(content_to_parse)
            if dec:
                content_to_parse = dec

    try:
        parsed = (json.loads(content_to_parse)
                  if isinstance(content_to_parse, str) else content_to_parse)
        traverse(parsed if isinstance(parsed, dict) else {"root": parsed})
    except Exception:
        traverse(node)

    if not results:
        results.append({"type": 1, "ans": ["0"], "count": 4,
                        "skill": None, "subId": None})
    return results


def readable_from_structured(results):
    """Chuyển list dict find_correct_info thành các dòng đáp án dễ đọc."""
    out = []
    for r in results:
        t = r.get("type")
        ans = r.get("ans", [])
        if t == 1:
            try:
                label = OPTION_LETTERS[int(ans[0])]
                out.append(f"Chọn {label} (mục {int(ans[0]) + 1})")
            except (ValueError, IndexError):
                out.append(f"Chọn mục {ans[0]}")
        elif t == 4:
            out.extend(str(a) for a in ans)
        elif t == 13:
            marks = ["Đúng" if a == "1" else "Sai" for a in ans]
            out.append(" / ".join(f"C{i + 1}: {m}" for i, m in enumerate(marks)))
        elif t == 6:
            out.append("Nối cột theo thứ tự: " + ", ".join(ans))
        else:
            out.extend(str(a) for a in ans)
    return out
