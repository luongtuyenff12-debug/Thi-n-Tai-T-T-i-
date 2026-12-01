# -*- coding: utf-8 -*-
"""Kiểm thử nhanh các module lõi (chạy: python self_test.py).

Không cần mạng, không cần thư viện ngoài.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from olm.crypto import encode_olm as encrypt_olm, decrypt_olm  # noqa: E402
from olm.answers import extract_answers, find_correct_info, readable_from_structured  # noqa: E402
from olm import hook                                     # noqa: E402


def check(name, cond):
    print(("✔ " if cond else "✘ ") + name)
    if not cond:
        raise SystemExit(1)


# 1. Crypto round-trip (có tiếng Việt + HTML)
plain = '<div class="correctAnswer">||Đáp án: Hà Nội là thủ đô</div>'
enc = encrypt_olm(plain)
dec = decrypt_olm(enc)
check("crypto round-trip (XOR base64, UTF-8 tiếng Việt)", dec == plain)

# 2. Trích xuất HTML: trắc nghiệm
html_tn = '<div class="q">Phương án đúng:<div class="correctAnswer">||B. 15</div></div>'
ans = extract_answers(html_tn)
check("HTML .correctAnswer -> ['B. 15']", ans == ["B. 15"])

# 3. Trích xuất HTML: điền từ
html_fill = '<p>Thủ đô Việt Nam là <input data-accept="Hà Nội"></p>'
ans = extract_answers(html_fill)
check("HTML input[data-accept] -> ['Hà Nội']", ans == ["Hà Nội"])

# 4. Trích xuất HTML: nối chéo
html_match = "<ul><li>Paris || Pháp</li><li>Tokyo || Nhật Bản</li></ul>"
ans = extract_answers(html_match)
check("HTML li nối chéo (||)", ans and ans[0].startswith("Paris") and "Pháp" in ans[0])

# 5. Cây JSON: trắc nghiệm 1 đáp án
tree_tn = {"type": "olm-list", "children": [
    {"correct": False, "content": "A"}, {"correct": True, "content": "B"}]}
res = find_correct_info({"json_content": json.dumps(tree_tn)})
check("JSON trắc nghiệm -> type 1, ans ['1'] (đáp án B)",
      res[0]["type"] == 1 and res[0]["ans"] == ["1"])

# 6. Cây JSON: đúng/sai
tree_tf = {"name": "true-false", "children": [{"correct": True}, {"correct": False}]}
res = find_correct_info({"json_content": json.dumps(tree_tf)})
check("JSON đúng/sai -> type 13, ans ['1','0']",
      res[0]["type"] == 13 and res[0]["ans"] == ["1", "0"])

# 7. Cây JSON: điền từ (data-accept trong content)
res = find_correct_info({"content": '<input data-accept="12" data-accept="34">'})
check("JSON điền từ -> type 4", res[0]["type"] == 4 and res[0]["ans"] == ["12", "34"])

# 8. handle_response: response API giả lập với content mã hóa
q = {"id": "abc123", "title": "Câu hỏi mẫu",
     "content": encrypt_olm('<div class="correctAnswer">||C. 2026</div>')}
payload = json.dumps({"questions": [q]})
qs = hook.handle_response("https://olm.vn/course/get-question-of-ids", payload)
check("handle_response nạp 1 câu + giải mã đáp án",
      len(qs) == 1 and qs[0].answers == ["C. 2026"] and qs[0].qid == "abc123")

# 9. handle_response: content đã là HTML thô
q2 = {"title": "Câu thường", "content": '<div class="correctAnswer">||Đáp án X</div>'}
qs2 = hook.handle_response("", json.dumps({"questions": [q2]}))
check("handle_response nhận content HTML thô", qs2 and qs2[0].answers == ["Đáp án X"])

print("\nTất cả kiểm thử đã PASS ✅")
