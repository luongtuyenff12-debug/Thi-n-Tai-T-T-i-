# -*- coding: utf-8 -*-
"""Xuất danh sách câu hỏi + đáp án ra TXT / JSON / HTML."""

import html
import json
import os

from . import config


def _ensure_dir(path):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)


def export_txt(questions, path: str):
    lines = ["=" * 60, "ĐỀ BÀI OLM — DANH SÁCH CÂU HỎI VÀ ĐÁP ÁN", "=" * 60, ""]
    for q in questions:
        lines.append(f"Câu {q.idx}" + (f" (ID: {q.qid})" if q.qid else ""))
        if q.title:
            lines.append(f"  Tiêu đề: {q.title}")
        for a in q.answers:
            lines.append(f"  → {a}")
        if q.note:
            lines.append(f"  (ghi chú: {q.note})")
        lines.append("")
    _ensure_dir(path)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return path


def export_json(questions, path: str):
    payload = [q.to_dict() for q in questions]
    _ensure_dir(path)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    return path


def export_html(questions, path: str):
    rows = []
    for q in questions:
        ans = "".join(f"<li>{html.escape(a)}</li>" for a in q.answers)
        rows.append(
            f'<div class="q"><h3>Câu {q.idx}'
            + (f' <span class="qid">#{html.escape(q.qid)}</span>' if q.qid else "")
            + f'</h3><p class="title">{html.escape(q.title)}</p>'
            + f'<ul class="ans">{ans}</ul>'
            + (f'<p class="note">⚠ {html.escape(q.note)}</p>' if q.note else "")
            + "</div>"
        )
    doc = f"""<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Đáp án OLM</title>
<style>
body{{font-family:system-ui,Segoe UI,Roboto,sans-serif;background:#f5f7fb;margin:0;padding:16px;color:#1d2433}}
.q{{background:#fff;border-radius:12px;padding:14px 16px;margin:12px 0;box-shadow:0 1px 4px rgba(0,0,0,.08)}}
h3{{margin:0 0 6px;color:#0b63ce}} .qid{{color:#888;font-size:12px;font-weight:400}}
.title{{margin:0 0 8px;color:#333}} .ans{{margin:0;padding-left:20px}}
.ans li{{margin:4px 0;color:#0a7d33;font-weight:600}} .note{{color:#b25c00;font-size:12px;margin:6px 0 0}}
</style></head><body><h2>Đáp án OLM ({len(questions)} câu)</h2>{''.join(rows)}</body></html>"""
    _ensure_dir(path)
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
    return path
