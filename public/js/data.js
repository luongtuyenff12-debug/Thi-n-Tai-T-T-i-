// -*- coding: utf-8 -*-
// Xu ly du lieu OLM: cau hinh API, buildQuestion, handleResponse,
// doc HAR, trich link bai tap tu HTML, xuat TXT/JSON/HTML.
// Port olm/hook.py + olm/exporter.py + phan olm/client.py (parse_ids).

import { decryptOlm } from "./crypto.js";
import { extractAnswers, findCorrectInfo, readableFromStructured } from "./answers.js";

export const API_KEYWORDS = [
  "get-question-of-ids",
  "get-question?belongs=1",
  "get-question",
  "get-test",
];

// Endpoint lay de thu do (dong bo lib/config.js cho phia trinh duong).
export const QUESTION_ENDPOINTS_GET = [
  "https://olm.vn/course/get-question-of-ids",
  "https://olm.vn/api/course/get-question-of-ids",
  "https://olm.vn/course/get-question",
  "https://olm.vn/api/question/get-question",
  "https://olm.vn/course/get-test",
];

// Trang sau dang nhap, dung de do danh sach bai tap.
export const EXERCISE_PAGES = [
  "https://olm.vn/lop-hoc-cua-toi",
  "https://olm.vn/",
  "https://olm.vn/thong-tin-tai-khoan/info",
];

export const OLM_BASE = "https://olm.vn";

export const QUESTION_FIELDS = [
  "content",
  "json_content",
  "question_content",
  "html",
  "body",
  "text",
];

export const TYPE_LABELS = {
  1: "Trắc nghiệm",
  4: "Điền từ",
  6: "Nối cột",
  13: "Đúng / Sai",
};

export const isQuestionUrl = (url) => !!url && API_KEYWORDS.some((k) => url.includes(k));

// ---------------------------------------------------------------- cau hoi
export function buildQuestion(q, idx, sourceUrl = "") {
  const qid = String(q.id || q._id || "");
  const title = String(q.title || q.name || q.question_title || `Câu ${idx}`).trim();
  const qtype = q.q_type || q.type || q.type_question || null;
  let answers = null;
  let decHtml = null;
  let note = "";

  for (const field of QUESTION_FIELDS) {
    const val = q[field];
    if (typeof val !== "string" || !val.trim()) continue;
    const head = val.replace(/^\s+/, "")[0];
    decHtml = head === "<" || head === "{" ? val : decryptOlm(val);
    if (!decHtml) continue;
    answers = extractAnswers(decHtml);
    if (answers) break;
  }

  if (!answers) {
    const structured = findCorrectInfo(q, decryptOlm);
    answers = readableFromStructured(structured);
    if (answers.length) note = "Trích từ cấu trúc JSON";
  }
  if (!answers || !answers.length) {
    answers = ["Không tự động trích xuất được đáp án."];
    note = "Cần xem thủ công";
  }

  return {
    idx,
    qid: qid || null,
    title,
    qtype: qtype != null ? String(qtype) : null,
    answers,
    sourceUrl,
    decryptedHtml: decHtml,
    note,
  };
}

export function handleResponse(url, text) {
  if (!text || typeof text !== "string") return [];
  if (url && !isQuestionUrl(url) && !text.includes("json_content") && !text.includes('"questions"')) {
    return [];
  }

  let data;
  try {
    data = JSON.parse(text);
  } catch {
    return [];
  }

  let qlist;
  if (Array.isArray(data)) qlist = data;
  else if (data && typeof data === "object") {
    qlist = Array.isArray(data.questions)
      ? data.questions
      : Array.isArray(data.data)
        ? data.data
        : Array.isArray(data.data && data.data.questions)
          ? data.data.questions
          : [];
  } else {
    return [];
  }

  const questions = [];
  qlist.forEach((q, i) => {
    if (q && typeof q === "object") questions.push(buildQuestion(q, i + 1, url || ""));
  });
  return questions;
}

// ---------------------------------------------------------------- HAR
export function parseHar(text) {
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    return [];
  }
  const entries = (data.log && data.log.entries) || [];
  const out = [];
  for (const e of entries) {
    const req = e.request || {};
    const resp = e.response || {};
    const url = req.url || "";
    const content = resp.content || {};
    const body = content.text;
    if (body && (isQuestionUrl(url) || body.includes("json_content") || body.includes('"questions"'))) {
      out.push({ url, body });
    }
  }
  return out;
}

// ---------------------------------------------------------------- link bai tap
export function parseExerciseUrl(url) {
  const ids = {};
  try {
    const u = new URL(url);
    const qp = u.searchParams;
    if (qp.get("i_c")) ids.id_courseware = qp.get("i_c");
    for (const k of ["id_cate", "id_courseware", "id_school", "id_group"]) {
      if (qp.get(k)) ids[k] = qp.get(k);
    }
  } catch {
    /* bo qua */
  }
  let m;
  if ((m = url.match(/\/lop\/[^/]+\.(\d+)/))) ids.id_group = m[1];
  if (!ids.id_cate && (m = url.match(/-(\d+)(?:\?|\/|#|$)/))) ids.id_cate = m[1];
  return ids;
}

const LINK_PATTERN = /(\/chu-de\/|\/course\/|\/hoc-lieu\/|\/luyen-tap\/|\/kiem-tra\/|\/bai-tap\/|\/test\/|id_cate=|i_c=|id_courseware=)/i;

export function extractExerciseLinks(html, baseUrl) {
  if (typeof DOMParser === "undefined" || !html) return [];
  const doc = new DOMParser().parseFromString(html, "text/html");
  const seen = new Set();
  const out = [];
  doc.querySelectorAll("a[href]").forEach((a) => {
    const href = a.getAttribute("href") || "";
    if (!href || href.startsWith("#") || href.startsWith("javascript:")) return;
    if (!LINK_PATTERN.test(href)) return;
    let abs = href;
    try {
      abs = new URL(href, baseUrl).href;
    } catch {
      return;
    }
    if (seen.has(abs)) return;
    seen.add(abs);
    const title = (a.textContent || "").replace(/\s+/g, " ").trim();
    out.push({ title: title || abs, href: abs });
  });
  return out;
}

// ---------------------------------------------------------------- xuat file
function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function exportTxt(questions) {
  const lines = [
    "=".repeat(60),
    "ĐỀ BÀI OLM — DANH SÁCH CÂU HỎI VÀ ĐÁP ÁN",
    "=".repeat(60),
    "",
  ];
  for (const q of questions) {
    lines.push(`Câu ${q.idx}${q.qid ? ` (ID: ${q.qid})` : ""}`);
    if (q.title) lines.push(`  Tiêu đề: ${q.title}`);
    q.answers.forEach((a) => lines.push(`  → ${a}`));
    if (q.note) lines.push(`  (ghi chú: ${q.note})`);
    lines.push("");
  }
  return lines.join("\n");
}

export function exportJson(questions) {
  return JSON.stringify(
    questions.map((q) => ({
      idx: q.idx,
      id: q.qid,
      title: q.title,
      type: q.qtype,
      answers: q.answers,
      source_url: q.sourceUrl,
      note: q.note,
    })),
    null,
    2,
  );
}

export function exportHtml(questions) {
  const rows = questions
    .map((q) => {
      const ans = q.answers.map((a) => `<li>${escapeHtml(a)}</li>`).join("");
      return (
        `<div class="q"><h3>Câu ${q.idx}${q.qid ? ` <span class="qid">#${escapeHtml(q.qid)}</span>` : ""}</h3>` +
        `<p class="title">${escapeHtml(q.title)}</p>` +
        `<ul class="ans">${ans}</ul>` +
        (q.note ? `<p class="note">${escapeHtml(q.note)}</p>` : "") +
        `</div>`
      );
    })
    .join("");
  return `<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Đáp án OLM</title>
<style>
body{font-family:system-ui,Segoe UI,Roboto,sans-serif;background:#f5f7fb;margin:0;padding:16px;color:#1d2433}
.q{background:#fff;border-radius:12px;padding:14px 16px;margin:12px 0;box-shadow:0 1px 4px rgba(0,0,0,.08)}
h3{margin:0 0 6px;color:#0b63ce}.qid{color:#888;font-size:12px;font-weight:400}
.title{margin:0 0 8px;color:#333}.ans{margin:0;padding-left:20px}
.ans li{margin:4px 0;color:#0a7d33;font-weight:600}.note{color:#b25c00;font-size:12px;margin:6px 0 0}
</style></head><body><h2>Đáp án OLM (${questions.length} câu)</h2>${rows}</body></html>`;
}
