// -*- coding: utf-8 -*-
// Trich dap an tu noi dung cau hoi OLM.
// Port olm/answers.py:
//  1) extractAnswers: .correctAnswer, input[data-accept], <li>||</li>
//  2) findCorrectInfo: cay JSON type 1 (trac nghiem), 4 (dien tu),
//     6 (noi cot), 13 (dung/sai).

import { decryptOlm } from "./crypto.js";

export const OPTION_LETTERS = "ABCDEFGH";

// ---------------------------------------------------------------- 1. HTML
export function extractAnswers(html) {
  if (!html || typeof html !== "string") return null;
  const correct = [];
  const accepts = [];
  const matching = [];

  if (typeof DOMParser !== "undefined") {
    const doc = new DOMParser().parseFromString(html, "text/html");
    doc.querySelectorAll(".correctAnswer").forEach((el) => {
      const t = el.textContent.replace(/\|\|/g, "").trim();
      if (t) correct.push(t);
    });
    doc.querySelectorAll("input[data-accept]").forEach((el) => {
      const v = el.getAttribute("data-accept");
      if (v) accepts.push(v);
    });
    doc.querySelectorAll("li").forEach((li) => {
      const t = li.textContent.trim();
      if (t.includes("||")) {
        const parts = t.split("||").map((p) => p.trim()).filter(Boolean);
        if (parts.length) matching.push(parts.join(" ➔ "));
      }
    });
  } else {
    // Regex fallback moi truong Node (self-test).
    let m;
    const reC = /class="[^"]*correctAnswer[^"]*"[^>]*>([\s\S]*?)<\s*\//g;
    while ((m = reC.exec(html))) {
      const t = m[1].replace(/\|\|/g, "").replace(/<[^>]+>/g, "").trim();
      if (t) correct.push(t);
    }
    const reA = /data-accept="([^"]+)"/g;
    while ((m = reA.exec(html))) accepts.push(m[1]);
    const reL = /<li[^>]*>([\s\S]*?)<\/li>/g;
    while ((m = reL.exec(html))) {
      const t = m[1].replace(/<[^>]+>/g, "").trim();
      if (t.includes("||")) {
        const parts = t.split("||").map((p) => p.trim()).filter(Boolean);
        if (parts.length) matching.push(parts.join(" ➔ "));
      }
    }
  }

  if (correct.length) return correct;
  if (accepts.length) return accepts;
  if (matching.length) return matching;
  return null;
}

// ---------------------------------------------------------------- 2. Cay JSON
function truthy(v) {
  return v === true || v === 1 || ["true", "1", "yes"].includes(String(v).trim().toLowerCase());
}

export function findCorrectInfo(node, decryptFn = decryptOlm) {
  const results = [];

  const traverse = (n) => {
    if (!n || typeof n !== "object") return;
    const subId = n.id || n._id || (n.props && n.props.id);
    const content = n.content;

    // Dien tu (fillme-input / data-accept)
    if ((n.type === "fillme-input" && content) ||
        (typeof content === "string" && content.includes('data-accept='))) {
      if (typeof content === "string" && content.includes('data-accept=')) {
        const vals = [...content.matchAll(/data-accept="([^"]+)"/g)].map((x) => x[1]);
        results.push({
          type: 4,
          ans: vals.length ? vals : [content],
          count: vals.length || 1,
          skill: n.id_skill,
          subId,
          isText: true,
        });
      } else {
        results.push({ type: 4, ans: [content], count: 1, skill: n.id_skill, subId, isText: true });
      }
      return;
    }

    const children = n.children;
    if (n.type === "olm-list" || Array.isArray(children)) {
      const options = Array.isArray(children) ? children : [];

      // Dung/Sai
      if (n.name === "true-false" || n.listType === "true-false") {
        results.push({
          type: 13,
          ans: options.map((o) => (truthy(o && o.correct) ? "1" : "0")),
          count: options.length,
          skill: n.id_skill,
          subId,
        });
        return;
      }
      // Noi cot
      if (n.name === "link-list" || n.listType === "matching") {
        results.push({
          type: 6,
          ans: options.map((_, i) => String(i)),
          count: options.length,
          skill: n.id_skill,
          subId,
        });
        return;
      }
      // Trac nghiem 1 dap an
      if (options.some((o) => o && typeof o === "object" && "correct" in o)) {
        const ti = options.findIndex((o) => o && typeof o === "object" && truthy(o.correct));
        results.push({
          type: 1,
          ans: [String(ti >= 0 ? ti : 0)],
          count: options.length,
          skill: n.id_skill,
          subId,
        });
        return;
      }
    }

    for (const key of ["children", "questions", "items", "list"]) {
      const arr = n[key];
      if (Array.isArray(arr)) arr.forEach(traverse);
    }
    if (n.root && typeof n.root === "object") traverse(n.root);
  };

  let contentToParse = node.json_content || node.content;
  if (typeof contentToParse === "string" && !/^\s*[{[]/.test(contentToParse)) {
    const dec = decryptFn ? decryptFn(contentToParse) : null;
    if (dec) contentToParse = dec;
  }

  let parsed = null;
  try {
    parsed = typeof contentToParse === "string" ? JSON.parse(contentToParse) : contentToParse;
  } catch {
    parsed = null;
  }
  if (parsed && typeof parsed === "object") {
    traverse(Array.isArray(parsed) ? { root: parsed } : parsed);
  } else {
    traverse(node);
  }

  if (!results.length) {
    results.push({ type: 1, ans: ["0"], count: 4, skill: null, subId: null });
  }
  return results;
}

export function readableFromStructured(results) {
  const out = [];
  for (const r of results) {
    const t = r.type;
    const ans = r.ans || [];
    if (t === 1) {
      const i = parseInt(ans[0], 10);
      if (!Number.isNaN(i) && OPTION_LETTERS[i]) {
        out.push(`Chọn ${OPTION_LETTERS[i]} (mục ${i + 1})`);
      } else {
        out.push(`Chọn mục ${ans[0]}`);
      }
    } else if (t === 4) {
      ans.forEach((a) => out.push(String(a)));
    } else if (t === 13) {
      out.push(ans.map((a, i) => `C${i + 1}: ${a === "1" ? "Đúng" : "Sai"}`).join(" / "));
    } else if (t === 6) {
      out.push("Nối cột theo thứ tự: " + ans.join(", "));
    } else {
      ans.forEach((a) => out.push(String(a)));
    }
  }
  return out;
}
