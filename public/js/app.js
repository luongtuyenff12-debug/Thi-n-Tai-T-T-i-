// -*- coding: utf-8 -*-
// OLM Web — frontend: dang nhap, danh sach bai tap, xem cau hoi + dap an.

import { decryptOlm } from "./crypto.js";
import { extractAnswers } from "./answers.js";
import {
  handleResponse,
  parseHar,
  parseExerciseUrl,
  extractExerciseLinks,
  exportTxt,
  exportJson,
  exportHtml,
  QUESTION_ENDPOINTS_GET,
  EXERCISE_PAGES,
  OLM_BASE,
  TYPE_LABELS,
} from "./data.js";

const $ = (sel) => document.querySelector(sel);

// ------------------------------------------------------------- state
const STATE_KEY = "olmweb.state.v1";
const freshState = () => ({ cookies: {}, profile: null, exercises: [] });

function loadState() {
  try {
    return JSON.parse(localStorage.getItem(STATE_KEY)) || freshState();
  } catch {
    return freshState();
  }
}
let state = loadState();
let questions = [];

function saveState() {
  localStorage.setItem(
    STATE_KEY,
    JSON.stringify({ cookies: state.cookies, profile: state.profile, exercises: state.exercises }),
  );
}

// ------------------------------------------------------------- helpers
async function api(path, body) {
  try {
    const r = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return await r.json();
  } catch (e) {
    return { ok: false, error: String(e) };
  }
}

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

let toastTimer;
function toast(msg, type = "") {
  const t = $("#toast");
  t.textContent = msg;
  t.className = `toast ${type}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), 3200);
}

function setNotice(msg, type = "info") {
  const n = $("#notice");
  n.textContent = msg;
  n.className = `notice ${type}`;
}
function clearNotice() {
  $("#notice").classList.add("hidden");
}

function download(name, content, mime) {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function sanitize(dirty) {
  if (typeof DOMParser === "undefined") return escapeHtml(dirty);
  const doc = new DOMParser().parseFromString(dirty, "text/html");
  doc.querySelectorAll("script,style,iframe,object,embed,link,meta,img,svg").forEach((n) => n.remove());
  doc.querySelectorAll("*").forEach((el) => {
    [...el.attributes].forEach((a) => {
      const n = a.name.toLowerCase();
      if (n.startsWith("on") || ((n === "href" || n === "src") && !/^(https?:|data:)/.test(el.getAttribute(n) || ""))) {
        el.removeAttribute(n);
      }
    });
  });
  return doc.body.innerHTML;
}

// ------------------------------------------------------------- views
function showView(name) {
  $("#view-login").classList.toggle("hidden", name !== "login");
  $("#view-app").classList.toggle("hidden", name !== "app");
  window.scrollTo(0, 0);
}

// Tabs đăng nhập
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $(`#form-${btn.dataset.tab}`).classList.add("active");
  });
});

function setStatus(msg, type, attempts) {
  const el = $("#login-status");
  el.className = `status-box ${type || ""}`;
  el.innerHTML = "";
  const line = document.createElement("div");
  line.textContent = msg;
  el.appendChild(line);
  if (attempts && attempts.length) {
    const log = document.createElement("div");
    log.className = "log";
    log.textContent = attempts.join("\n");
    el.appendChild(log);
  }
}

function renderUser() {
  const p = state.profile;
  $("#user-chip").textContent = p && p.username ? `Đang nhập: ${p.username}` : "Phiên cookie";
}

function applySession(cookies, profile) {
  state.cookies = cookies || {};
  state.profile = profile || state.profile || { username: null };
  saveState();
  renderUser();
  renderExercises();
  renderQuestions();
  showView("app");
}

// ------------------------------------------------------------- login
$("#form-password").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = $("#in-username").value.trim();
  const password = $("#in-password").value;
  if (!username || !password) {
    toast("Nhập đủ tài khoản và mật khẩu.", "err");
    return;
  }
  const btn = e.target.querySelector("button");
  btn.disabled = true;
  setStatus("Đang đăng nhập…", "");
  const data = await api("/api/login", { mode: "password", username, password });
  btn.disabled = false;
  if (data.ok) {
    setStatus(data.message, "ok");
    applySession(data.cookies, data.profile);
  } else {
    setStatus(data.message, "err", data.attempts);
  }
});

$("#form-cookie").addEventListener("submit", async (e) => {
  e.preventDefault();
  const cookie = $("#in-cookie").value.trim();
  if (!cookie) {
    toast("Dán chuỗi cookie trước.", "err");
    return;
  }
  const btn = e.target.querySelector("button");
  btn.disabled = true;
  const data = await api("/api/login", { mode: "cookie", cookie });
  btn.disabled = false;
  if (data.ok) {
    setStatus(data.message, "ok");
    applySession(data.cookies, data.profile);
    if (data.verify && data.verify.blocked) {
      setNotice("Cookie đã nạp. OLM/Cloudflare chặn kiểm tra tự động từ máy chủ, nhưng cookie vẫn dùng được cho bài của bạn; nếu gọi đề bị chặn hãy dùng công cụ HAR/JSON.", "warn");
    }
  } else {
    setStatus(data.message, "err");
  }
});

$("#btn-logout").addEventListener("click", () => {
  state = freshState();
  questions = [];
  saveState();
  $("#login-status").className = "status-box hidden";
  showView("login");
});

// ------------------------------------------------------------- bài tập
$("#btn-fetch-list").addEventListener("click", async () => {
  const btn = $("#btn-fetch-list");
  btn.disabled = true;
  setNotice("Đang tải trang lớp học…");
  let added = 0;
  let blocked = 0;
  for (const page of EXERCISE_PAGES) {
    const res = await api("/api/fetch", { url: page, cookies: state.cookies, referer: `${OLM_BASE}/` });
    if (!res || res.blocked || !res.ok || typeof res.body !== "string") {
      blocked += 1;
      continue;
    }
    const links = extractExerciseLinks(res.body, page);
    for (const l of links) {
      if (!state.exercises.some((x) => x.url === l.href)) {
        state.exercises.unshift({
          id: Date.now() + added,
          title: l.title,
          url: l.href,
          ids: parseExerciseUrl(l.href),
        });
        added += 1;
      }
    }
  }
  saveState();
  renderExercises();
  if (added > 0) {
    setNotice(`Đã tìm thấy ${added} bài tập. Bấm “Xem đề & đáp án” trên thẻ bài tập.`, "ok");
  } else if (blocked === EXERCISE_PAGES.length) {
    setNotice("Cloudflare chặn tải trực tiếp từ máy chủ. Hãy dùng “Nạp file HAR” hoặc “Dán JSON response”, hoặc dán link bài tập rồi dùng response của bài đó.", "warn");
  } else {
    setNotice("Không thấy link bài tập trên trang; hãy dán link bài tập vào ô phía trên.", "warn");
  }
  btn.disabled = false;
});

$("#form-add-link").addEventListener("submit", (e) => {
  e.preventDefault();
  const url = $("#in-exercise-url").value.trim();
  if (!url) {
    toast("Dán link bài tập trước.", "err");
    return;
  }
  if (!/^https?:\/\/([\w-]+\.)*olm\.vn/i.test(url)) {
    toast("Link phải thuộc tên miền olm.vn.", "err");
    return;
  }
  if (!state.exercises.some((x) => x.url === url)) {
    state.exercises.unshift({
      id: Date.now(),
      title: url.replace(/^https?:\/\//, ""),
      url,
      ids: parseExerciseUrl(url),
    });
    saveState();
  }
  $("#in-exercise-url").value = "";
  renderExercises();
  toast("Đã thêm bài tập.");
});

function renderExercises() {
  const box = $("#exercise-list");
  if (!state.exercises.length) {
    box.innerHTML = '<p class="hint">Chưa có bài tập. Tải danh sách hoặc dán link bài tập.</p>';
    return;
  }
  box.innerHTML = state.exercises
    .map((ex) => {
      const chips = Object.entries(ex.ids || {})
        .map(([k, v]) => `<span class="chip">${k}=${escapeHtml(String(v))}</span>`)
        .join("");
      return `
      <div class="exercise-card" data-id="${ex.id}">
        <div class="ex-title">${escapeHtml(ex.title)}</div>
        <div class="ex-url">${escapeHtml(ex.url)}</div>
        <div class="ex-ids">${chips}</div>
        <div class="ex-actions">
          <button class="btn primary small" data-act="view">Xem đề &amp; đáp án</button>
          <a class="btn small" href="${escapeHtml(ex.url)}" target="_blank" rel="noopener">Mở trên OLM</a>
        </div>
      </div>`;
    })
    .join("");
}

$("#exercise-list").addEventListener("click", (e) => {
  const btn = e.target.closest("[data-act='view']");
  if (!btn) return;
  const card = btn.closest(".exercise-card");
  openExercise(Number(card.dataset.id));
});

async function openExercise(id) {
  const ex = state.exercises.find((x) => x.id === id);
  if (!ex) return;
  setNotice("Đang thử gọi API lấy câu hỏi…");
  const ids = ex.ids || parseExerciseUrl(ex.url);
  let collected = [];

  for (const ep of QUESTION_ENDPOINTS_GET) {
    const u = new URL(ep);
    const q = u.searchParams;
    q.set("belongs", "1");
    if (ids.id_cate) q.set("id_cate", ids.id_cate);
    if (ids.id_courseware) {
      q.set("id_courseware", ids.id_courseware);
      q.set("i_c", ids.id_courseware);
    }
    if (ids.id_school) q.set("id_school", ids.id_school);
    if (ids.id_group) q.set("id_group", ids.id_group);

    const res = await api("/api/fetch", { url: u.toString(), cookies: state.cookies, referer: ex.url });
    if (
      res &&
      !res.blocked &&
      typeof res.body === "string" &&
      (res.body.includes("questions") || res.body.includes("json_content"))
    ) {
      const qs = handleResponse(ep, res.body);
      if (qs.length) {
        collected = qs;
        break;
      }
    }
  }

  if (collected.length) {
    questions = collected;
    renderQuestions();
    clearNotice();
    toast(`Đã nạp ${questions.length} câu.`);
  } else {
    setNotice("Chưa lấy được đề trực tiếp (Cloudflare 403 hoặc route chưa khớp). Dùng “Dán JSON response” hoặc “Nạp file HAR” ở panel bên trái.", "warn");
    openPasteModal(ex.url);
  }
}

// ------------------------------------------------------------- modal công cụ
function openModal(title, bodyHtml) {
  $("#modal-title").textContent = title;
  $("#modal-body").innerHTML = bodyHtml;
  $("#modal").classList.remove("hidden");
}
function closeModal() {
  $("#modal").classList.add("hidden");
  $("#modal-body").innerHTML = "";
}
$("#modal-close").addEventListener("click", closeModal);
$("#modal").addEventListener("click", (e) => {
  if (e.target.id === "modal") closeModal();
});

$("#btn-paste").addEventListener("click", () => openPasteModal(""));

function openPasteModal(hintUrl) {
  openModal(
    "Dán JSON response của API câu hỏi",
    `<p class="hint">Mở bài tập trên olm.vn → F12 → <b>Network</b> → tải lại trang → tìm request <b>get-question…</b> → tab <b>Response</b> → copy toàn bộ JSON → dán vào ô dưới.
     ${hintUrl ? `<br>Link bài tập: <code>${escapeHtml(hintUrl)}</code>` : ""}</p>
     <textarea id="paste-json" placeholder='{"questions":[ ... ]}'></textarea>
     <div class="row">
       <button class="btn primary small" id="btn-paste-go">Giải mã &amp; hiển thị đáp án</button>
     </div>`,
  );
  $("#btn-paste-go").addEventListener("click", () => {
    const txt = $("#paste-json").value;
    if (!txt.trim()) {
      toast("Chưa dán JSON.", "err");
      return;
    }
    const qs = handleResponse("", txt);
    if (qs.length) {
      questions = qs;
      renderQuestions();
      closeModal();
      clearNotice();
      toast(`Đã nạp ${qs.length} câu.`);
    } else {
      toast("JSON này không chứa câu hỏi hợp lệ.", "err");
    }
  });
}

$("#btn-har").addEventListener("click", () => $("#file-har").click());
$("#file-har").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const text = await file.text();
  const entries = parseHar(text);
  const qs = [];
  for (const en of entries) qs.push(...handleResponse(en.url, en.body));
  if (qs.length) {
    questions = qs;
    renderQuestions();
    clearNotice();
    toast(`Đã đọc ${entries.length} response, nạp ${qs.length} câu.`);
  } else {
    toast("File HAR không có response câu hỏi (get-question…).", "err");
  }
  e.target.value = "";
});

$("#btn-decode").addEventListener("click", () => {
  openModal(
    "Giải mã chuỗi nội dung OLM",
    `<p class="hint">Dán chuỗi <code>content</code> / <code>json_content</code> (base64-XOR) để giải mã về HTML/JSON gốc.</p>
     <textarea id="decode-in" placeholder="Chuỗi mã hóa…"></textarea>
     <div class="row">
       <button class="btn primary small" id="btn-decode-go">Giải mã</button>
       <button class="btn small" id="btn-decode-dl" disabled>Tải HTML</button>
     </div>
     <div id="decode-ans"></div>
     <pre id="decode-out" class="modal-out hidden"></pre>`,
  );
  let lastDec = "";
  $("#btn-decode-go").addEventListener("click", () => {
    const dec = decryptOlm($("#decode-in").value.trim());
    const out = $("#decode-out");
    if (!dec) {
      toast("Giải mã thất bại — chuỗi rỗng hoặc sai khóa.", "err");
      return;
    }
    lastDec = dec;
    out.textContent = dec;
    out.classList.remove("hidden");
    $("#btn-decode-dl").disabled = false;
    const ans = extractAnswers(dec);
    const box = $("#decode-ans");
    if (ans && ans.length) {
      box.innerHTML =
        '<ul class="ans-list">' +
        ans.map((a) => `<li><svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path fill="currentColor" d="M9 16.17 4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg><span>${escapeHtml(a)}</span></li>`).join("") +
        "</ul>";
    } else {
      box.innerHTML = "";
    }
  });
  $("#btn-decode-dl").addEventListener("click", () => {
    if (!lastDec) return;
    download(`decoded-${Date.now()}.html`, lastDec, "text/html");
  });
});

// ------------------------------------------------------------- câu hỏi
function typeBadge(q) {
  if (q.qtype && TYPE_LABELS[q.qtype]) return TYPE_LABELS[q.qtype];
  return "Câu hỏi";
}

function renderQuestions() {
  const list = $("#question-list");
  if (!questions.length) {
    list.innerHTML = "";
    $("#question-toolbar").classList.add("hidden");
    $("#empty-state").classList.remove("hidden");
    return;
  }
  $("#empty-state").classList.add("hidden");
  $("#question-toolbar").classList.remove("hidden");
  $("#q-count").textContent = `${questions.length} câu`;
  const checkSvg = '<svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path fill="currentColor" d="M9 16.17 4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg>';
  list.innerHTML = questions
    .map((q) => {
      const answers = q.answers.map((a) => `<li>${checkSvg}<span>${escapeHtml(a)}</span></li>`).join("");
      const raw = q.decryptedHtml
        ? `<details class="q-detail"><summary>Xem nội dung gốc đã giải mã</summary><div class="raw">${sanitize(q.decryptedHtml)}</div></details>`
        : "";
      return `
      <article class="q-card">
        <div class="q-head">
          <span class="q-num">Câu ${q.idx}</span>
          <span class="q-badge">${escapeHtml(typeBadge(q))}</span>
          ${q.qid ? `<span class="chip">#${escapeHtml(q.qid)}</span>` : ""}
        </div>
        <p class="q-title">${escapeHtml(q.title)}</p>
        <ul class="ans-list">${answers}</ul>
        ${q.note ? `<p class="q-note">${escapeHtml(q.note)}</p>` : ""}
        ${raw}
      </article>`;
    })
    .join("");
}

document.querySelectorAll("[data-export]").forEach((btn) => {
  btn.addEventListener("click", () => {
    if (!questions.length) return;
    const kind = btn.dataset.export;
    const map = {
      txt: [exportTxt(questions), "txt", "text/plain;charset=utf-8"],
      json: [exportJson(questions), "json", "application/json;charset=utf-8"],
      html: [exportHtml(questions), "html", "text/html;charset=utf-8"],
    };
    const [content, ext, mime] = map[kind];
    download(`dap-an-${Date.now()}.${ext}`, content, mime);
    toast("Đã tải file đáp án.");
  });
});

// ------------------------------------------------------------- khởi động
renderExercises();
renderQuestions();
if (state.cookies && Object.keys(state.cookies).length) {
  applySession(state.cookies, state.profile);
  setNotice("Đã khôi phục phiên đã lưu trên trình duyệt này.", "info");
} else {
  showView("login");
}
