#!/usr/bin/env node
/* ============================================================================
   OLM Console v4 — server.js (1 file, KHONG thu vien ngoai)
   ----------------------------------------------------------------------------
   THAY DOI so voi v3:
     - XOA toan bo chuc nang that: khong dang nhap OLM that, khong verify cookie,
       khong bypass Cloudflare, khong tu di tim API cau hoi phia server.
     - GIU lai: giao dien dang nhap (dang nhap AO), bang dieu khien,
       danh sach bai tap, hien thi cau hoi + dap an, cau hinh (vuot rao /
       thoi gian / diem so), thong bao hoan thanh.
     - Server chi la trung tam dieu khien (relay + UI). Moi tuong tac OLM
       dien ra trong APK (WebView + script Violentmonkey).

   Chay:        node server.js          (PORT=8080 node server.js)
   Deploy:      kem package.json + vercel.json

   API:
     POST /api/login                 {username,password}      -> phien ao + cookie ao
     GET  /api/state                                          -> toan bo trang thai (UI poll)
     POST /api/select                {exerciseId}             -> lenh mo bai tap cho APP
     POST /api/config                {vuotRao,timeLimit,targetScore,autoSubmit}
     POST /api/reset

     POST /api/app/login-success     {sid}                    -> APP bao da dang nhap xong
     POST /api/app/exercises         {sid,exercises[]}        -> APP day danh sach bai tap
     POST /api/app/questions         {sid,exerciseId,qs[]}    -> APP day cau hoi + dap an
     POST /api/app/complete          {sid,exerciseId,score}   -> APP bao hoan thanh
     GET  /api/app/poll?sid=&device=                          -> APP lay lenh + cau hinh
     GET  /api/health
   ============================================================================ */

"use strict";

const http = require("http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const BASE_URL = "https://olm.vn";
const IS_VERCEL = !!process.env.VERCEL;
const STATE_FILE = path.join(process.env.STATE_DIR || __dirname, "olm-state.json");

const APP_ONLINE_MS = 15000; // APP poll 15s/lan => online
const COMMAND_TTL_MS = 90000; // lenh mo bai tap het han sau 90s

// ------------------------------------------------------------------ state
function defaultState() {
  return {
    version: 4,
    session: null, // {sid,username,name,cookie,createdAt}
    app: { lastSeen: 0, device: null, loginOk: false, loginAt: 0, note: "" },
    config: { vuotRao: false, timeLimit: 0, targetScore: 0, autoSubmit: true, version: 1 },
    exercises: [], // {id,title,subject,type,score,status,url,at}
    questions: [], // {qid,exerciseId,title,type,answers[],html,note,at}
    completed: [], // {exerciseId,title,score,correct,total,at}
    command: null, // {id,type,payload,ts,delivered}
    log: [],
  };
}

let state = defaultState();

function loadState() {
  if (IS_VERCEL) return;
  try {
    const raw = fs.readFileSync(STATE_FILE, "utf8");
    const data = JSON.parse(raw);
    if (data && typeof data === "object") state = Object.assign(defaultState(), data);
  } catch {
    /* chua co file */
  }
}

function saveState() {
  if (IS_VERCEL) return;
  try {
    fs.writeFileSync(STATE_FILE, JSON.stringify(state));
  } catch {
    /* bo qua */
  }
}

function pushLog(type, message, extra) {
  state.log.unshift({ type, message, at: Date.now(), extra: extra || null });
  if (state.log.length > 60) state.log.length = 60;
}

function sweepCommand() {
  if (state.command && Date.now() - state.command.ts > COMMAND_TTL_MS) state.command = null;
}

// ------------------------------------------------------------------ utils
async function readBody(req) {
  if (typeof req.body === "string") return req.body;
  if (req.body && typeof req.body === "object") return JSON.stringify(req.body);
  let raw = "";
  for await (const chunk of req) raw += chunk;
  return raw;
}

async function readJson(req) {
  const raw = await readBody(req);
  if (!raw || !raw.trim()) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(body);
}

function sidOf(v) {
  return String(v || "").trim();
}

function appOnline() {
  return state.app.lastSeen && Date.now() - state.app.lastSeen < APP_ONLINE_MS;
}

function fakeSession(username) {
  const sid = crypto.randomBytes(16).toString("hex");
  const token = crypto.randomBytes(24).toString("base64url");
  const refresh = crypto.randomBytes(24).toString("base64url");
  const userObj = {
    _id: crypto.randomBytes(8).toString("hex"),
    username,
    name: username,
    role: "student",
    session: "ao",
    issued: Date.now(),
  };
  const cookie = [
    "user=" + encodeURIComponent(JSON.stringify(userObj)),
    "access_token=" + token,
    "refresh_token=" + refresh,
  ].join("; ");
  return { sid, username, name: username, cookie, createdAt: Date.now(), fake: true };
}

function uid() {
  return crypto.randomBytes(8).toString("hex");
}

function normalizeExercise(raw, idx) {
  if (!raw || typeof raw !== "object") return null;
  const url = String(raw.url || raw.link || raw.href || "").trim();
  const title = String(raw.title || raw.name || raw.ten || "Bài tập " + (idx + 1)).trim();
  const id = String(raw.id || raw.exerciseId || raw.id_courseware || url || "ex" + idx);
  return {
    id,
    title,
    subject: String(raw.subject || raw.mon || raw.monHoc || ""),
    type: String(raw.type || raw.loai || raw.loaiBai || ""),
    score: raw.score != null ? String(raw.score) : "",
    status: String(raw.status || raw.trangThai || raw.state || ""),
    url,
    at: Date.now(),
  };
}

function normalizeQuestion(raw, idx, exerciseId) {
  if (!raw || typeof raw !== "object") return null;
  const answers = Array.isArray(raw.answers)
    ? raw.answers.map((a) => String(a))
    : raw.answer != null
      ? [String(raw.answer)]
      : [];
  return {
    qid: String(raw.qid || raw.id || exerciseId + "-" + (idx + 1)),
    exerciseId: String(raw.exerciseId || exerciseId || ""),
    idx: Number(raw.idx || idx + 1),
    title: String(raw.title || raw.question || raw.text || "Câu " + (idx + 1)),
    type: raw.type != null ? String(raw.type) : "",
    answers,
    html: typeof raw.html === "string" ? raw.html.slice(0, 20000) : "",
    note: raw.note ? String(raw.note) : "",
    at: Date.now(),
  };
}

// ------------------------------------------------------------------ web login (AO)
async function loginHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  if (!p || typeof p !== "object") {
    return sendJson(res, 400, { ok: false, code: "bad_json", message: "JSON không hợp lệ." });
  }
  const username = String(p.username || p.user || "").trim();
  const password = String(p.password || p.pass || "");

  if (!username) {
    return sendJson(res, 200, { ok: false, code: "empty_username", message: "Chưa nhập tên đăng nhập." });
  }
  if (password.length < 1) {
    return sendJson(res, 200, { ok: false, code: "empty_password", message: "Chưa nhập mật khẩu." });
  }

  // DANG NHAP AO: khong goi OLM, khong kiem tra mat khau. Chi tao phien noi bo.
  const session = fakeSession(username);
  state.session = session;
  state.app = { lastSeen: state.app.lastSeen, device: state.app.device, loginOk: false, loginAt: 0, note: "" };
  state.exercises = [];
  state.questions = [];
  state.completed = [];
  state.command = null;
  pushLog("login", "Đăng nhập ảo: " + username);
  saveState();

  return sendJson(res, 200, {
    ok: true,
    code: "ok",
    sid: session.sid,
    cookie: session.cookie,
    username,
    message: "Đăng nhập thành công (phiên ảo). Cookie đã sẵn sàng gửi xuống APP.",
  });
}

// ------------------------------------------------------------------ UI state
function stateHandler(req, res) {
  sweepCommand();
  const s = state;
  return sendJson(res, 200, {
    ok: true,
    version: s.version,
    session: s.session
      ? { sid: s.session.sid, username: s.session.username, name: s.session.name, createdAt: s.session.createdAt }
      : null,
    app: {
      online: !!appOnline(),
      lastSeen: s.app.lastSeen,
      device: s.app.device,
      loginOk: s.app.loginOk,
      loginAt: s.app.loginAt,
      note: s.app.note,
    },
    config: s.config,
    exercises: s.exercises,
    questions: s.questions,
    completed: s.completed,
    command: s.command,
    log: s.log,
    serverTime: Date.now(),
  });
}

// ------------------------------------------------------------------ server -> APP
async function selectHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  const id = String((p && (p.exerciseId || p.id)) || "").trim();
  if (!id) return sendJson(res, 400, { ok: false, code: "missing_exercise", message: "Thiếu exerciseId." });

  const ex = state.exercises.find((e) => String(e.id) === id) || null;
  if (!ex) return sendJson(res, 404, { ok: false, code: "not_found", message: "Không thấy bài tập này." });

  if (!appOnline()) {
    return sendJson(res, 200, {
      ok: false,
      code: "app_offline",
      message: "APP chưa kết nối (chưa mở app hoặc mất mạng). Lệnh đã xếp hàng, APP mở lên sẽ nhận.",
    });
  }

  state.command = {
    id: uid(),
    type: "open_exercise",
    payload: {
      exerciseId: String(ex.id),
      url: ex.url,
      title: ex.title,
      config: state.config,
    },
    ts: Date.now(),
    delivered: false,
  };
  state.questions = state.questions.filter((q) => q.exerciseId !== String(ex.id));
  pushLog("command", "Chọn bài tập: " + ex.title);
  saveState();
  return sendJson(res, 200, { ok: true, code: "ok", command: state.command });
}

async function configHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  if (!p || typeof p !== "object") {
    return sendJson(res, 400, { ok: false, code: "bad_json", message: "JSON không hợp lệ." });
  }
  const c = state.config;
  if (p.vuotRao !== undefined) c.vuotRao = !!p.vuotRao;
  if (p.autoSubmit !== undefined) c.autoSubmit = !!p.autoSubmit;
  if (p.timeLimit !== undefined) c.timeLimit = Math.max(0, Math.min(600, Number(p.timeLimit) || 0));
  if (p.targetScore !== undefined) c.targetScore = Math.max(0, Math.min(10, Number(p.targetScore) || 0));
  c.version = (c.version || 1) + 1;
  pushLog(
    "config",
    "Cấu hình: vượt rào=" + (c.vuotRao ? "BẬT" : "TẮT") + ", thời gian=" + c.timeLimit + " phút, điểm=" + c.targetScore
  );
  saveState();
  return sendJson(res, 200, { ok: true, code: "ok", config: c });
}

async function resetHandler(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const keepSession = state.session;
  const keepApp = state.app;
  state = defaultState();
  state.session = keepSession;
  state.app = keepApp;
  pushLog("reset", "Đã xoá dữ liệu phiên (bài tập / câu hỏi / thông báo).");
  saveState();
  return sendJson(res, 200, { ok: true, code: "ok" });
}

// ------------------------------------------------------------------ APP -> server
async function appLoginSuccess(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  const sid = sidOf(p && p.sid);
  if (!state.session || (sid && sid !== state.session.sid)) {
    return sendJson(res, 200, { ok: false, code: "bad_session", message: "Phiên không khớp, đăng nhập lại trên web." });
  }
  state.app.loginOk = true;
  state.app.loginAt = Date.now();
  state.app.note = String((p && p.note) || "APP đã đăng nhập OLM thành công.");
  pushLog("app", "APP báo: đăng nhập OLM thành công.");
  saveState();
  return sendJson(res, 200, { ok: true, code: "ok", next: "load_exercises" });
}

async function appExercises(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  const sid = sidOf(p && p.sid);
  if (!state.session || (sid && sid !== state.session.sid)) {
    return sendJson(res, 200, { ok: false, code: "bad_session", message: "Phiên không khớp." });
  }
  const list = Array.isArray(p && p.exercises) ? p.exercises : Array.isArray(p && p.items) ? p.items : [];
  const incoming = list.map(normalizeExercise).filter(Boolean);
  const map = new Map(state.exercises.map((e) => [String(e.id), e]));
  for (const ex of incoming) {
    const old = map.get(ex.id);
    map.set(ex.id, old ? Object.assign({}, old, ex, { at: old.at || ex.at }) : ex);
  }
  state.exercises = Array.from(map.values()).sort((a, b) => (b.at || 0) - (a.at || 0));
  state.app.lastSeen = Date.now();
  pushLog("exercises", "Nhận " + incoming.length + " bài tập từ APP (tổng " + state.exercises.length + ").");
  saveState();
  return sendJson(res, 200, { ok: true, code: "ok", total: state.exercises.length });
}

async function appQuestions(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  const sid = sidOf(p && p.sid);
  if (!state.session || (sid && sid !== state.session.sid)) {
    return sendJson(res, 200, { ok: false, code: "bad_session", message: "Phiên không khớp." });
  }
  const exerciseId = String((p && (p.exerciseId || p.id)) || "");
  const list = Array.isArray(p && p.questions) ? p.questions : Array.isArray(p && p.qs) ? p.qs : [];
  const incoming = list.map((q, i) => normalizeQuestion(q, i, exerciseId)).filter(Boolean);
  const map = new Map(state.questions.map((q) => [String(q.exerciseId) + "::" + String(q.qid), q]));
  for (const q of incoming) map.set(String(q.exerciseId) + "::" + String(q.qid), q);
  state.questions = Array.from(map.values()).sort((a, b) => (a.idx || 0) - (b.idx || 0));
  state.app.lastSeen = Date.now();
  pushLog("questions", "Nhận " + incoming.length + " câu hỏi + đáp án (tổng " + state.questions.length + ").");
  saveState();
  return sendJson(res, 200, { ok: true, code: "ok", total: state.questions.length });
}

async function appComplete(req, res) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, code: "method_not_allowed" });
  const p = await readJson(req);
  const sid = sidOf(p && p.sid);
  if (!state.session || (sid && sid !== state.session.sid)) {
    return sendJson(res, 200, { ok: false, code: "bad_session", message: "Phiên không khớp." });
  }
  const exerciseId = String((p && p.exerciseId) || "");
  const ex = state.exercises.find((e) => String(e.id) === exerciseId) || null;
  const rec = {
    exerciseId,
    title: String((p && p.title) || (ex && ex.title) || "Bài tập"),
    score: p && p.score != null ? Number(p.score) : null,
    correct: p && p.correct != null ? Number(p.correct) : null,
    total: p && p.total != null ? Number(p.total) : null,
    at: Date.now(),
  };
  state.completed.unshift(rec);
  if (state.completed.length > 30) state.completed.length = 30;
  if (ex) ex.status = "Hoàn thành";
  pushLog("complete", "HOÀN THÀNH: " + rec.title + (rec.score != null ? " — " + rec.score + " điểm" : ""));
  saveState();
  return sendJson(res, 200, { ok: true, code: "ok" });
}

function appPoll(req, res, u) {
  const sid = sidOf(u.searchParams.get("sid"));
  const device = String(u.searchParams.get("device") || "").slice(0, 120);
  if (!state.session || (sid && sid !== state.session.sid)) {
    return sendJson(res, 200, { ok: false, code: "bad_session", message: "Phiên không khớp, đăng nhập lại." });
  }
  state.app.lastSeen = Date.now();
  if (device) state.app.device = device;

  sweepCommand();
  let command = null;
  if (state.command && !state.command.delivered) {
    command = state.command;
    state.command.delivered = true;
    state.command.deliveredAt = Date.now();
  }
  saveState();
  return sendJson(res, 200, {
    ok: true,
    code: "ok",
    sid: state.session.sid,
    cookie: state.session.cookie,
    loginOk: state.app.loginOk,
    config: state.config,
    command,
    exercisesCount: state.exercises.length,
    questionsCount: state.questions.length,
  });
}

// ------------------------------------------------------------------ UI assets
const PAGE = String.raw`<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>OLM Console</title>
<style>
:root{
  --bg:#0a0f1c;--card:#111a2e;--card2:#0e1626;--line:#1e2b47;--ink:#e9eefb;--muted:#8ea1c6;
  --pri:#2f7cf6;--pri2:#1e5fd0;--ok:#19b56b;--warn:#e6a72c;--err:#e14b4b;--r:14px;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:radial-gradient(1200px 600px at 50% -10%,#16233f 0%,var(--bg) 60%);color:var(--ink);
  font-family:system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;font-size:15px;line-height:1.45;min-height:100vh}
.hidden{display:none!important}
button{font-family:inherit;cursor:pointer}
input,select{font-family:inherit}
.login-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
.login-card{width:100%;max-width:400px;background:linear-gradient(180deg,#141d33,#0f1728);border:1px solid var(--line);
  border-radius:20px;padding:28px 24px;box-shadow:0 24px 60px rgba(0,0,0,.45)}
.logo{width:56px;height:56px;border-radius:16px;background:linear-gradient(135deg,#2f7cf6,#7c3aed);display:flex;
  align-items:center;justify-content:center;font-weight:800;letter-spacing:.5px;font-size:18px;margin-bottom:16px}
.login-card h1{font-size:20px;margin:0 0 6px}
.login-card .sub{margin:0 0 20px;color:var(--muted);font-size:13px}
.login-card label{display:block;font-size:12px;color:var(--muted);margin:14px 0 6px;text-transform:uppercase;letter-spacing:.6px}
.login-card input{width:100%;padding:13px 14px;border-radius:12px;border:1px solid var(--line);background:#0b1322;color:var(--ink);
  font-size:15px;outline:none}
.login-card input:focus{border-color:var(--pri);box-shadow:0 0 0 3px rgba(47,124,246,.18)}
.btn{width:100%;margin-top:20px;padding:14px;border:0;border-radius:12px;background:linear-gradient(135deg,var(--pri),var(--pri2));
  color:#fff;font-weight:700;font-size:15px}
.btn:disabled{opacity:.6}
.msg{margin-top:14px;font-size:13px;min-height:18px;color:var(--muted)}
.msg.err{color:var(--err)}
.msg.ok{color:var(--ok)}
.topbar{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:12px;padding:12px 16px;
  background:rgba(10,15,28,.9);backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
.brand{font-weight:800;font-size:16px;letter-spacing:.3px}
.pill{display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:999px;font-size:12px;
  border:1px solid var(--line);color:var(--muted);background:#0d1524}
.dot{width:8px;height:8px;border-radius:50%;background:var(--err)}
.dot.on{background:var(--ok);box-shadow:0 0 10px rgba(25,181,107,.8)}
.spacer{flex:1}
.ghost{background:transparent;border:1px solid var(--line);color:var(--muted);padding:8px 12px;border-radius:10px;font-size:13px}
.wrap{padding:14px;max-width:1200px;margin:0 auto;display:grid;gap:14px;grid-template-columns:1fr}
@media(min-width:900px){.wrap{grid-template-columns:1.05fr 1fr}}
.card{background:linear-gradient(180deg,var(--card),var(--card2));border:1px solid var(--line);border-radius:var(--r);padding:14px}
.card h2{margin:0 0 10px;font-size:14px;letter-spacing:.4px;color:#cfe0ff;display:flex;align-items:center;gap:8px}
.count{font-size:12px;color:var(--muted);font-weight:500}
.list{display:flex;flex-direction:column;gap:8px;max-height:46vh;overflow:auto}
.item{border:1px solid var(--line);border-radius:12px;padding:10px 12px;background:#0c1422;display:flex;gap:10px;align-items:flex-start}
.item.sel{border-color:var(--pri);box-shadow:0 0 0 2px rgba(47,124,246,.2)}
.item .t{font-size:14px;font-weight:600}
.item .m{font-size:12px;color:var(--muted);margin-top:3px}
.item .go{margin-left:auto;flex:0 0 auto;background:#14223b;border:1px solid var(--line);color:#cfe0ff;border-radius:9px;
  padding:7px 11px;font-size:12px}
.item.done{border-color:rgba(25,181,107,.45)}
.badge{display:inline-block;padding:2px 7px;border-radius:6px;background:#16233c;color:#a9c3ef;font-size:11px;margin-right:5px}
.q{border:1px solid var(--line);border-radius:12px;padding:11px 12px;background:#0c1422}
.q .qh{font-weight:700;font-size:13px;color:#dbe8ff;margin-bottom:6px}
.q .a{font-size:13px;color:#9fe8bf;line-height:1.55}
.q .note{font-size:11px;color:var(--warn);margin-top:4px}
.empty{color:var(--muted);font-size:13px;text-align:center;padding:18px 0}
.settings{display:grid;gap:12px;grid-template-columns:1fr 1fr}
@media(min-width:640px){.settings{grid-template-columns:repeat(2,1fr)}}
.field{background:#0c1422;border:1px solid var(--line);border-radius:12px;padding:10px 12px}
.field label{display:block;font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px}
.field input[type=number],.field input[type=range]{width:100%}
.switch{display:flex;align-items:center;justify-content:space-between;gap:10px}
.sw{position:relative;width:48px;height:27px;border-radius:999px;background:#22304d;border:0;transition:.2s;flex:0 0 auto}
.sw::after{content:"";position:absolute;top:3px;left:3px;width:21px;height:21px;border-radius:50%;background:#cbd8ee;transition:.2s}
.sw.on{background:linear-gradient(135deg,#2f7cf6,#7c3aed)}
.sw.on::after{left:24px;background:#fff}
.row{display:flex;gap:8px;align-items:center}
.row .btn{margin-top:0}
.toast{position:fixed;left:50%;transform:translateX(-50%);bottom:22px;background:#12203a;border:1px solid var(--line);
  color:#dbe8ff;padding:11px 16px;border-radius:12px;font-size:13px;box-shadow:0 12px 30px rgba(0,0,0,.5);z-index:20;max-width:92vw}
.log{display:flex;flex-direction:column;gap:6px;max-height:22vh;overflow:auto;font-size:12px;color:var(--muted)}
.log b{color:#bcd2f7;font-weight:600}
.cookie{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:#8fb4ef;word-break:break-all;
  background:#0a1220;border:1px dashed var(--line);border-radius:10px;padding:8px;margin-top:8px}
</style>
</head>
<body>

<div id="view-login" class="login-wrap">
  <div class="login-card">
    <div class="logo">OLM</div>
    <h1>Đăng nhập tài khoản OLM</h1>
    <p class="sub">Phiên ảo — không gửi thông tin lên OLM</p>
    <label>Tên đăng nhập</label>
    <input id="in-u" placeholder="Nhập tên đăng nhập" autocomplete="off" autocapitalize="off">
    <label>Mật khẩu</label>
    <input id="in-p" type="password" placeholder="Nhập mật khẩu">
    <button id="btn-login" class="btn">Đăng nhập</button>
    <div id="login-msg" class="msg"></div>
  </div>
</div>

<div id="view-main" class="hidden">
  <div class="topbar">
    <div class="brand">OLM Console</div>
    <span class="pill"><span id="dot" class="dot"></span><span id="app-state">APP ngoại tuyến</span></span>
    <span class="pill" id="who">—</span>
    <div class="spacer"></div>
    <button class="ghost" id="btn-refresh">Làm mới</button>
    <button class="ghost" id="btn-logout">Đăng xuất</button>
  </div>

  <div class="wrap">
    <section class="card">
      <h2>Bài tập của tôi <span class="count" id="ex-count">0</span></h2>
      <div class="list" id="ex-list"><div class="empty">Chưa có dữ liệu. Mở APP để đồng bộ.</div></div>
    </section>

    <section class="card">
      <h2>Câu hỏi &amp; đáp án <span class="count" id="q-count">0</span></h2>
      <div class="list" id="q-list"><div class="empty">Chọn một bài tập để nhận câu hỏi.</div></div>
    </section>

    <section class="card">
      <h2>Điều khiển</h2>
      <div class="settings">
        <div class="field">
          <label>Chế độ vượt rào</label>
          <div class="switch">
            <span id="vr-label" style="font-size:13px;color:#9fb4d8">Đang tắt</span>
            <button id="sw-vr" class="sw" aria-label="vượt rào"></button>
          </div>
        </div>
        <div class="field">
          <label>Thời gian làm bài (phút)</label>
          <input id="in-time" type="number" min="0" max="600" step="1" value="0">
        </div>
        <div class="field">
          <label>Điểm số mong muốn</label>
          <input id="in-score" type="number" min="0" max="10" step="0.25" value="0">
        </div>
        <div class="field">
          <label>Tự động nộp bài</label>
          <div class="switch">
            <span id="as-label" style="font-size:13px;color:#9fb4d8">Bật</span>
            <button id="sw-as" class="sw on" aria-label="tự nộp"></button>
          </div>
        </div>
      </div>
      <div class="row" style="margin-top:12px">
        <button class="btn" id="btn-apply" style="flex:1">Gửi cấu hình xuống APP</button>
        <button class="ghost" id="btn-clear">Xoá dữ liệu</button>
      </div>
      <div id="cfg-msg" class="msg"></div>
    </section>

    <section class="card">
      <h2>Thông báo hoàn thành <span class="count" id="c-count">0</span></h2>
      <div class="list" id="c-list"><div class="empty">Chưa có bài nào hoàn thành.</div></div>
      <div style="margin-top:12px">
        <h2 style="margin-bottom:6px">Nhật ký</h2>
        <div class="log" id="log-list"></div>
      </div>
    </section>
  </div>
</div>

<div id="toast" class="toast hidden"></div>

<script>
(function(){
  var S = { session:null, state:null, timer:null, vr:false, as:true };

  function $(id){ return document.getElementById(id); }
  function esc(s){
    return String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }
  function toast(msg){
    var el = $('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(el._t);
    el._t = setTimeout(function(){ el.classList.add('hidden'); }, 2600);
  }
  function api(pathname, body){
    var opt = { headers:{'Content-Type':'application/json'} };
    if(body !== undefined){ opt.method='POST'; opt.body=JSON.stringify(body); }
    return fetch(pathname, opt).then(function(r){ return r.json(); }).catch(function(e){
      return { ok:false, code:'network', message:'Không kết nối được máy chủ: ' + e.message };
    });
  }

  // ---------- login
  var btnLogin = $('btn-login');
  btnLogin.addEventListener('click', function(){
    var u = $('in-u').value.trim();
    var p = $('in-p').value;
    var box = $('login-msg');
    box.className = 'msg';
    if(!u){ box.textContent='Nhập tên đăng nhập.'; box.className='msg err'; return; }
    if(!p){ box.textContent='Nhập mật khẩu.'; box.className='msg err'; return; }
    btnLogin.disabled = true;
    box.textContent = 'Đang đăng nhập...';
    api('/api/login', { username:u, password:p }).then(function(r){
      btnLogin.disabled = false;
      if(!r.ok){ box.textContent = r.message || 'Đăng nhập thất bại.'; box.className='msg err'; return; }
      S.session = r;
      try{ localStorage.setItem('olm.console.sid', r.sid); }catch(e){}
      box.textContent = 'Thành công. Cookie đã sẵn sàng.';
      box.className = 'msg ok';
      setTimeout(enterMain, 500);
    });
  });

  function enterMain(){
    $('view-login').classList.add('hidden');
    $('view-main').classList.remove('hidden');
    if(S.session && S.session.username){ $('who').textContent = S.session.username; }
    if(!S.timer) S.timer = setInterval(poll, 1500);
    poll();
  }

  $('btn-logout').addEventListener('click', function(){
    if(S.timer){ clearInterval(S.timer); S.timer = null; }
    try{ localStorage.removeItem('olm.console.sid'); }catch(e){}
    location.reload();
  });
  $('btn-refresh').addEventListener('click', function(){ poll(); toast('Đã làm mới'); });

  // ---------- settings
  function paintSwitches(){
    var v = $('sw-vr');
    if(S.vr){ v.classList.add('on'); $('vr-label').textContent='Đang bật'; $('vr-label').style.color='#9fe8bf'; }
    else { v.classList.remove('on'); $('vr-label').textContent='Đang tắt'; $('vr-label').style.color='#9fb4d8'; }
    var a = $('sw-as');
    if(S.as){ a.classList.add('on'); $('as-label').textContent='Bật'; }
    else { a.classList.remove('on'); $('as-label').textContent='Tắt'; }
  }
  $('sw-vr').addEventListener('click', function(){ S.vr = !S.vr; paintSwitches(); });
  $('sw-as').addEventListener('click', function(){ S.as = !S.as; paintSwitches(); });

  $('btn-apply').addEventListener('click', function(){
    var body = {
      vuotRao: S.vr,
      autoSubmit: S.as,
      timeLimit: Number($('in-time').value) || 0,
      targetScore: Number($('in-score').value) || 0
    };
    api('/api/config', body).then(function(r){
      var m = $('cfg-msg');
      m.className = 'msg ' + (r.ok ? 'ok' : 'err');
      m.textContent = r.ok ? 'Đã gửi cấu hình xuống APP.' : (r.message || 'Lỗi gửi cấu hình.');
      setTimeout(function(){ m.textContent=''; }, 2500);
    });
  });

  $('btn-clear').addEventListener('click', function(){
    api('/api/reset', {}).then(function(){ toast('Đã xoá dữ liệu phiên'); poll(); });
  });

  // ---------- render
  function renderExercises(list){
    var box = $('ex-list');
    $('ex-count').textContent = String(list.length);
    if(!list.length){ box.innerHTML = '<div class="empty">Chưa có dữ liệu. Mở APP để đồng bộ.</div>'; return; }
    var sel = S.state && S.state.command && S.state.command.payload ? String(S.state.command.payload.exerciseId) : '';
    box.innerHTML = list.map(function(e){
      var cls = 'item' + (String(e.id)===sel ? ' sel' : '') + (e.status && /hoàn thành/i.test(e.status) ? ' done' : '');
      var meta = [];
      if(e.subject) meta.push('<span class="badge">'+esc(e.subject)+'</span>');
      if(e.type) meta.push('<span class="badge">'+esc(e.type)+'</span>');
      if(e.score) meta.push('<span class="badge">'+esc(e.score)+' điểm</span>');
      if(e.status) meta.push('<span class="badge">'+esc(e.status)+'</span>');
      return '<div class="'+cls+'" data-id="'+esc(e.id)+'" data-url="'+esc(e.url||'')+'">'
        + '<div><div class="t">'+esc(e.title)+'</div><div class="m">'+(meta.join('')||'&nbsp;')+'</div></div>'
        + '<button class="go" data-go="'+esc(e.id)+'">Chọn</button></div>';
    }).join('');
    Array.prototype.forEach.call(box.querySelectorAll('[data-go]'), function(btn){
      btn.addEventListener('click', function(ev){
        ev.stopPropagation();
        var id = btn.getAttribute('data-go');
        api('/api/select', { exerciseId:id }).then(function(r){
          if(r.ok){ toast('Đã gửi lệnh mở bài tập xuống APP'); poll(); }
          else { toast(r.message || 'Không gửi được lệnh'); }
        });
      });
    });
  }

  function renderQuestions(list){
    var box = $('q-list');
    $('q-count').textContent = String(list.length);
    if(!list.length){ box.innerHTML = '<div class="empty">Chọn một bài tập để nhận câu hỏi.</div>'; return; }
    box.innerHTML = list.map(function(q){
      var ans = (q.answers && q.answers.length) ? q.answers.join('  •  ') : 'Không trích được đáp án';
      return '<div class="q"><div class="qh">Câu ' + esc(q.idx || '') + '. ' + esc(q.title) + '</div>'
        + '<div class="a">' + esc(ans) + '</div>'
        + (q.note ? '<div class="note">' + esc(q.note) + '</div>' : '') + '</div>';
    }).join('');
  }

  function renderCompleted(list){
    var box = $('c-list');
    $('c-count').textContent = String(list.length);
    if(!list.length){ box.innerHTML = '<div class="empty">Chưa có bài nào hoàn thành.</div>'; return; }
    box.innerHTML = list.map(function(c){
      var t = new Date(c.at).toLocaleString('vi-VN');
      var sc = c.score != null ? ' — ' + c.score + ' điểm' : '';
      var ct = (c.correct != null && c.total != null) ? ' (' + c.correct + '/' + c.total + ')' : '';
      return '<div class="item done"><div><div class="t">' + esc(c.title) + '</div>'
        + '<div class="m">HOÀN THÀNH' + esc(sc) + esc(ct) + ' · ' + esc(t) + '</div></div></div>';
    }).join('');
  }

  function renderLog(list){
    $('log-list').innerHTML = (list||[]).slice(0,30).map(function(l){
      var t = new Date(l.at).toLocaleTimeString('vi-VN');
      return '<div><b>' + esc(t) + '</b> ' + esc(l.message) + '</div>';
    }).join('') || '<div>Chưa có hoạt động.</div>';
  }

  function poll(){
    api('/api/state').then(function(s){
      if(!s || !s.ok){
        if(s && s.code === 'bad_session'){ /* giu nguyen */ }
        return;
      }
      S.state = s;
      if(!s.session){ return; }
      if(!S.session) S.session = { username: s.session.username };
      $('who').textContent = s.session.username;
      var online = s.app && s.app.online;
      $('dot').className = 'dot' + (online ? ' on' : '');
      $('app-state').textContent = online ? 'APP trực tuyến' : 'APP ngoại tuyến';
      if(online && s.app.loginOk){
        $('app-state').textContent = 'APP đã đăng nhập OLM';
      }
      if(s.config){
        if(S.vr !== !!s.config.vuotRao || S.as !== !!s.config.autoSubmit){
          S.vr = !!s.config.vuotRao; S.as = !!s.config.autoSubmit; paintSwitches();
        }
        if(document.activeElement !== $('in-time')) $('in-time').value = s.config.timeLimit || 0;
        if(document.activeElement !== $('in-score')) $('in-score').value = s.config.targetScore || 0;
      }
      renderExercises(s.exercises || []);
      renderQuestions(s.questions || []);
      renderCompleted(s.completed || []);
      renderLog(s.log || []);
    });
  }

  // ---------- boot
  paintSwitches();
  try{
    if(localStorage.getItem('olm.console.sid')){
      api('/api/state').then(function(s){
        if(s && s.ok && s.session){
          S.session = { sid:s.session.sid, username:s.session.username };
          enterMain();
        }
      });
    }
  }catch(e){}
})();
</script>
</body>
</html>`;

// ------------------------------------------------------------------ dispatch
async function handler(req, res) {
  let u;
  try {
    u = new URL(req.url || "/", "http://localhost");
  } catch {
    return sendJson(res, 400, { ok: false, code: "bad_url", message: "URL không hợp lệ." });
  }
  const p = u.pathname;

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Max-Age": "86400",
    });
    return res.end();
  }

  try {
    if (req.method === "POST" && p === "/api/login") return await loginHandler(req, res);
    if (req.method === "GET" && p === "/api/state") return stateHandler(req, res);
    if (req.method === "POST" && p === "/api/select") return await selectHandler(req, res);
    if (req.method === "POST" && p === "/api/config") return await configHandler(req, res);
    if (req.method === "POST" && p === "/api/reset") return await resetHandler(req, res);

    if (req.method === "POST" && p === "/api/app/login-success") return await appLoginSuccess(req, res);
    if (req.method === "POST" && p === "/api/app/exercises") return await appExercises(req, res);
    if (req.method === "POST" && p === "/api/app/questions") return await appQuestions(req, res);
    if (req.method === "POST" && p === "/api/app/complete") return await appComplete(req, res);
    if (req.method === "GET" && p === "/api/app/poll") return appPoll(req, res, u);

    if (req.method === "GET" && p === "/api/health") {
      return sendJson(res, 200, {
        ok: true,
        service: "olm-console-v4",
        node: process.version,
        platform: IS_VERCEL ? "vercel" : "local",
        appOnline: !!appOnline(),
        session: state.session ? state.session.username : null,
        time: new Date().toISOString(),
      });
    }

    if (p.startsWith("/api/")) {
      return sendJson(res, 404, { ok: false, code: "not_found", message: "API không tồn tại: " + p });
    }

    if (req.method === "GET" || req.method === "HEAD") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      });
      return res.end(req.method === "HEAD" ? "" : PAGE);
    }

    return sendJson(res, 405, { ok: false, code: "method_not_allowed", message: "Chỉ hỗ trợ GET và POST." });
  } catch (e) {
    return sendJson(res, 500, { ok: false, code: "server_error", message: "Lỗi máy chủ: " + (e && e.message) });
  }
}

loadState();

module.exports = handler;

if (require.main === module) {
  const port = Number(process.env.PORT) || 3000;
  const server = http.createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch((e) => {
      sendJson(res, 500, { ok: false, code: "server_error", message: String((e && e.message) || e) });
    });
  });
  server.on("clientError", (err, socket) => {
    try {
      socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
    } catch {
      /* bo qua */
    }
  });
  server.listen(port, () => {
    console.log("OLM Console v4: http://localhost:" + port);
    console.log("API: /api/login /api/state /api/select /api/config /api/app/*");
  });
}
