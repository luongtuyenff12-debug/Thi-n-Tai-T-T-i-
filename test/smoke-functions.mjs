// -*- coding: utf-8 -*-
// Kiem thu khoi dong serverless function (khong can Vercel runtime).
// Chay: node test/smoke-functions.mjs

import { Readable } from "node:stream";
import login from "../api/login.js";
import fetchApi from "../api/fetch.js";

function makeReq(method, bodyObj) {
  return { method, body: Readable.from([JSON.stringify(bodyObj || {})]) };
}
function makeRes() {
  return {
    statusCode: 200,
    data: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(obj) {
      this.data = obj;
      return this;
    },
  };
}

let failures = 0;
function check(name, cond) {
  console.log(`${cond ? "✔" : "✘"} ${name}`);
  if (!cond) failures += 1;
}

// 1. fetch: chan host ngoai olm.vn
let res = makeRes();
await fetchApi(makeReq("POST", { url: "https://evil.example/x" }), res);
check("fetch chặn host ngoài olm.vn", /olm\.vn/.test(res.data.error || ""));

// 2. fetch: olm.vn bi Cloudflare chan tra ve blocked, khong crash
res = makeRes();
await fetchApi(makeReq("POST", { url: "https://olm.vn/", cookies: {} }), res);
check("fetch olm.vn -> blocked gracefully (boolean)", typeof res.data.blocked === "boolean");

// 3. login cookie rong -> ok false
res = makeRes();
await login(makeReq("POST", { mode: "cookie", cookie: "  " }), res);
check("cookie rỗng -> ok false", res.data.ok === false);

// 4. login cookie hop le -> ok true, giu dung cookie
res = makeRes();
await login(makeReq("POST", { mode: "cookie", cookie: "user=abc; other=1" }), res);
check("cookie hợp lệ -> ok true, giữ 2 cookie", res.data.ok === true && Object.keys(res.data.cookies).length === 2);

// 5. login password thieu field -> 400
res = makeRes();
await login(makeReq("POST", { mode: "password", username: "", password: "" }), res);
check("password thiếu -> ok false (HTTP 400)", res.data.ok === false && res.statusCode === 400);

// 6. login password: thu lan luot endpoint, khong nem loi (Cloudflare 403)
res = makeRes();
await login(makeReq("POST", { mode: "password", username: "abc@example.com", password: "secret123" }), res);
check("password thử các endpoint, không crash, có log attempts",
  Array.isArray(res.data.attempts) && res.data.attempts.length > 0);

// 7. method GET -> 405
res = makeRes();
await login({ method: "GET", body: Readable.from([]) }, res);
check("GET -> 405", res.statusCode === 405 && res.data.ok === false);

// 8. mode khong hop le -> 400
res = makeRes();
await login(makeReq("POST", { mode: "hack" }), res);
check("mode lạ -> 400", res.statusCode === 400);

if (failures) {
  console.error(`\n${failures} kiểm thử THẤT BẠI.`);
  process.exit(1);
}
console.log("\nTất cả kiểm thử function đã PASS.");
