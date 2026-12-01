// -*- coding: utf-8 -*-
// Hang so dung chung cho serverless functions (Node).
// Port tu legacy-cli/olm_termux_tool/olm/config.py.

export const BASE_URL = "https://olm.vn";
export const ACCOUNT_URL = "https://account.olm.vn";

export const USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

// Chi proxy cac ten mien thuoc OLM (chan open-proxy tuy y).
export const ALLOWED_HOST_SUFFIXES = ["olm.vn"];

// Endpoint dang nhap thu lan luot (port LOGIN_ENDPOINTS).
export const LOGIN_ENDPOINTS = [
  {
    method: "POST",
    url: "https://account.olm.vn/login",
    fields: {
      username: ["username", "email", "account", "taikhoan", "name", "user"],
      password: ["password", "pass", "mat_khau"],
    },
    csrf: true,
  },
  {
    method: "POST",
    url: "https://account.olm.vn/",
    fields: {
      username: ["username", "email", "account", "taikhoan", "name", "user"],
      password: ["password", "pass", "mat_khau"],
    },
    csrf: true,
  },
  {
    method: "POST",
    url: "https://olm.vn/dang-nhap",
    fields: {
      username: ["username", "email", "account", "taikhoan", "name"],
      password: ["password", "pass"],
    },
    csrf: true,
  },
  {
    method: "POST",
    url: "https://olm.vn/login",
    fields: {
      username: ["username", "email", "account", "taikhoan"],
      password: ["password", "pass"],
    },
    csrf: true,
  },
];

// Endpoint lay de thu do theo id_cate / id_courseware (port QUESTION_ENDPOINTS_GET).
export const QUESTION_ENDPOINTS_GET = [
  "https://olm.vn/course/get-question-of-ids",
  "https://olm.vn/api/course/get-question-of-ids",
  "https://olm.vn/course/get-question",
  "https://olm.vn/api/question/get-question",
  "https://olm.vn/course/get-test",
];

// Cac trang dang sau dang nhap, dung de do danh sach bai task (anchor links).
export const EXERCISE_PAGES = [
  "https://olm.vn/lop-hoc-cua-toi",
  "https://olm.vn/",
  "https://olm.vn/thong-tin-tai-khoan/info",
];

// Pattern URL cua mot bai tap / hoc lieu tren OLM.
export const EXERCISE_LINK_PATTERN =
  /(\/chu-de\/|\/course\/|\/hoc-lieu\/|\/luyen-tap\/|\/kiem-tra\/|\/bai-tap\/|\/test\/|id_cate=|i_c=|id_courseware=)/i;
