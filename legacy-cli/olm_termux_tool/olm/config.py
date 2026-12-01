# -*- coding: utf-8 -*-
"""Hằng số cấu hình: khóa giải mã, endpoint, từ khóa API, đường dẫn dữ liệu.

Giải thích nguồn gốc:
- SECRET_KEY: khóa XOR dùng trong menu_user.js của OLM để mã hóa nội dung
  câu hỏi (thuật ngữ trong userscript gốc: SECRET_KEY = "1047823200").
- API_KEYWORDS: các cụm từ xuất hiện trong URL request lấy câu hỏi/đề thi,
  dùng để nhận diện response cần hook (tương đương hook XHR/fetch trong script).
"""

import os

# ---------------------------------------------------------------- base URL
BASE_URL = "https://olm.vn"
ACCOUNT_URL = "https://account.olm.vn"

# ---------------------------------------------------------------- crypto
# Khóa XOR mặc định (port từ userscript gốc: const SECRET_KEY = "1047823200")
SECRET_KEY = "1047823200"
# Nếu OLM đổi khóa, thêm vào đây để công cụ thử lần lượt khi giải mã.
EXTRA_KEYS: list = []

# ---------------------------------------------------------------- API nhận diện
# Khớp với API_KEYWORDS trong userscript (get-question-of-ids, get-question?belongs=1...)
API_KEYWORDS = [
    "get-question-of-ids",
    "get-question?belongs=1",
    "get-question",
    "get-test",
]

# Các field chứa nội dung câu hỏi (đã mã hóa base64-XOR) trong JSON API
QUESTION_FIELDS = (
    "content",
    "json_content",
    "question_content",
    "html",
    "body",
    "text",
)

# ---------------------------------------------------------------- HTTP
USER_AGENT = (
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
)

# Danh sách endpoint đăng nhập thử lần lượt (OLM đặt Cloudflare, có thể chặn
# request không phải trình duyệt -> khi đó dùng chức năng "Đăng nhập bằng cookie").
#   method : GET/POST
#   url    : địa chỉ
#   fields : map tên chuẩn -> danh sách tên trường có thể có trong form
#   csrf   : có cần lấy CSRF token từ trang GET trước không
LOGIN_ENDPOINTS = [
    {
        "method": "POST",
        "url": "https://account.olm.vn/login",
        "fields": {
            "username": ["username", "email", "account", "taikhoan", "name", "user"],
            "password": ["password", "pass", "mat_khau"],
        },
        "csrf": True,
    },
    {
        "method": "POST",
        "url": "https://account.olm.vn/",
        "fields": {
            "username": ["username", "email", "account", "taikhoan", "name", "user"],
            "password": ["password", "pass", "mat_khau"],
        },
        "csrf": True,
    },
    {
        "method": "POST",
        "url": "https://olm.vn/dang-nhap",
        "fields": {
            "username": ["username", "email", "account", "taikhoan", "name"],
            "password": ["password", "pass"],
        },
        "csrf": True,
    },
    {
        "method": "POST",
        "url": "https://olm.vn/login",
        "fields": {
            "username": ["username", "email", "account", "taikhoan"],
            "password": ["password", "pass"],
        },
        "csrf": True,
    },
]

# Endpoint lấy đề/đề thi thử dò theo id_cate / id_courseware.
# Đây là danh sách "dò tối đa" — khi Cloudflare chặn request trực tiếp,
# hãy dùng chức năng hook file HAR / dán JSON response (không phụ thuộc route đoán).
QUESTION_ENDPOINTS_GET = [
    "https://olm.vn/course/get-question-of-ids",
    "https://olm.vn/api/course/get-question-of-ids",
    "https://olm.vn/course/get-question",
    "https://olm.vn/api/question/get-question",
    "https://olm.vn/course/get-test",
]

# ---------------------------------------------------------------- đường dẫn local
DATA_DIR = os.path.join(os.path.expanduser("~"), ".olm_tool")
COOKIE_FILE = os.path.join(DATA_DIR, "cookies.json")
CACHE_DIR = os.path.join(DATA_DIR, "raw_cache")
EXPORT_DIR = os.path.join(os.getcwd(), "exports")

# Chữ cái cho đáp án trắc nghiệm (A, B, C, D, E...)
OPTION_LETTERS = "ABCDEFGH"
