# -*- coding: utf-8 -*-
"""Kết nối OLM: phiên đăng nhập (user/pass hoặc cookie), giữ cookie,
dò ID bài tập từ link, và gọi thử các endpoint lấy câu hỏi.

Lưu ý: olm.vn đặt Cloudflare. Request không kèm trình duyệt thật có thể bị
403 (Just a moment...). Khi đó hãy đăng nhập bằng cookie đã dán từ trình
duyệt (menu 2) hoặc dùng chức năng hook file HAR / dán JSON response (menu 4).
"""

import json
import os
import re
import urllib.parse

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

from . import config
from .crypto import decrypt_olm


class OlmClient:
    def __init__(self):
        self.session = None
        self.username = None
        if requests is not None:
            self.session = requests.Session()
            self.session.headers.update({
                "User-Agent": config.USER_AGENT,
                "Accept": "application/json, text/plain, */*",
                "Accept-Language": "vi-VN,vi;q=0.9,en;q=0.8",
                "X-Requested-With": "XMLHttpRequest",
            })
        os.makedirs(config.DATA_DIR, exist_ok=True)
        os.makedirs(config.CACHE_DIR, exist_ok=True)

    # ------------------------------------------------------------ session
    def available(self):
        return requests is not None

    def save_cookies(self):
        if not self.session:
            return
        jar = {}
        for c in self.session.cookies:
            jar[c.name] = c.value
        payload = {"username": self.username, "cookies": jar}
        try:
            with open(config.COOKIE_FILE, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def load_cookies(self):
        if not self.session or not os.path.exists(config.COOKIE_FILE):
            return False
        try:
            with open(config.COOKIE_FILE, encoding="utf-8") as f:
                payload = json.load(f)
            self.username = payload.get("username")
            for name, value in (payload.get("cookies") or {}).items():
                self.session.cookies.set(name, value, domain=".olm.vn")
            return bool(payload.get("cookies"))
        except Exception:
            return False

    # ------------------------------------------------------------ CSRF
    @staticmethod
    def _extract_csrf(html: str):
        if not html:
            return "", {}
        m = re.search(r'name="csrf-token"\s+content="([^"]+)"', html)
        token = m.group(1) if m else ""
        hidden = {}
        for hm in re.finditer(r'<input[^>]+name="([^"]+)"[^>]+value="([^"]*)"', html):
            hidden[hm.group(1)] = hm.group(2)
        return token, hidden

    # ------------------------------------------------------------ login
    def _looks_logged_in(self, resp=None):
        names = {c.name for c in self.session.cookies} if self.session else set()
        if "user" in names:
            return True
        if resp is not None:
            try:
                data = resp.json()
                if isinstance(data, dict) and (data.get("success") is True
                                               or data.get("valid") is True
                                               or data.get("logged_in") is True
                                               or data.get("redirect") or data.get("url")):
                    return True
            except Exception:
                pass
        return False

    def login_password(self, username: str, password: str):
        """Đăng nhập bằng tên đăng nhập + mật khẩu.

        Trả về (ok: bool, message: str, attempts: list[str]).
        """
        if requests is None:
            return False, "Chưa cài thư viện requests. Chạy: pip install requests", []

        attempts = []
        for ep in config.LOGIN_ENDPOINTS:
            url = ep["url"]
            try:
                # Lấy trang trước để có cookie + CSRF (nếu csrf=True)
                csrf_token, hidden = "", {}
                if ep.get("csrf"):
                    pre = self.session.get(url, timeout=15, allow_redirects=True)
                    csrf_token, hidden = self._extract_csrf(pre.text)
                    attempts.append(f"GET {url} -> {pre.status_code}")

                data = dict(hidden)
                if csrf_token:
                    data["_token"] = csrf_token
                    data["csrf-token"] = csrf_token
                    data["X-CSRF-TOKEN"] = csrf_token
                for std_name, candidates in ep["fields"].items():
                    value = username if std_name == "username" else password
                    for field_name in candidates:
                        data[field_name] = value

                headers = {
                    "Referer": url,
                    "Origin": re.match(r"https?://[^/]+", url).group(0),
                    "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                }
                resp = self.session.post(url, data=data, headers=headers, timeout=20,
                                          allow_redirects=True)
                attempts.append(f"POST {url} -> {resp.status_code}")

                if self._looks_logged_in(resp):
                    self.username = username
                    self.save_cookies()
                    return True, "Đăng nhập thành công.", attempts

                # Cloudflare chặn?
                if resp.status_code in (403, 429) or "Just a moment" in resp.text[:800]:
                    attempts.append("  ⚠ Cloudflare chặn request (403) — nên dùng cookie.")
                    continue
            except Exception as e:
                attempts.append(f"  lỗi: {e}")
                continue

        return False, ("Đăng nhập trực tiếp thất bại (OLM/Cloudflare thường chặn request "
                        "không phải trình duyệt). Hãy dùng menu 2: dán cookie từ trình duyệt."), attempts

    def import_cookie_string(self, cookie_str: str):
        """Nạp cookie dạng 'name=value; name2=value2' lấy từ DevTools trình duyệt."""
        if not self.session:
            return False, "Chưa khởi tạo được phiên (thiếu requests).", []
        added = []
        for part in cookie_str.strip().split(";"):
            part = part.strip()
            if not part or "=" not in part:
                continue
            name, _, value = part.partition("=")
            name, value = name.strip(), value.strip()
            try:
                self.session.cookies.set(name, value, domain=".olm.vn")
                added.append(name)
            except Exception:
                pass
        if not added:
            return False, "Không nhận được cookie hợp lệ.", added
        self.save_cookies()
        return True, f"Đã nạp {len(added)} cookie: {', '.join(added[:8])}", added

    # ------------------------------------------------------------ whoami
    def whoami(self):
        """Trả về thông tin người dùng từ cookie `user` (JSON) nếu có."""
        if not self.session:
            return None
        user_cookie = self.session.cookies.get("user")
        if user_cookie:
            try:
                raw = urllib.parse.unquote(user_cookie)
                data = json.loads(raw)
                return {
                    "username": data.get("username") or data.get("name") or data.get("email"),
                    "name": data.get("name"),
                    "id": data.get("_id") or data.get("id"),
                }
            except Exception:
                return {"username": user_cookie[:40]}
        return {"username": self.username} if self.username else None

    # ------------------------------------------------------------ link parsing
    @staticmethod
    def parse_ids(url: str):
        """Rút id_cate / id_courseware / id_group từ link bài tập (port ripIdFromUrl...)."""
        ids = {}
        try:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            if qs.get("i_c"):
                ids["id_courseware"] = qs["i_c"][0]
            for k in ("id_cate", "id_courseware", "id_school", "id_group"):
                if qs.get(k):
                    ids[k] = qs[k][0]
        except Exception:
            pass
        m = re.search(r"/lop/[^/]+\.(\d+)", url)
        if m:
            ids.setdefault("id_group", m.group(1))
        m = re.search(r"-(\d+)(?:\?|/|$)", url)
        if m and "id_cate" not in ids:
            ids["id_cate"] = m.group(1)
        return ids

    # ------------------------------------------------------------ fetch questions
    def fetch_question_payloads(self, url: str):
        """Dò các endpoint lấy câu hỏi theo link bài tập.

        Trả về list dict: {ok, status, url, text}. Khi Cloudflare chặn, các
        attempt sẽ có status 403 và dữ liệu trả về rỗng -> chuyển sang hook HAR.
        """
        if requests is None:
            return [{"ok": False, "status": 0, "url": "",
                     "text": "", "error": "Thiếu thư viện requests"}]
        ids = self.parse_ids(url)
        results = []
        common_params = {
            "belongs": "1",
            "id_cate": ids.get("id_cate", ""),
            "id_courseware": ids.get("id_courseware", ""),
            "i_c": ids.get("id_courseware", ""),
            "id_school": ids.get("id_school", ""),
            "id_group": ids.get("id_group", ""),
        }
        for endpoint in config.QUESTION_ENDPOINTS_GET:
            try:
                resp = self.session.get(endpoint, params=common_params,
                                         headers={"Referer": config.BASE_URL + "/"},
                                         timeout=20)
                text = resp.text or ""
                results.append({
                    "ok": resp.status_code == 200 and ("questions" in text or "json_content" in text),
                    "status": resp.status_code,
                    "url": resp.url,
                    "text": text,
                })
            except Exception as e:
                results.append({"ok": False, "status": 0, "url": endpoint,
                                 "text": "", "error": str(e)})
        return results

    def get(self, url, **kwargs):
        if not self.session:
            return None
        return self.session.get(url, timeout=20, **kwargs)
