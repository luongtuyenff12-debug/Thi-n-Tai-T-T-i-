# -*- coding: utf-8 -*-
"""OLM Termux Tool — CLI chính.

Chức năng (tương ứng userscript Violentmonkey trên olm.vn, chạy trên Termux):
  - Đăng nhập OLM bằng tài khoản/mật khẩu, hoặc nạp cookie trình duyệt.
  - Hook response API câu hỏi (HAR / mitm dump / dán JSON) thay cho hook
    XHR/fetch của script.
  - Giải mã nội dung câu hỏi (base64 XOR, khóa 1047823200) và trích đáp án:
    trắc nghiệm (.correctAnswer), điền từ (data-accept), nối chéo (||),
    đúng/sai và cây JSON cấu trúc.
  - Hiển thị / xuất danh sách câu hỏi + đáp án.

LƯU Ý: công cụ CHỈ đọc và hiển thị dữ liệu đề/đáp án của tài khoản bạn được
quyền truy cập, phục vụ ôn tập và đối chiếu sau khi tự làm bài. Không kèm
chức năng tự nộp bài / giả lập điểm cho bài kiểm tra chính thức.
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from olm import config, ui, hook, exporter, crypto, answers  # noqa: E402
from olm.client import OlmClient  # noqa: E402
from olm.models import Question  # noqa: E402


STATE = {"client": OlmClient(), "questions": []}


# ---------------------------------------------------------------------- các tác vụ
def action_login_password():
    ui.title("Đăng nhập bằng tài khoản OLM")
    client = STATE["client"]
    if not client.available():
        ui.err("Chưa cài thư viện requests. Chạy: pip install requests")
        return
    username = ui.ask("Tên đăng nhập / email")
    if not username:
        ui.warn("Bỏ qua.")
        return
    password = ui.ask_password("Mật khẩu")
    if not password:
        ui.warn("Bỏ qua.")
        return
    ok, message, attempts = client.login_password(username, password)
    for a in attempts:
        ui.info(a)
    if ok:
        ui.ok(message)
        me = client.whoami()
        if me:
            ui.info(f"Người dùng: {me.get('username')} (id: {me.get('id')})")
    else:
        ui.err(message)


def action_login_cookie():
    ui.title("Đăng nhập bằng cookie trình duyệt")
    ui.info("Mở olm.vn trên trình duyệt đã đăng nhập → F12/Chế độ nhà phát triển →")
    ui.info("Application/Storage → Cookies → olm.vn → copy toàn bộ dạng name=value; ...")
    ui.info("(Hoặc trong tab Network, copy request Cookie của bất kỳ request nào.)")
    cookie = ui.ask("Dán chuỗi cookie (có thể bỏ qua để quay lại)")
    if not cookie:
        return
    client = STATE["client"]
    ok, message, _ = client.import_cookie_string(cookie)
    if ok:
        ui.ok(message)
        me = client.whoami()
        if me:
            ui.info(f"Người dùng: {me.get('username')} (id: {me.get('id')})")
    else:
        ui.err(message)


def action_fetch_link():
    ui.title("Lấy đề + đáp án từ link bài tập")
    client = STATE["client"]
    if not client.available():
        ui.err("Chưa cài thư viện requests. Chạy: pip install requests")
        return
    url = ui.ask("Dán link bài tập OLM (vd: https://olm.vn/...)")
    if not url:
        return
    ids = client.parse_ids(url)
    ui.info(f"ID rút được: {ids}")
    results = client.fetch_question_payloads(url)
    got = 0
    for r in results:
        status = r.get("status", 0)
        flag = "OK " if r.get("ok") else ("403" if status == 403 else str(status))
        ui.info(f"[{flag}] {r.get('url')}")
        if r.get("ok") and r.get("text"):
            qs = hook.handle_response(r["url"], r["text"])
            if qs:
                STATE["questions"].extend(qs)
                got += len(qs)
                hook.cache_raw(r["text"], "link")
    if got:
        ui.ok(f"Đã nạp {got} câu. Chọn mục 6 để xem, mục 7 để xuất file.")
    else:
        ui.warn("Không lấy được trực tiếp (Cloudflare/route chưa khớp).")
        ui.info("Hãy dùng mục 4: lưu file HAR của trang đề rồi nạp vào tool.")


def action_hook():
    ui.title("Hook API OLM (thay cho hook XHR/fetch của userscript)")
    sub = [
        "Nạp file HAR (DevTools > Network > Save all as HAR)",
        "Nạp JSON dump từ mitmproxy",
        "Nạp file JSON response thô (1 câu/1 đề)",
        "Dán JSON response từ bàn phím",
        "Quay lại menu chính",
    ]
    while True:
        choice = ui.menu(sub)
        if choice in (-1, 4):
            return
        if choice == 0:
            path = ui.ask("Đường dẫn file .har")
            if not path:
                continue
            try:
                entries = hook.load_har(path)
            except Exception as e:
                ui.err(f"Lỗi đọc HAR: {e}")
                continue
            _process_entries(entries)
        elif choice == 1:
            path = ui.ask("Đường dẫn file JSON dump mitmproxy")
            if not path:
                continue
            try:
                entries = hook.load_mitm_dump(path)
            except Exception as e:
                ui.err(f"Lỗi đọc file: {e}")
                continue
            _process_entries(entries)
        elif choice == 2:
            path = ui.ask("Đường dẫn file JSON thô")
            if not path:
                continue
            try:
                entries = hook.load_paste_file(path)
            except Exception as e:
                ui.err(f"Lỗi đọc file: {e}")
                continue
            _process_entries(entries)
        elif choice == 3:
            entries = hook.read_paste_stdin()
            _process_entries(entries)


def _process_entries(entries):
    total = 0
    for url, text in entries:
        if not text:
            continue
        qs = hook.handle_response(url, text)
        if qs:
            STATE["questions"].extend(qs)
            total += len(qs)
            hook.cache_raw(text, "hook")
    if total:
        ui.ok(f"Đã giải mã và nạp {total} câu. Mục 6 để xem, mục 7 để xuất file.")
    else:
        ui.warn("Không khớp response câu hỏi. Kiểm tra lại file (cần request get-question/get-test).")


def action_decode():
    ui.title("Giải mã chuỗi nội dung OLM thủ công")
    encoded = ui.ask("Dán chuỗi base64 (nội dung content/json_content)")
    if not encoded:
        return
    decoded = crypto.decrypt_olm(encoded)
    if decoded is None:
        ui.err("Giải mã thất bại — chuỗi rỗng hoặc không đúng định dạng base64-XOR.")
        return
    print()
    print(ui.c("--- Nội dung giải mã ---", "cyan"))
    print(decoded[:6000])
    if len(decoded) > 6000:
        ui.warn("Hiển thị rút gọn 6000 ký tự.")
    found = answers.extract_answers(decoded)
    if found:
        ui.ok("Đáp án trích xuất được:")
        for a in found:
            print("  →", a)
    save = ui.ask("Lưu nội dung giải mã ra file? (y/n)", "n")
    if save.lower() == "y":
        os.makedirs(config.EXPORT_DIR, exist_ok=True)
        path = os.path.join(config.EXPORT_DIR, f"decoded_{int(time.time())}.html")
        with open(path, "w", encoding="utf-8") as f:
            f.write(decoded)
        ui.ok(f"Đã lưu: {path}")


def action_list():
    ui.title("Câu hỏi + đáp án đã nạp")
    questions = STATE["questions"]
    if not questions:
        ui.warn("Chưa có dữ liệu. Dùng mục 3 hoặc mục 4 để nạp đề.")
        return
    for q in questions:
        head = f"Câu {q.idx}" + (f"  [ID {q.qid}]" if q.qid else "")
        print(ui.c(head, "cyan", bold=True))
        if q.title:
            print("  " + ui.c(q.title, "white"))
        for a in q.answers:
            print("  " + ui.c("→ ", "green") + a)
        if q.note:
            print("  " + ui.c(f"({q.note})", "yellow"))
        print()
    ui.info(f"Tổng: {len(questions)} câu.")


def action_export():
    ui.title("Xuất đáp án ra file")
    questions = STATE["questions"]
    if not questions:
        ui.warn("Chưa có dữ liệu để xuất.")
        return
    sub = ["Xuất TXT (.txt)", "Xuất JSON (.json)", "Xuất HTML (.html)"]
    choice = ui.menu(sub)
    if choice == -1:
        return
    os.makedirs(config.EXPORT_DIR, exist_ok=True)
    stamp = int(time.time())
    try:
        if choice == 0:
            path = exporter.export_txt(questions, os.path.join(config.EXPORT_DIR, f"dap_an_{stamp}.txt"))
        elif choice == 1:
            path = exporter.export_json(questions, os.path.join(config.EXPORT_DIR, f"dap_an_{stamp}.json"))
        else:
            path = exporter.export_html(questions, os.path.join(config.EXPORT_DIR, f"dap_an_{stamp}.html"))
        ui.ok(f"Đã lưu: {path}")
    except Exception as e:
        ui.err(f"Lỗi xuất file: {e}")


def action_session():
    ui.title("Phiên đăng nhập")
    client = STATE["client"]
    me = client.whoami() if client.session else None
    if me:
        ui.ok(f"Đang có phiên: {me.get('username')} (id: {me.get('id')})")
        cookie_names = [c.name for c in client.session.cookies]
        ui.info(f"Cookie ({len(cookie_names)}): {', '.join(cookie_names[:10])}")
    else:
        ui.warn("Chưa đăng nhập.")
    sub = ["Lưu cookie phiên hiện tại", "Xóa cookie đã lưu (đăng xuất)", "Quay lại"]
    choice = ui.menu(sub)
    if choice == 0:
        client.save_cookies()
        ui.ok("Đã lưu cookie.")
    elif choice == 1:
        try:
            if os.path.exists(config.COOKIE_FILE):
                os.remove(config.COOKIE_FILE)
            if client.session:
                client.session.cookies.clear()
            STATE["client"] = OlmClient()
            ui.ok("Đã xóa cookie phiên.")
        except Exception as e:
            ui.err(str(e))


# ---------------------------------------------------------------------- main
def main():
    client = STATE["client"]
    restored = client.load_cookies()
    if restored:
        me = client.whoami()
        ui.ok(f"Khôi phục phiên trước: {me.get('username') if me else '(cookie)'}")

    print(ui.c("""
╔══════════════════════════════════════════════════════════╗
║          OLM TERMUX TOOL — đọc đề & giải đáp án           ║
║          Thay thế userscript (chạy trên Termux Android)    ║
╚══════════════════════════════════════════════════════════╝""", "cyan", bold=True))
    ui.warn("Chỉ dùng để ôn tập / đối chiếu đề được giao. Không dùng gian lận khi thi.")

    options = [
        "Đăng nhập tài khoản (tên đăng nhập + mật khẩu)",
        "Đăng nhập bằng cookie trình duyệt (khuyến nghị khi Cloudflare chặn)",
        "Lấy đề + đáp án từ link bài tập (dùng phiên đã đăng nhập)",
        "Hook API: nạp HAR / mitm dump / dán JSON response rồi giải mã",
        "Giải mã chuỗi nội dung OLM (base64-XOR) thủ công",
        "Xem danh sách câu hỏi + đáp án đã nạp",
        "Xuất đáp án ra file (TXT / JSON / HTML)",
        "Phiên đăng nhập (xem / lưu / đăng xuất)",
    ]

    while True:
        choice = ui.menu(options)
        if choice == -1:
            client.save_cookies()
            print(ui.c("Tạm biệt! Cookie đã được lưu cho lần sau.", "cyan"))
            break
        try:
            if choice == 0:
                action_login_password()
            elif choice == 1:
                action_login_cookie()
            elif choice == 2:
                action_fetch_link()
            elif choice == 3:
                action_hook()
            elif choice == 4:
                action_decode()
            elif choice == 5:
                action_list()
            elif choice == 6:
                action_export()
            elif choice == 7:
                action_session()
        except KeyboardInterrupt:
            print()
            ui.warn("Hủy thao tác.")
        except Exception as e:
            ui.err(f"Lỗi: {e}")
        ui.pause()


if __name__ == "__main__":
    main()
