# OLM Termux Tool

Bộ công cụ Python chạy trên **Termux (Android)**, thay thế phần đọc đề / giải mã đáp án
của userscript Violentmonkey `core_vip_va_thuong_v3_2_secu_v3.js` trên website **olm.vn**.

> **Lưu ý sử dụng:** công cụ chỉ đọc và hiển thị câu hỏi + đáp án mà tài khoản của bạn
> đã được quyền truy cập, nhằm phục vụ **ôn tập, đối chiếu lại sau khi tự làm bài**.
> Không kèm và không khuyến khích chức năng tự động nộp bài / giả lập điểm cho bài
> **kiểm tra, thi cử chính thức** (xem mục *Không bao gồm* bên dưới) — việc này vi phạm
> quy chế của nhà trường và dễ bị OLM khóa tài khoản.

---

## 1. Chức năng

| Chức năng userscript (trình duyệt) | Module Python trong tool |
|---|---|
| Hook `XMLHttpRequest` / `fetch` bắt response API câu hỏi | `olm/hook.py` (nạp file HAR, JSON dump, dán response) |
| `decryptOLM()` giải mã nội dung base64-XOR | `olm/crypto.py` → `decrypt_olm()` |
| `extractAnswers()` (`.correctAnswer`, `data-accept`, `<li>\|\|</li>`) | `olm/answers.py` → `extract_answers()` |
| `findCorrectInfo()` (cây JSON: trắc nghiệm, điền từ, nối cột, đúng/sai) | `olm/answers.py` → `find_correct_info()` |
| `handleResponse()` phân tích JSON `questions` | `olm/hook.py` → `handle_response()` |
| Đọc cookie `user` / phiên trình duyệt | `olm/client.py` (`login_password`, `import_cookie_string`) |
| `renderQuestionsInPanel()` hiển thị đáp án | `main.py` mục 6 + `olm/exporter.py` (TXT/JSON/HTML) |
| Lấy `id_cate`, `i_c`, id nhóm từ URL bài tập | `olm/client.py` → `parse_ids()` |

### Không bao gồm (cố ý loại bỏ)

- Nút **“CHUẨN BỊ 10 ĐIỂM”** / `tiepFirePayload()`: gửi log giả lập tới
  `/course/teacher-static` để được điểm tuyệt đối trên bài kiểm tra. Đây là hành vi
  gian lận thi cử, **không được port** vào tool này.
- Hệ thống license key / kiểm tra khóa từ máy chủ keyvault của script gốc (chỉ là
  cơ chế bản quyền của script, không liên quan đến dữ liệu OLM).

---

## 2. Cài đặt trên Termux

Yêu cầu: Termux (cài từ F-Droid/Google Play), Python 3.9+.

```bash
# 1. Cài gói cơ bản
pkg update -y
pkg install -y python git

# 2. Copy thư mục olm_termux_tool vào điện thoại, vào thư mục đó
cd olm_termux_tool

# 3. Cài thư viện (chỉ cần requests)
pip install -r requirements.txt
# hoặc chạy luôn: bash setup_termux.sh

# 4. Chạy
python main.py
```

Kiểm thử nhanh các module lõi (không cần mạng):

```bash
python self_test.py
```

---

## 3. Cấu trúc thư mục

```
olm_termux_tool/
├── main.py                # Menu CLI chính (tiếng Việt)
├── self_test.py           # Kiểm thử module giải mã / trích đáp án
├── requirements.txt
├── setup_termux.sh        # Script cài nhanh trên Termux
├── README.md
└── olm/
    ├── __init__.py
    ├── config.py          # Khóa XOR, danh sách endpoint, từ khóa API
    ├── crypto.py          # Giải mã base64-XOR (port decryptOLM)
    ├── answers.py         # Trích đáp án từ HTML + cây JSON
    ├── models.py          # Cấu trúc Question
    ├── client.py          # Phiên requests: đăng nhập, cookie, dò đề theo link
    ├── hook.py            # Hook response: HAR / mitm dump / dán JSON
    ├── exporter.py        # Xuất TXT / JSON / HTML
    └── ui.py              # Giao diện dòng lệnh ANSI
```

Dữ liệu phiên lưu tại: `~/.olm_tool/` (cookie). File xuất ra: `./exports/`.

---

## 4. Hướng dẫn sử dụng từng mục menu

### Mục 1 — Đăng nhập bằng tài khoản + mật khẩu

Nhập tên đăng nhập/email và mật khẩu. Tool tự thử lần lượt các endpoint đăng nhập
(`account.olm.vn/login`, `olm.vn/dang-nhap`, …) kèm CSRF token.

> olm.vn đặt **Cloudflare**; request từ Termux có thể bị chặn `403 Just a moment…`.
> Nếu mục 1 báo thất bại, hãy dùng **mục 2 (cookie)** — cách này ổn định nhất.

### Mục 2 — Đăng nhập bằng cookie (khuyến nghị)

1. Trên trình duyệt đã đăng nhập olm.vn (Chrome Android bật “Trang web phiên bản
   máy tính”, hoặc Kiwi Browser / Firefox), mở **Công cụ nhà phát triển**
   (menu ⋮ → Developer tools, hoặc kết nối Chrome DevTools qua máy tính).
2. Tab **Network**, chọn bất kỳ request nào tới `olm.vn`, copy toàn bộ giá trị
   header `Cookie:` dạng `name1=value1; name2=value2; …`.
   (Nếu dùng Application → Cookies → `https://olm.vn`, ghép các dòng `name=value`
   cách nhau bởi `; ` cũng được.)
3. Quay lại tool, chọn **mục 2**, dán chuỗi cookie rồi Enter.
4. Cookie được lưu vào `~/.olm_tool/cookies.json`, lần sau tự khôi phục.

### Mục 3 — Lấy đề + đáp án từ link bài tập

Dán link bài tập OLM (dạng `https://olm.vn/...`). Tool rút `id_cate` / `i_c`,
thử các endpoint `get-question-of-ids`, `get-question`, `get-test` và giải mã luôn.
Nếu Cloudflare chặn (403), chuyển sang mục 4.

### Mục 4 — Hook API (thay cho hook XHR/fetch của userscript)

Đây là chế độ chính khi request trực tiếp bị chặn. Chọn 1 trong 4 nguồn:

1. **File HAR**: trên trình duyệt mở trang đề → F12 → **Network** → tải lại trang
   (Ctrl+R) → chuột phải vào danh sách request → **Save all as HAR with content**
   → copy file vào điện thoại → chọn mục 4.1, nhập đường dẫn.
2. **JSON dump từ mitmproxy**: chạy `mitmdump` trên Termux/máy tính, xuất flow JSON,
   rồi nạp bằng mục 4.2.
3. **File JSON thô**: mở request `get-question…` trong tab Network → copy nội dung
   tab **Response** lưu thành file `.json` → nạp mục 4.3.
4. **Dán trực tiếp**: chọn mục 4.4, dán JSON response vào, gõ `END` ở dòng trống.

Tool lọc response theo từ khóa API: `get-question-of-ids`, `get-question?belongs=1`,
`get-question`, `get-test` (giống `API_KEYWORDS` trong script gốc), rồi giải mã và
trích đáp án. Response thô cũng được cache tại `~/.olm_tool/raw_cache/`.

### Mục 5 — Giải mã chuỗi nội dung thủ công

Dán bất kỳ chuỗi `content` / `json_content` nào (base64-XOR) để xem HTML/JSON gốc;
tool tự trích đáp án nếu nhận ra cấu trúc.

### Mục 6 — Xem câu hỏi + đáp án đã nạp

In ra console dạng `Câu n → đáp án`.

### Mục 7 — Xuất file

`exports/dap_an_<timestamp>.txt | .json | .html` (HTML mở được bằng trình duyệt,
đáp án tô màu xanh).

### Mục 8 — Quản lý phiên

Xem người dùng đang đăng nhập, lưu thủ công cookie, hoặc xóa cookie (đăng xuất).

---

## 5. Cơ chế giải mã (thuật toán từ menu_user.js của OLM)

```
content (base64)
  → base64 decode                 (atob)
  → XOR từng byte với khóa lặp     ("1047823200")
  → decode UTF-8                  → HTML/JSON câu hỏi
```

Khóa khai báo tại `olm/config.py` → `SECRET_KEY`. Nếu sau này OLM đổi khóa, thêm
khóa mới vào `EXTRA_KEYS`; tool sẽ thử lần lượt.

Đáp án được trích theo thứ tự (giống script gốc):

1. Trắc nghiệm: phần tử `.correctAnswer`.
2. Điền từ: thuộc tính `data-accept` của `<input>`.
3. Nối chéo: dòng `<li>` có chứa dấu `||`.
4. Cây JSON `json_content`: `type 1` trắc nghiệm, `type 4` điền từ,
   `type 6` nối cột, `type 13` đúng/sai.

---

## 6. Khắc phục sự cố

| Hiện tượng | Nguyên nhân | Cách xử lý |
|---|---|---|
| Đăng nhập mục 1 báo 403/Cloudflare | Request không qua được thử nghiệm Cloudflare | Dùng mục 2 (cookie trình duyệt) |
| Mục 3 không lấy được đề | Route API khác/đổi, hoặc bị chặn | Dùng mục 4 (HAR / dán response) |
| “Không tự động trích xuất được đáp án” | Câu hỏi dạng tự luận / ảnh / ghép âm | Xem nội dung giải mã ở mục 5; xuất HTML để tự đối chiếu |
| Giải mã ra ký tự rác | Sai khóa XOR | Thêm khóa vào `EXTRA_KEYS` trong `config.py` |
| Chưa cài `requests` | Thiếu thư viện | `pip install requests` |

Endpoint dò thử ở mục 3 nằm trong `config.py` (`QUESTION_ENDPOINTS_GET`);
nếu bạn biết route chính xác từ DevTools, thêm vào danh sách để tool gọi thẳng.

---

## 7. Phạm vi trách nhiệm

- Tool chỉ gửi request đọc dữ liệu cho chính phiên tài khoản của bạn.
- Không thực hiện: gửi bài làm, chấm điểm giả, sửa điểm, vượt rào kiểm tra/điều kiện
  làm bài. Vui lòng dùng cho mục đích học tập trung thực và tuân thủ quy định của
  lớp học, nhà trường trên OLM.
