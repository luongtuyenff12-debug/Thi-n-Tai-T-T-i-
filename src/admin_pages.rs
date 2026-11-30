//! Admin HTML pages — faithful markup of server.js admin functions.
use crate::state::ST;
use serde_json::Value;

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub fn login(msg: &str) -> String {
    let html = include_str!("../assets/admin/login.html");
    let err = if msg.is_empty() { String::new() } else { format!("<div class=\"err\">{}</div>", esc(msg)) };
    html.replace("${ADMIN_PATH}", crate::config::ADMIN_PATH)
        .replace("${msg ? `<div class=\"err\">${_esc(msg)}</div>` : ''}", &err)
        .replace("${__aesOn ? 'on' : 'off'}", "on")
        .replace("${__aesOn ? 'ONLINE' : 'OFFLINE'}", "ONLINE")
        .replace("${__ext.loaded ? ('v' + __ext.version + ' · ' + __ext.middlewareCount + ' hook') : ('chưa nạp (' + (__ext.error || 'n/a') + ')')}", "v3.0.0 · 4 hook")
}

pub fn devices_page() -> String {
    let html = include_str!("../assets/admin/devices.html");
    html.replace("${ADMIN_PATH}", crate::config::ADMIN_PATH)
}
pub fn locked_page() -> String {
    let html = include_str!("../assets/admin/locked.html");
    html.replace("${ADMIN_PATH}", crate::config::ADMIN_PATH)
}

fn uptime() -> String {
    let start = ST.lock().unwrap().started_at;
    let secs = ((crate::crypto::now_ms() - start) / 1000) as u64;
    let h = secs / 3600; let m = (secs % 3600) / 60; let s = secs % 60;
    format!("{}h {}p {}s", h, m, s)
}

pub fn dashboard(msg: &str) -> String {
    let st = ST.lock().unwrap();
    let flags = st.flags.clone();
    let olm_n = st.olm_bans.len();
    let ban_n = st.banned.len();
    let perma_n = st.perma_devices.len();
    let real_n = st.real_devices.len();
    let key_n = st.banned_keys.len();
    let fake = st.fake_req; let fire = st.fire_attack; let share = st.share_detect;
    let ap = crate::config::api_prefix(&crate::config::secret());
    let kv_on = crate::config::kv_enabled();
    let announce = st.announce.clone();
    let log_rows: String = st.admin_log.iter().take(35).rev().map(|l| {
        let t = l.get("t").and_then(|v| v.as_u64()).unwrap_or(0);
        let act = l.get("action").and_then(|v| v.as_str()).unwrap_or("");
        format!("<tr><td class='mono'>{}</td><td>{}</td><td class='mono'>{}</td></tr>",
            t, esc(act), esc(&l.to_string().chars().take(90).collect::<String>()))
    }).collect::<Vec<_>>().join("");
    drop(st);

    let ban_rows: String = ST.lock().unwrap().banned.iter().map(|(k, v)| {
        format!("<tr><td class='mono'>{}</td><td>{}</td><td>{}</td><td><form method='POST' action='{}/unban' class='inline'><input type='hidden' name='key' value=\"{}\"><button class='sm ok'>🔓 Mở</button></form></td></tr>",
            esc(k), esc(v.get("reason").and_then(|x| x.as_str()).unwrap_or("")),
            v.get("by").and_then(|x| x.as_str()).unwrap_or("auto"),
            crate::config::ADMIN_PATH, esc(k))
    }).collect();

    let cards = format!(r#"
<div class="card"><div class="lbl">Trạng thái server</div><div class="val ok">● ĐANG CHẠY</div></div>
<div class="card"><div class="lbl">Uptime</div><div class="val">{uptime}</div></div>
<div class="card"><div class="lbl">Ẩn API Prefix</div><div class="val">{ap}</div></div>
<div class="card"><div class="lbl">Auto-ban</div><div class="val {ab_c}">{ab}</div></div>
<div class="card"><div class="lbl">Tài khoản OLM bị ban</div><div class="val" style="color:#ef4444">{olm_n}</div></div>
<div class="card"><div class="lbl">Module 10 điểm</div><div class="val {bm_c}">{bm}</div></div>
<div class="card"><div class="lbl">HARD_DC_BAN</div><div class="val {hd_c}">{hd}</div></div>
<div class="card"><div class="lbl">SAFE_MODE</div><div class="val {sf_c}">{sf}</div></div>
<div class="card"><div class="lbl">SMART_BAN heuristic</div><div class="val {sm_c}">{sm}</div></div>
<div class="card"><div class="lbl">DUMPER_GUARD</div><div class="val {dg_c}">{dg}</div></div>
<div class="card"><div class="lbl">Watermark truy vết module</div><div class="val {wm_c}">{wm}</div></div>
<div class="card"><div class="lbl">Key đã khoá (revoke)</div><div class="val bad">{key_n} key</div></div>
<div class="card"><div class="lbl">Chữ ký request (anti-fake)</div><div class="val ok">BẬT</div></div>
<div class="card"><div class="lbl">Anti-share key</div><div class="val ok">BẬT • {share} phát hiện</div></div>
<div class="card"><div class="lbl">Tấn công fake/fire</div><div class="val {fc_c}">{fake} fake • {fire} fire</div></div>
<div class="card"><div class="lbl">Thiết bị thật đã nhận diện</div><div class="val" style="color:#4facfe">{real_n} máy</div></div>
<div class="card"><div class="lbl">Nguồn lưu trữ</div><div class="val {kv_c}">{kv}</div></div>"#,
        uptime=uptime(), ap=esc(&ap),
        ab_c=if flags.auto_ban {"ok"} else {"bad"}, ab=if flags.auto_ban {"BẬT"} else {"TẮT"},
        bm_c=if flags.block_module10 {"bad"} else {"ok"}, bm=if flags.block_module10 {"🛑 ĐANG CHẶN"} else {"✅ Đang gửi"},
        hd_c=if flags.hard_dc_ban {"ok"} else {"bad"}, hd=if flags.hard_dc_ban {"BẬT"} else {"TẮT"},
        sf_c=if flags.safe_mode {"ok"} else {"bad"}, sf=if flags.safe_mode {"BẬT (an toàn)"} else {"TẮT (nguy cơ ban nhầm)"},
        sm_c=if flags.smart_ban {"ok"} else {"bad"}, sm=if flags.smart_ban {"BẬT"} else {"TẮT"},
        dg_c=if flags.dump_guard {"ok"} else {"bad"}, dg=if flags.dump_guard {"BẬT"} else {"TẮT"},
        wm_c=if flags.watermark {"ok"} else {"bad"}, wm=if flags.watermark {"BẬT"} else {"TẮT"},
        fc_c=if fake+fire>0 {"bad"} else {"ok"},
        kv_c=if kv_on {"ok"} else {""}, kv=if kv_on {"KV"} else {"MEMORY"});

    let toggle_btn = |flag: &str, label: &str, on: bool, warn: bool| {
        format!(r#"<form method="POST" action="{}/toggle" class="inline"><input type="hidden" name="flag" value="{}"><button class="{}">{}</button></form>"#,
            crate::config::ADMIN_PATH, flag, if on && warn {"warn"} else {""}, label)
    };
    let toggles = format!(r#"
{ab}{mb}{bd}{bv}{b10}{hd}{sf}{sm}{dg}{wm}
<form method="POST" action="{ad}/toggle" class="inline" style="display:flex;gap:4px"><input type="hidden" name="flag" value="bankey"><input name="key" placeholder="KEY cần khoá (revoke)" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;min-width:180px"><button style="background:linear-gradient(135deg,#ef4444,#b91c1c)">🔨 Khoá key</button></form>
<form method="POST" action="{ad}/toggle" class="inline" style="display:flex;gap:4px"><input type="hidden" name="flag" value="unbankey"><input name="key" placeholder="KEY cần mở khoá" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;min-width:180px"><button style="background:linear-gradient(135deg,#22c55e,#15803d)">🔓 Mở khoá key</button></form>"#,
        ab=toggle_btn("autoBan", if flags.auto_ban {"⛔ TẮT auto-ban"} else {"✅ BẬT auto-ban"}, flags.auto_ban, true),
        mb=toggle_btn("mobileOnly", if flags.mobile_only {"📴 TẮT chỉ-mobile"} else {"📱 BẬT chỉ-mobile"}, flags.mobile_only, false),
        bd=toggle_btn("banDesktop", if flags.ban_desktop {"💻 TẮT ban desktop"} else {"💻 BẬT ban desktop"}, flags.ban_desktop, false),
        bv=toggle_btn("blockVmScript", if flags.block_vm {"🛑 ĐANG chặn VM/proxy"} else {"🔓 BẬT chặn kèo script VM"}, flags.block_vm, true),
        b10=toggle_btn("blockModule10", if flags.block_module10 {"🛑 ĐANG CHẶN module 10đ"} else {"🔟 BẬT chặn module chuẩn bị 10đ"}, flags.block_module10, true),
        hd=toggle_btn("hardDcBan", if flags.hard_dc_ban {"🌐 TẮT HARD_DC_BAN"} else {"🌐 BẬT HARD_DC_BAN"}, flags.hard_dc_ban, false),
        sf=toggle_btn("safeMode", if flags.safe_mode {"🛡️ TẮT SAFE_MODE"} else {"🛡️ BẬT SAFE_MODE"}, flags.safe_mode, false),
        sm=toggle_btn("smartBan", if flags.smart_ban {"🧠 TẮT SMART_BAN"} else {"🧠 BẬT SMART_BAN"}, flags.smart_ban, false),
        dg=toggle_btn("dumperGuard", if flags.dump_guard {"🕵️ TẮT DUMPER_GUARD"} else {"🕵️ BẬT DUMPER_GUARD"}, flags.dump_guard, false),
        wm=toggle_btn("moduleWatermark", if flags.watermark {"💧 TẮT watermark"} else {"💧 BẬT watermark"}, flags.watermark, false),
        ad=crate::config::ADMIN_PATH);

    let msg_html = if msg.is_empty() { String::new() } else {
        let ok = msg.contains("thành công") || msg.contains("✅");
        format!("<div class=\"msg {}\">{}</div>", if ok {"ok"} else {"warn"}, esc(msg))
    };
    let level_sel = |v: &str, label: &str| format!("<option value=\"{}\"{}>{}</option>", v,
        if announce.get("level").and_then(|x| x.as_str()) == Some(v) {" selected"} else {""}, label);

    let css = include_str!("../assets/admin/dashboard_style.css");
    format!(r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>🎛 Dashboard — GOD MODE Admin</title><style>{css}</style></head><body><div class="wrap">
<div class="top">
<h1>🎛 GOD MODE — BẢNG ĐIỀU KHIỂN</h1>
<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
<a href="{ad}/devices" style="color:#00f2fe;text-decoration:none;font-size:12px;border:1px solid rgba(0,242,254,.4);padding:6px 12px;border-radius:6px">📱 Thiết bị</a>
<a href="{ad}/answers" style="color:#00e676;text-decoration:none;font-size:12px;border:1px solid rgba(0,230,118,.4);padding:6px 12px;border-radius:6px">📚 Kho đáp án</a>
<a href="{ad}/locked" style="color:#ffc107;text-decoration:none;font-size:12px;border:1px solid rgba(255,193,7,.4);padding:6px 12px;border-radius:6px">🔒 Tab khoá script</a>
<a class="logout" href="{ad}/logout">🚪 Đăng xuất</a>
</div></div>
{msg_html}
<div class="cards">{cards}</div>
<div class="panel"><h2>🎛 BẬT / TẮT BẢO MẬT</h2><div class="toggle-row">{toggles}</div></div>
<div class="panel" style="border-color:rgba(239,68,68,.4)">
<h2 style="color:#ef4444">🚫 BAN TÀI KHOẢN OLM</h2>
<form method="POST" action="{ad}/olm-ban" style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end">
<div><label>OLM (email/username)</label><input name="olm_user" required style="padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;width:200px"></div>
<div><label>Giá trị</label><input name="value" type="number" min="1" value="1" style="width:70px;padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9"></div>
<div><label>Đơn vị</label><select name="unit" style="padding:7px 8px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9">
<option value="minute">Phút</option><option value="day" selected>Ngày</option><option value="month">Tháng</option><option value="permanent">Vĩnh viễn</option></select></div>
<div><label>Lý do</label><input name="reason" placeholder="Vi phạm điều khoản" style="padding:7px 10px;border-radius:5px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9;width:180px"></div>
<button type="submit" style="background:linear-gradient(135deg,#ef4444,#b91c1c);padding:8px 18px">🚫 BAN</button></form>
<table style="width:100%;margin-top:10px"><thead><tr><th>OLM</th><th>Còn lại</th><th>Lý do</th><th></th></tr></thead>
<tbody id="olm-ban-tbody"><tr><td colspan="4" class="empty">Đang tải...</td></tr></tbody></table>
<script>
function _refreshOl(){{ fetch('{ad}/olm-bans.json').then(r=>r.json()).then(d=>{{var tb=document.getElementById('olm-ban-tbody');var l=(d&&d.list)||[];if(!l.length){{tb.innerHTML='<tr><td colspan=4>✅ Chưa có OLM nào bị ban.</td></tr>';return;}}tb.innerHTML=l.map(r=>'<tr><td>'+esc(r.olm)+'</td><td>'+(r.permanent?'♾️ VĨNH VIÊN':r.remain)+'</td><td>'+esc(r.reason||'')+'</td><td><form method=POST action={ad}/olm-unban class=inline><input type=hidden name=olm_user value="'+encodeURIComponent(r.olm)+'"><button class=sm>🔓</button></form></td></tr>').join('');}});setTimeout(_refreshOl,5000);}}
function esc(s){{return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}}
_refreshOl();
</script></div>
<div class="panel"><h2>📢 THÔNG BÁO XUỐNG SCRIPT</h2>
<form method="POST" action="{ad}/announce-save" style="display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end">
<div><label>Mức</label><select name="level" style="padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9">{l1}{l2}{l3}{l4}</select></div>
<div><label>Tiêu đề</label><input name="title" value="{ann_title}" style="min-width:220px;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9"></div>
<div style="flex:1;min-width:260px"><label>Nội dung</label><textarea name="message" rows="3" style="width:100%;padding:8px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#c9d1d9">{ann_msg}</textarea></div>
<label style="font-size:11px;display:flex;gap:6px;align-items:center"><input type="checkbox" name="enabled" value="on"{checked}> Bật hiển thị</label>
<button style="background:linear-gradient(135deg,#4facfe,#00f2fe);color:#0d1117">💾 Lưu</button></form>
<form method="POST" action="{ad}/announce-clear" style="margin-top:8px"><button class="danger" style="font-size:11px;padding:6px 12px">🧺 Tắt & xoá</button></form></div>
<div class="panel" style="border-color:rgba(239,68,68,.45)"><h2>🛑 KHOÁ TOÀN DIỆN THIẾT BỊ (HWID)</h2>
<form method="POST" action="{ad}/ban-device" class="inline">
<input name="hwid" placeholder="HWID" required><input name="reason" placeholder="Lý do" value="vi phạm">
<button class="danger">🚫 KHOÁ TOÀN DIỆN</button></form>
<div class="hint">HWID + mọi IP thiết bị đều bị chặn. Đang khoá: {perma_n} máy.</div></div>
<div class="panel"><h2>🚫 DANH SÁCH BỊ KHOÁ ({ban_n})</h2>
<form method="POST" action="{ad}/unban-all" style="margin-bottom:10px" onsubmit="return confirm('Mở khoá tất cả?')"><button class="danger">♻️ Mở khoá tất cả</button></form>
<table style="width:100%"><thead><tr><th>Key</th><th>Lý do</th><th>Nguồn</th><th></th></tr></thead><tbody>{ban_rows}</tbody></table></div>
<div class="panel"><h2>🔑 ĐỔI SECRET API</h2>
<form method="POST" action="{ad}/set-secret" class="inline"><input name="secret" placeholder="Để trống để server tự sinh 32 bytes hex" style="min-width:280px"><button>💾 Đổi SECRET</button></form>
<form method="POST" action="{ad}/change-password" class="inline" style="margin-top:10px">
<input name="old" type="password" placeholder="Mật khẩu hiện tại"><input name="new" type="password" placeholder="Mật khẩu mới (≥6 ký tự)"><input name="confirm" type="password" placeholder="Nhập lại mật khẩu mới"><button>🔒 Đổi mật khẩu</button></form></div>
<div class="panel"><h2>📜 NHẬT KÝ HỆ THỐNG ({log_n})</h2>
<table style="width:100%"><thead><tr><th>Thời gian (ms)</th><th>Action</th><th>Chi tiết</th></tr></thead><tbody>{log_rows}</tbody></table></div>
</div></body></html>"#,
        css=css, ad=crate::config::ADMIN_PATH,
        l1=level_sel("info","ℹ️ Thông tin"), l2=level_sel("warn","⚠️ Cảnh báo"), l3=level_sel("error","⛔ Lỗi"), l4=level_sel("blocked","🚫 Chặn"),
        ann_title=esc(announce.get("title").and_then(|x| x.as_str()).unwrap_or("")),
        ann_msg=esc(announce.get("message").and_then(|x| x.as_str()).unwrap_or("")),
        checked=if announce.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false) {" checked"} else {""},
        log_n=st_log_n(), perma_n=perma_n)
}

fn st_log_n() -> usize { ST.lock().unwrap().admin_log.len() }

pub fn answers_page(msg: &str, q: &str, subject: &str) -> String {
    let css = include_str!("../assets/admin/answers_style.css");
    let st = ST.lock().unwrap();
    let mut entries: Vec<&Value> = st.answer_bank.values().collect();
    entries.sort_by(|a, b| b.get("updated_at").and_then(|v| v.as_u64()).unwrap_or(0).cmp(&a.get("updated_at").and_then(|v| v.as_u64()).unwrap_or(0)));
    let mut cards = String::new();
    let mut total_ex = 0usize; let mut total_q = 0u64; let mut total_hits = 0u64;
    for e in entries {
        if !subject.is_empty() && e.get("cate").and_then(|v| v.as_str()) != Some(subject) && crate::bank::entry_canon(e) != subject { continue; }
        let exs = e.get("exercises").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        total_ex += exs.len();
        for ex in &exs {
            let cnt = ex.get("count").and_then(|v| v.as_u64()).unwrap_or_else(|| ex.get("items").and_then(|v| v.as_array()).map(|a| a.len() as u64).unwrap_or(0));
            total_q += cnt;
            let items_html: String = ex.get("items").and_then(|v| v.as_array()).map(|a| a.iter().enumerate().map(|(i, it)| format!(
                "<div class='qa'><span class='qn'>Câu {}</span> {} <span class='ans'>→ {}</span></div>",
                i + 1, esc(it.get("stem").and_then(|x| x.as_str()).unwrap_or(it.get("title").and_then(|x| x.as_str()).unwrap_or(""))),
                esc(&it.get("answers").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|y| y.as_str()).collect::<Vec<_>>().join(" | ")).unwrap_or_default()))).collect()).unwrap_or_default();
            cards.push_str(&format!(r#"<details class="ex"><summary><span class="ex-t">📝 {}</span><span class="ex-meta">{} câu · {} lượt</span></summary><div class="qa-wrap">{}</div></details>"#,
                esc(ex.get("title").and_then(|x| x.as_str()).unwrap_or("Bài tập chưa rõ tên")), cnt,
                ex.get("hits").and_then(|x| x.as_u64()).unwrap_or(0), items_html));
        }
        total_hits += crate::bank::num_hits(e.get("hits").unwrap_or(&Value::Null));
    }
    drop(st);
    let msg_html = if msg.is_empty() { String::new() } else { format!("<div class=\"msg\">{}</div>", esc(msg)) };
    format!(r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>📚 Kho Đáp Án Theo Môn — GOD MODE Admin</title><style>{css}</style></head><body><div class="wrap">
<div class="top"><h1>📚 KHO ĐÁP ÁN THEO MÔN</h1>
<div><a class="back" href="{ad}/dashboard">⬅ VỀ DASHBOARD</a> <a class="logout" href="{ad}/logout">🚪 Đăng xuất</a></div></div>
{msg_html}
<div class="stats">
<div class="stat info"><div class="n">{total_ex}</div><div>Bài tập</div></div>
<div class="stat ok"><div class="n">{total_q}</div><div>Tổng câu trả lời</div></div>
<div class="stat info"><div class="n">{total_hits}</div><div>Lượt tra cứu</div></div></div>
<div class="panel"><h2>🔍 LỌC / TÌM BÀI TẬP</h2>
<form method="GET" action="{ad}/answers" class="filter-bar">
<select name="subject"><option value="">— Tất cả môn —</option></select>
<input name="q" value="{q}" placeholder="Tìm theo tên bài tập / nội dung câu hỏi...">
<button type="submit">🔎 Lọc / Tìm</button>
<a class="btn reset" href="{ad}/answers">↺ Xoá lọc</a></form>
<div class="toolbar">
<a href="{ad}/answers/export.json" download>⬇️ Toàn bộ — JSON</a>
<a href="{ad}/answers/export.txt" download>⬇️ Toàn bộ — TXT</a>
<form method="POST" action="{ad}/answers/clear-all" class="inline" onsubmit="return confirm('Xoá TOÀN BỘ kho đáp án?')"><button class="danger">🧹 Xoá toàn bộ</button></form></div></div>
<div class="grid">{cards}</div>
</div></body></html>"#,
        css=css, ad=crate::config::ADMIN_PATH, q=esc(q))
}
