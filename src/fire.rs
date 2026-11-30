//! Device validation, OLM HTML extraction, fire payload builders (mirrors server.js 2600–3510).
use crate::shield;
use crate::state::ST;
use regex::Regex;
use serde_json::{json, Value};

pub fn validate_device(fp: &Value, device: &str, ua: &str) -> Value {
    let st = ST.lock().unwrap();
    if device.is_empty() || device.chars().count() > 80 {
        return json!({"ok": false, "reason": "invalid_device", "message": "Thiếu tên thiết bị hợp lệ."});
    }
    let fp_obj = match fp.as_object() { Some(o) => o, None => return json!({"ok": false, "reason": "invalid_fingerprint", "message": "Thiếu vân tay thiết bị."}) };
    if fp_obj.is_empty() { return json!({"ok": false, "reason": "invalid_fingerprint", "message": "Vân tay rỗng."}); }
    // UA gate
    if st.flags.block_vm {
        if shield::is_bad_ua(ua) {
            return json!({"ok": false, "reason": "tool_ua", "message": "Trình duyệt công cụ/bị chặn."});
        }
        let prof = shield::ua_profile(ua);
        if prof.get("block").and_then(|v| v.as_str()).is_some() {
            return json!({"ok": false, "reason": prof.get("reason").and_then(|v| v.as_str()).unwrap_or("blocked"), "message": "Thiết bị/môi trường không được phép."});
        }
    }
    if st.flags.mobile_only && !shield::real_mobile(ua, "", "") {
        return json!({"ok": false, "reason": "desktop_blocked", "message": "Chỉ chấp nhận thiết bị Android/iOS thật."});
    }
    drop(st);
    let fph = crate::crypto::fp_hash(fp, &crate::config::secret());
    json!({"ok": true, "fpHash": fph, "deviceName": device, "os": fp_obj.get("os").cloned().unwrap_or(Value::Null),
            "model": fp_obj.get("model").cloned().unwrap_or(Value::Null), "message": "Thiết bị & mạng hợp lệ."})
}

// ---------------- HTML extraction (cheerio replacement) ----------------
pub fn extract_answers(html: &str) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let re_correct = Regex::new(r#"class="[^"]*correctAnswer[^"]*"[^>]*>([^<]{1,400})<"#).unwrap();
    for m in re_correct.captures_iter(html) {
        let ans = m[1].trim().trim_matches('"').trim().to_string();
        if !ans.is_empty() { out.push(json!({"stem": "", "answers": vec![ans]})); }
    }
    let re_input = Regex::new(r#"data-accept=["']([^"']+)["']"#).unwrap();
    for m in re_input.captures_iter(html) {
        out.push(json!({"stem": "", "answers": vec![m[1].trim().to_string()]}));
    }
    let re_li = Regex::new(r"<li[^>]*>(.*?)</li>").unwrap();
    for m in re_li.captures_iter(html) {
        let text: String = m[1].chars().filter(|c| !c.is_whitespace() || c.is_whitespace()).collect::<String>();
        let text = html_unescape(&text);
        if text.contains("||") {
            let answers: Vec<String> = text.split('|').map(|s| s.trim().trim_matches('|').to_string()).filter(|s| !s.is_empty()).collect();
            if !answers.is_empty() { out.push(json!({"stem": extract_stem(&m[1]), "answers": answers})); }
        }
    }
    out
}

fn extract_stem(fragment: &str) -> String {
    let clean: String = regex::Regex::new(r"<[^>]+>").unwrap().replace_all(fragment, " ").to_string();
    let clean = html_unescape(&clean);
    clean.split("||").next().unwrap_or("").trim().chars().take(600).collect()
}
fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'")
}

pub fn ansfile_items(payload: &Value) -> Vec<Value> {
    let mut items = Vec::new();
    if let Some(qs) = payload.get("questions").and_then(|v| v.as_array()) {
        for (i, q) in qs.iter().enumerate() {
            let answers: Vec<String> = q.get("answers").and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            items.push(json!({"index": i + 1, "stem": q.get("stem").cloned().unwrap_or(Value::Null), "answers": answers}));
        }
    }
    items
}

// ---------------- findCorrectInfo (server.js 3182–3266) ----------------
fn traverse_correct(n: &Value, depth: u32, out: &mut Vec<Value>) {
    if !n.is_object() || depth > 30 { return; }
    let sub_id = n.get("id").or_else(|| n.get("_id"))
        .or_else(|| n.get("props").and_then(|p| p.get("id"))).cloned().unwrap_or(Value::Null);
    let skill = n.get("id_skill").cloned().unwrap_or(Value::Null);
    let content_str = n.get("content").and_then(|v| v.as_str());
    let fillme = n.get("type").and_then(|v| v.as_str()) == Some("fillme-input") && n.get("content").is_some();
    if fillme || content_str.map(|c| c.contains("data-accept=")).unwrap_or(false) {
        if let Some(c) = content_str {
            if c.contains("data-accept=") {
                let re = Regex::new(r#"data-accept="([^"]+)""#).unwrap();
                for m in re.captures_iter(c) {
                    out.push(json!({"type": 4, "ans": [m[1].to_string()], "count": 1, "skill": skill, "subId": sub_id, "isText": true}));
                }
            } else {
                out.push(json!({"type": 4, "ans": [c.to_string()], "count": 1, "skill": skill, "subId": sub_id, "isText": true}));
            }
        }
        return;
    }
    let is_olm_list = n.get("type").and_then(|v| v.as_str()) == Some("olm-list");
    if let Some(options) = n.get("children").and_then(|v| v.as_array()) {
        if is_olm_list || !options.is_empty() {
            let name = n.get("name").and_then(|v| v.as_str());
            let list_type = n.get("listType").and_then(|v| v.as_str());
            if name == Some("true-false") || list_type == Some("true-false") {
                let ans: Vec<String> = options.iter().map(|o| {
                    let c = o.get("correct");
                    if c.and_then(|v| v.as_bool()).unwrap_or(false) || c.and_then(|v| v.as_str()) == Some("true")
                        || c.and_then(|v| v.as_u64()) == Some(1) { "1".to_string() } else { "0".to_string() }
                }).collect();
                out.push(json!({"type": 13, "ans": ans, "count": options.len(), "skill": skill, "subId": sub_id}));
                return;
            }
            if name == Some("link-list") || list_type == Some("matching") {
                let ans: Vec<String> = (0..options.len()).map(|i| format!("{}", i)).collect();
                out.push(json!({"type": 6, "ans": ans, "count": options.len(), "skill": skill, "subId": sub_id}));
                return;
            }
            if options.iter().any(|c| c.get("correct").is_some()) {
                let ti = options.iter().position(|o| {
                    let c = o.get("correct");
                    c.and_then(|v| v.as_bool()).unwrap_or(false) || c.and_then(|v| v.as_str()) == Some("true")
                        || c.and_then(|v| v.as_u64()) == Some(1)
                }).unwrap_or(0);
                out.push(json!({"type": 1, "ans": [format!("{}", ti)], "count": options.len(), "skill": skill, "subId": sub_id}));
                return;
            }
        }
    }
    for key in ["children", "questions", "items", "list"] {
        if let Some(arr) = n.get(key).and_then(|v| v.as_array()) {
            for c in arr { traverse_correct(c, depth + 1, out); }
        }
    }
    if let Some(root) = n.get("root") { traverse_correct(root, depth + 1, out); }
}

pub fn find_correct_info(node: &Value) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let content_str = node.get("json_content").or_else(|| node.get("content")).and_then(|v| v.as_str());
    if let Some(c) = content_str {
        let trimmed = c.trim();
        let decoded = if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
            crate::crypto::decrypt_olm(c).unwrap_or_default()
        } else { c.to_string() };
        if let Ok(j) = serde_json::from_str::<Value>(&decoded) {
            traverse_correct(&j, 0, &mut out);
        }
    }
    if out.is_empty() { traverse_correct(node, 0, &mut out); }
    if out.is_empty() {
        out.push(json!({"type": 1, "ans": ["0"], "count": 4, "skill": Value::Null, "subId": Value::Null}));
    }
    out
}

// ---------------- buildParams / _wrongAnsForFire (server.js 3167–3278) ----------------
fn build_params(sq: &Value) -> Value {
    let t = sq.get("type").and_then(|v| v.as_u64()).unwrap_or(1);
    let count = sq.get("count").and_then(|v| v.as_u64()).unwrap_or(4);
    if t == 6 {
        let n = count.max(15);
        let arr: Vec<u64> = (0..n).collect();
        json!({"js": "", "order_l": arr.clone(), "order_r": arr})
    } else {
        let arr: Vec<u64> = (0..count).collect();
        json!({"js": "", "order": arr})
    }
}

fn sq_ans(sq: &Value) -> Vec<String> {
    sq.get("ans").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

fn wrong_ans_for_fire(sq: &Value) -> Vec<String> {
    let t = sq.get("type").and_then(|v| v.as_u64()).unwrap_or(1);
    let ans = sq_ans(sq);
    match t {
        4 => vec![String::new()],
        13 => ans.iter().map(|a| if a == "1" { "0".to_string() } else { "1".to_string() }).collect(),
        6 => {
            let n = sq.get("count").and_then(|v| v.as_u64()).unwrap_or(ans.len() as u64).max(2);
            (0..ans.len()).map(|idx| format!("{}", (idx as u64 + 1) % n)).collect()
        }
        _ => {
            let c: i64 = ans.first().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
            let n2 = sq.get("count").and_then(|v| v.as_u64()).unwrap_or(4).max(2);
            vec![format!("{}", (c + 1) % n2 as i64)]
        }
    }
}

fn qid_str(q: &Value) -> String {
    q.get("id").or_else(|| q.get("_id")).map(|v| v.to_string()).unwrap_or_default()
}
fn qid_num(q: &Value) -> i64 {
    q.get("id").or_else(|| q.get("_id")).and_then(|v| v.as_i64()).unwrap_or(0)
}

// ---------------- buildFirePayload (server.js 3280–3510) ----------------
/// Trả về (params_str form-urlencoded, summary).
pub fn build_fire_payload(session: &Value, mode: &str, time_str: &str, grade: &str, target_score: f64) -> (String, Value) {
    use url::form_urlencoded;
    let raw = session.get("raw_questions").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let meta = session.get("meta").and_then(|v| v.as_object());
    let parts: Vec<&str> = time_str.split(|c| c == '.' || c == ':').collect();
    let mins: i64 = parts.first().and_then(|s| s.parse().ok()).unwrap_or(0);
    let secs_raw = parts.get(1).map(|s| (*s).to_string()).unwrap_or_else(|| "0".to_string());
    let secs_padded = if secs_raw.len() == 1 { format!("{}0", secs_raw) } else { secs_raw };
    let user_secs: i64 = secs_padded.chars().take(2).collect::<String>().parse().unwrap_or(0);
    let mut calc_seconds = mins * 60 + user_secs;
    if calc_seconds < 30 { calc_seconds = 120; }
    let total_packages = raw.len();
    let tgt_score = target_score.clamp(7.0, 10.0);
    let tgt_correct_count = ((total_packages as f64) * (tgt_score / 10.0)).round() as usize;
    let make_wrong_at = |i: usize| tgt_score < 10.0 && i >= tgt_correct_count;
    let is_exam = mode == "exam";
    let is_video = mode == "video";
    let now = (crate::crypto::now_ms() / 1000) as i64;
    let total_seconds = calc_seconds;
    let time_init = now - total_seconds;
    let mut params = form_urlencoded::Serializer::new(String::new());
    let mut fake_log: Vec<Value> = Vec::new();
    let mut max_tn_score = 0f64;
    let mut tn_score_calc = 0f64;
    let mut tl_max_calc = 0f64;
    let mut summary_items: Vec<Value> = Vec::new();

    for (i, q) in raw.iter().enumerate() {
        let subs = find_correct_info(q);
        let sub_count = subs.len();
        let q_type = q.get("q_type").and_then(|v| v.as_u64()).unwrap_or(0);
        let q_type2 = q.get("type").and_then(|v| v.as_u64()).unwrap_or(0);
        let is_tl = q_type == 18 || q_type2 == 18 || q_type == 11;
        let mut final_score = sub_count as f64;
        if let Some(s) = q.get("score").and_then(|v| v.as_f64()) { final_score = s; }
        else if let Some(p) = q.get("point").and_then(|v| v.as_f64()) { final_score = p; }
        let make_wrong = make_wrong_at(i);
        if !is_video {
            let qid = qid_str(q);
            params.append_pair("quiz_list[]", &qid);
            let essay = q_type == 18 || q_type2 == 18 || q_type == 11;
            let sc = if make_wrong && !essay { 0f64 } else { final_score };
            params.append_pair(&format!("score_list[{}]", qid), &format!("{}", sc));
        }
        let mut skill_ids: Vec<String> = Vec::new();
        for s in &subs {
            if let Some(sk) = s.get("skill").and_then(|v| v.as_str()) {
                if !skill_ids.contains(&sk.to_string()) { skill_ids.push(sk.to_string()); }
            }
        }
        if !is_video {
            for s in &skill_ids { params.append_pair("correct_skill[]", s); }
        }
        if is_video || is_exam {
            if is_tl && is_exam {
                tl_max_calc += final_score;
                fake_log.push(json!({
                    "answer": json!(["Học sinh đã làm phần tự luận trên máy."]),
                    "label": json!([""]),
                    "params": json!("{\"js\":\"\",\"order\":[0]}"),
                    "correct_skill": json!([]), "wrong_skill": json!([]),
                    "type": json!([18]), "result": json!([0]),
                    "idq": qid_num(q), "score": final_score, "chk": 0
                }));
            } else {
                max_tn_score += final_score;
                if !make_wrong { tn_score_calc += final_score; }
                let mut ans_list: Vec<String> = Vec::new();
                let mut type_list: Vec<u64> = Vec::new();
                let mut prs_list: Vec<String> = Vec::new();
                let mut res_arr: Vec<u8> = Vec::new();
                let mut mresult: Vec<Value> = Vec::new();
                let mut list_idq: Vec<String> = Vec::new();
                let mut lbl_list: Vec<String> = Vec::new();
                for (j, sq) in subs.iter().enumerate() {
                    let t = sq.get("type").and_then(|v| v.as_u64()).unwrap_or(1);
                    let ans = sq_ans(sq);
                    if make_wrong {
                        ans_list.push(serde_json::to_string(&wrong_ans_for_fire(sq)).unwrap_or_default());
                    } else if t == 4 || t == 13 || t == 6 {
                        ans_list.push(serde_json::to_string(&ans).unwrap_or_default());
                    } else {
                        ans_list.push(serde_json::to_string(ans.first().map(|s| s.as_str()).unwrap_or("0")).unwrap_or_default());
                    }
                    type_list.push(t);
                    prs_list.push(serde_json::to_string(&build_params(sq)).unwrap_or_default());
                    res_arr.push(if make_wrong { 0 } else { 1 });
                    mresult.push(json!([if make_wrong { 0 } else { 1 }]));
                    let sub_id = sq.get("subId").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    list_idq.push(if sub_id.len() > 5 { sub_id } else { format!("q{}", j) });
                    let mut lbl = String::new();
                    if !make_wrong && ans.len() == 1 && t != 4 && t != 13 {
                        if let Ok(n) = ans[0].parse::<usize>() {
                            lbl = ['A', 'B', 'C', 'D', 'E'].get(n).copied().unwrap_or(' ').to_string();
                        }
                    }
                    lbl_list.push(lbl);
                }
                let params_field = if sub_count == 1 {
                    prs_list.first().cloned().unwrap_or_default()
                } else {
                    serde_json::to_string(&json!({"js": "", "prs": prs_list, "order": (0..sub_count).map(|x| x as u64).collect::<Vec<u64>>()})).unwrap_or_default()
                };
                let mut item = json!({
                    "answer": serde_json::to_string(&ans_list).unwrap_or_default(),
                    "label": if sub_count == 1 { json!(lbl_list) } else { json!([]) },
                    "labels": json!(lbl_list),
                    "params": params_field,
                    "correct_skill": if make_wrong { json!([]) } else { json!(skill_ids) },
                    "wrong_skill": if make_wrong { json!(skill_ids) } else { json!([]) },
                    "type": json!(type_list),
                    "result": json!(res_arr),
                    "mresult": json!(mresult),
                    "idq": qid_num(q),
                    "score": if make_wrong { 0f64 } else { final_score }
                });
                if is_exam && !make_wrong { item["chk"] = json!(1); }
                if is_exam && sub_count > 1 { item["list_idq"] = json!(list_idq); }
                if is_video {
                    item["marker"] = q.get("marker").cloned().unwrap_or(json!(i + 1));
                    item["id"] = json!(qid_str(q));
                }
                fake_log.push(item);
            }
        } else {
            let mut qpa: Vec<String> = Vec::new();
            let mut apa: Vec<String> = Vec::new();
            for sq in &subs {
                qpa.push(serde_json::to_string(&build_params(sq)).unwrap_or_default());
                let a = if make_wrong { wrong_ans_for_fire(sq) } else { sq_ans(sq) };
                apa.push(serde_json::to_string(&a).unwrap_or_default());
            }
            let per = total_seconds as f64 / (total_packages.max(1) as f64);
            let jitter = 0.55 + rand::random::<f64>() * 0.8;
            let time_spent = (per * jitter).round().max(5.0) as i64;
            fake_log.push(json!({
                "q_params": serde_json::to_string(&qpa).unwrap_or_default(),
                "a_params": serde_json::to_string(&apa).unwrap_or_default(),
                "result": if make_wrong { 0 } else { 1 },
                "correct": if make_wrong { 0 } else { 1 },
                "wrong": if make_wrong { 1 } else { 0 },
                "a_index": i,
                "time_spent": time_spent
            }));
        }
        let answers: Vec<String> = subs.iter().flat_map(|sq| {
            let t = sq.get("type").and_then(|v| v.as_u64()).unwrap_or(1);
            let ans = sq_ans(sq);
            if t == 1 {
                let n = ans.first().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
                vec![['A', 'B', 'C', 'D', 'E'].get(n).copied().unwrap_or(' ').to_string()]
            } else { ans }
        }).collect();
        summary_items.push(json!({"i": i + 1, "id": q.get("id").or_else(|| q.get("_id")).cloned().unwrap_or(Value::Null), "answers": answers}));
    }

    if let Some(m) = meta {
        if let Some(v) = m.get("id_cate").and_then(|v| v.as_str()) { params.append_pair("id_cate", v); }
        let cw = m.get("id_courseware").or_else(|| m.get("id_cate")).and_then(|v| v.as_str()).unwrap_or("");
        params.append_pair("id_courseware", &cw);
        if let Some(v) = m.get("id_user").and_then(|v| v.as_str()) { params.append_pair("id_user", v); }
        if let Some(v) = m.get("id_school").and_then(|v| v.as_str()) { if !v.is_empty() { params.append_pair("id_school", v); } }
        if let Some(v) = m.get("id_group").and_then(|v| v.as_str()) { if !v.is_empty() { params.append_pair("id_group", v); } }
    }
    let grade_out = if grade.is_empty() {
        meta.and_then(|m| m.get("id_grade")).and_then(|v| v.as_str()).unwrap_or("10").to_string()
    } else { grade.to_string() };
    params.append_pair("id_grade", &grade_out);
    params.append_pair("type_vip", "530");
    params.append_pair("time_stored", "0");
    params.append_pair("date_end", &format!("{}", now));
    params.append_pair("data_log", &serde_json::to_string(&fake_log).unwrap_or_default());

    if is_video {
        let vl = session.get("video_length").and_then(|v| v.as_f64()).unwrap_or(900.0) as i64;
        params.append_pair("type", "5");
        params.append_pair("type_exam", "0");
        params.append_pair("total_time", &format!("{}", vl));
        params.append_pair("current_time", &format!("{}", vl));
        params.append_pair("time_spent", &format!("{}", total_seconds + 2));
        params.append_pair("score_10", &format!("{}", tgt_score));
        params.append_pair("totalq", &format!("{}", total_packages));
        params.append_pair("score", &format!("{}", tn_score_calc));
        params.append_pair("max_score", &format!("{}", max_tn_score));
        params.append_pair("answered", &format!("{}", total_packages));
        params.append_pair("correct", &format!("{}", tgt_correct_count));
        params.append_pair("count_problems", &format!("{}", total_packages));
        params.append_pair("percent", &format!("{}", (tgt_score * 10.0).round() as i64));
        params.append_pair("pscore", &format!("{}", tgt_score));
        params.append_pair("score_status", &format!("{}", tgt_score));
        let mut vlog = serde_json::Map::new();
        vlog.insert(format!("{}", time_init), json!("start"));
        vlog.insert(format!("{}", time_init + 1), json!("start"));
        vlog.insert(format!("{}", time_init + 10), json!("reload"));
        params.append_pair("log", &serde_json::to_string(&Value::Object(vlog)).unwrap_or_default());
    } else if is_exam {
        params.append_pair("time_init", &format!("{}", time_init));
        params.append_pair("time_spent", &format!("{}", total_seconds));
        params.append_pair("total_time", &format!("{}", total_seconds));
        params.append_pair("current_time", &format!("{}", total_seconds));
        params.append_pair("score", &format!("{}", tn_score_calc));
        params.append_pair("max_score", &format!("{}", max_tn_score + tl_max_calc));
        params.append_pair("tn_score", &format!("{}", tn_score_calc));
        params.append_pair("type_exam", "1");
        params.append_pair("correct", &format!("{}", tn_score_calc));
        params.append_pair("wrong", &format!("{}", max_tn_score - tn_score_calc));
        params.append_pair("name_user", "");
        params.append_pair("tl_score", "0");
        params.append_pair("times", "0");
        params.append_pair("iframe", "false");
        let total_qs = total_packages;
        let mut cur_t = time_init + (total_seconds as f64 * 0.1).floor() as i64;
        let usable = (total_seconds - (total_seconds as f64 * 0.1).floor() as i64 - 10).max(10);
        let base = usable as f64 / (total_qs.max(1) as f64);
        for c in 0..total_qs {
            cur_t += (base * (0.7 + rand::random::<f64>() * 0.6)).floor() as i64;
            if cur_t >= time_init + total_seconds { cur_t = time_init + total_seconds - 2; }
            params.append_pair(&format!("choose_log[{}][ind]", c), &format!("{}", c));
            params.append_pair(&format!("choose_log[{}][t]", c), &format!("{}", cur_t));
            params.append_pair(&format!("choose_log[{}][l]", c), &format!("{}", c + 1));
        }
    } else {
        params.append_pair("time_init", &format!("{}", time_init));
        params.append_pair("time_spent", &format!("{}", total_seconds));
        params.append_pair("time_elapsed", &format!("{}", total_seconds));
        params.append_pair("total_time", &format!("{}", total_seconds));
        params.append_pair("current_time", &format!("{}", total_seconds));
        params.append_pair("score", &format!("{}", (tgt_score * 10.0).round() as i64));
        params.append_pair("score_10", &format!("{}", tgt_score));
        params.append_pair("star", &format!("{}", (tgt_score * 2.0).round() as i64));
        params.append_pair("theta", "0");
        params.append_pair("max_score", "100");
        params.append_pair("answered", &format!("{}", total_packages));
        params.append_pair("correct", &format!("{}", tgt_correct_count));
        params.append_pair("wrong", &format!("{}", total_packages - tgt_correct_count));
        params.append_pair("missed", "0");
        params.append_pair("count_problems", &format!("{}", total_packages));
        params.append_pair("type", "3");
        params.append_pair("type_exam", "0");
        let mut plog = serde_json::Map::new();
        plog.insert(format!("{}", time_init), json!("start"));
        plog.insert(format!("{}", time_init + 1), json!("start"));
        params.append_pair("log", &serde_json::to_string(&Value::Object(plog)).unwrap_or_default());
    }
    params.append_pair("count_redo", "0");
    params.append_pair("ended", "1");
    params.append_pair("save_star", "1");

    let summary = json!({"count": total_packages, "mode": mode, "items": summary_items});
    (params.finish(), summary)
}
