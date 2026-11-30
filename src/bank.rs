//! Answer bank: canonical subject rules, upsert, lookup cache, seeds, exports.
use crate::state::ST;
use once_cell::sync::Lazy;
use serde_json::{json, Value};

static RULES: Lazy<Vec<Value>> = Lazy::new(|| serde_json::from_str(include_str!("../assets/data/subject_rules.json")).unwrap_or_default());
static SEED: Lazy<Value> = Lazy::new(|| serde_json::from_str(include_str!("../assets/data/seed_gdkpl.json")).unwrap_or(Value::Null));

pub fn norm_text(s: &str) -> String {
    let lower = s.to_lowercase();
    let mut out = String::with_capacity(lower.len());
    for ch in lower.chars() {
        let base = match ch {
            'à'|'á'|'ả'|'ã'|'ạ'|'a' => 'a',
            'ầ'|'ấ'|'ẩ'|'ẫ'|'ậ'|'â' => 'a',
            'è'|'é'|'ẻ'|'ẽ'|'ẹ'|'e' => 'e',
            'ề'|'ế'|'ể'|'ễ'|'ệ' => 'e',
            'ì'|'í'|'ỉ'|'ĩ'|'ị'|'i' => 'i',
            'ò'|'ó'|'ỏ'|'õ'|'ọ'|'o' => 'o',
            'ồ'|'ố'|'ổ'|'ỗ'|'ộ'|'ô' => 'o',
            'ờ'|'ớ'|'ở'|'ỡ'|'ợ'|'ơ' => 'o',
            'ù'|'ú'|'ủ'|'ũ'|'ụ'|'u' => 'u',
            'ừ'|'ứ'|'ử'|'ữ'|'ự'|'ư' => 'u',
            'ỳ'|'ý'|'ỷ'|'ỹ'|'ỵ'|'y' => 'y',
            'đ' => 'd',
            c => c,
        };
        out.push(base);
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn canon_subject(subject: &str, cate: &str) -> String {
    let n = norm_text(subject);
    for rule in RULES.iter() {
        if let Some(words) = rule.get("words").and_then(|v| v.as_array()) {
            if words.iter().any(|w| n.contains(w.as_str().unwrap_or(""))) {
                return rule.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
            }
        }
    }
    if !cate.is_empty() { return format!("cate::{}", cate); }
    n.chars().take(40).collect()
}

pub fn rule_label(key: &str) -> Option<String> {
    RULES.iter().find(|r| r.get("key").and_then(|v| v.as_str()) == Some(key))
        .and_then(|r| r.get("label").and_then(|v| v.as_str()).map(String::from))
}

pub fn subject_display(entry: &Value) -> String {
    if let Some(l) = entry.get("subject_label").and_then(|v| v.as_str()) { return l.to_string(); }
    if let Some(s) = entry.get("subject").and_then(|v| v.as_str()) {
        let canon = entry.get("canon").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(label) = rule_label(canon) { return label; }
        return s.to_string();
    }
    entry.get("cate").and_then(|v| v.as_str()).unwrap_or("").to_string()
}

pub fn entry_canon(entry: &Value) -> String {
    entry.get("canon").and_then(|v| v.as_str()).map(String::from)
        .unwrap_or_else(|| canon_subject(entry.get("subject").and_then(|v| v.as_str()).unwrap_or(""),
                                          entry.get("cate").and_then(|v| v.as_str()).unwrap_or("")))
}

pub fn tomb_mark(scope: &str, id: &str) {
    if id.is_empty() { return; }
    ST.lock().unwrap().bank_tomb.insert(format!("{}::{}", scope, id), crate::crypto::now_ms());
}
pub fn tomb_has(scope: &str, id: &str) -> bool {
    if id.is_empty() { return false; }
    let key = format!("{}::{}", scope, id);
    ST.lock().unwrap().bank_tomb.get(&key)
        .map(|ts| crate::crypto::now_ms() - ts < 30 * 24 * 3600 * 1000).unwrap_or(false)
}

pub fn num_hits(h: &Value) -> u64 {
    match h {
        Value::Number(n) => n.as_u64().unwrap_or(0),
        Value::Object(m) => m.values().filter_map(|v| v.as_u64()).sum(),
        Value::Array(a) => a.iter().filter_map(|v| v.as_u64()).sum(),
        _ => 0,
    }
}

pub fn dedupe_exercises(list: &[Value]) -> Vec<Value> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for ex in list {
        let k = ex.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let title = norm_text(ex.get("title").and_then(|v| v.as_str()).unwrap_or(""));
        if !k.is_empty() && !seen.insert(k.clone()) { continue; }
        if k.is_empty() && !title.is_empty() && !seen.insert(format!("t:{}", title)) { continue; }
        out.push(ex.clone());
    }
    out
}

fn merge_items(a: &mut Vec<Value>, b: &[Value]) {
    for it in b {
        let idx = it.get("index").and_then(|v| v.as_u64()).unwrap_or(0);
        if !a.iter().any(|x| x.get("index").and_then(|v| v.as_u64()) == Some(idx)) {
            a.push(it.clone());
        }
    }
    if a.len() > 2500 { a.truncate(2500); }
}

fn ensure_arr<'a>(v: &'a mut Value, key: &str) -> &'a mut Vec<Value> {
    if !v.get(key).map(|x| x.is_array()).unwrap_or(false) {
        v[key] = json!([]);
    }
    v.as_object_mut().and_then(|o| o.get_mut(key))
        .and_then(|x| x.as_array_mut()).expect("array field")
}

/// bankUpsert(input) — merge into answerBank; returns entry key.
pub fn upsert(input: Value) -> String {
    let subject = input.get("subject").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let cate = input.get("cate").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let canon = canon_subject(&subject, &cate);
    let key = input.get("key").and_then(|v| v.as_str()).map(String::from)
        .unwrap_or_else(|| if !cate.is_empty() { format!("cate::{}", cate) } else { canon.clone() });
    if tomb_has("subject", &key) || tomb_has("subject", &canon) || tomb_has("subject", &format!("cate::{}", cate)) {
        return key;
    }
    let now = crate::crypto::now_ms();
    let mut st = ST.lock().unwrap();
    let entry = st.answer_bank.entry(key.clone()).or_insert_with(|| json!({
        "key": key, "subject": subject, "cate": cate, "canon": canon,
        "exercises": [], "items": [], "hits": 0, "sources": [],
        "created_at": now, "updated_at": now
    }));
    if entry.get("subject").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
        entry["subject"] = json!(subject);
        entry["cate"] = json!(cate);
        entry["canon"] = json!(canon);
    }
    if let Some(cw) = input.get("courseware") { if !cw.is_null() { entry["courseware"] = cw.clone(); } }
    if let Some(u) = input.get("olm_user").and_then(|v| v.as_str()) { entry["olm_user"] = json!(u); }
    if let Some(src) = input.get("source").and_then(|v| v.as_str()) {
        let arr = ensure_arr(entry, "sources");
        if !arr.iter().any(|x| x == src) { arr.push(json!(src)); }
    }
    if let Some(exs) = input.get("exercises").and_then(|v| v.as_array()) {
        let dst = ensure_arr(entry, "exercises");
        for ex in exs {
            let ex_key = ex.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if tomb_has("exercise", &ex_key) { continue; }
            if let Some(idx) = dst.iter().position(|x| x.get("key").and_then(|v| v.as_str()) == Some(ex_key.as_str())) {
                let d = &mut dst[idx];
                if let Some(items) = ex.get("items").and_then(|v| v.as_array()) {
                    let di = ensure_arr(d, "items");
                    merge_items(di, items);
                }
                d["updated_at"] = json!(now);
            } else {
                dst.push(ex.clone());
            }
        }
        *dst = dedupe_exercises(dst).into_iter().collect();
    }
    if let Some(items) = input.get("items").and_then(|v| v.as_array()) {
        let dst = ensure_arr(entry, "items");
        merge_items(dst, items);
    }
    if let Some(q) = input.get("questions").and_then(|v| v.as_array()) {
        let ex_key = input.get("exercise_key").and_then(|v| v.as_str()).unwrap_or("default").to_string();
        let title = input.get("exercise_title").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let cw = entry.get("courseware").cloned().unwrap_or(Value::Null);
        let dst = ensure_arr(entry, "exercises");
        let idx = dst.iter().position(|x| x.get("key").and_then(|v| v.as_str()) == Some(ex_key.as_str()));
        let ex_obj = json!({
            "key": ex_key, "title": title, "cate": cate,
            "courseware": cw,
            "count": q.len(), "hits": 0, "updated_at": now,
            "items": q.iter().map(|it| json!({
                "index": it.get("index").cloned().unwrap_or(Value::Null),
                "qid": it.get("qid").cloned().unwrap_or(Value::Null),
                "title": it.get("title").cloned().unwrap_or(Value::Null),
                "stem": it.get("stem").cloned().unwrap_or(Value::Null),
                "answers": it.get("answers").cloned().unwrap_or(json!([]))
            })).collect::<Vec<_>>()
        });
        match idx {
            Some(i) => {
                let di = ensure_arr(&mut dst[i], "items");
                merge_items(di, ex_obj.get("items").and_then(|v| v.as_array()).unwrap_or(&Vec::new()));
                dst[i]["count"] = json!(di_len(&dst[i]));
            }
            None => dst.push(ex_obj),
        }
        *dst = dedupe_exercises(dst).into_iter().collect();
    }
    entry["updated_at"] = json!(now);
    drop(st);
    crate::kv::save_state();
    key
}

fn di_len(ex: &Value) -> u64 {
    ex.get("items").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0) as u64
}

pub fn seed_if_empty() {
    {
        let st = ST.lock().unwrap();
        if !st.answer_bank.is_empty() { return; }
    }
    let seed = SEED.clone();
    let ex = seed.get("exercise").cloned().unwrap_or(Value::Null);
    let items: Vec<Value> = seed.get("items").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    upsert(json!({
        "subject": "Kinh tế pháp luật / Ý tưởng kinh doanh",
        "cate": ex.get("cate"),
        "courseware": ex.get("courseware"),
        "exercise_key": ex.get("key"),
        "exercise_title": ex.get("title"),
        "source": "seed",
        "items": items
    }));
}

/// /answers/lookup matching across entries/exercises/items.
pub fn lookup(query: &Value) -> Value {
    let qnorm = norm_text(query.get("question").and_then(|v| v.as_str()).unwrap_or(""));
    let mut out_items: Vec<Value> = Vec::new();
    let st = ST.lock().unwrap();
    for entry in st.answer_bank.values() {
        if let Some(exs) = entry.get("exercises").and_then(|v| v.as_array()) {
            for ex in exs {
                if let Some(items) = ex.get("items").and_then(|v| v.as_array()) {
                    for it in items {
                        let stem = norm_text(it.get("stem").and_then(|v| v.as_str()).unwrap_or(""));
                        let title = norm_text(it.get("title").and_then(|v| v.as_str()).unwrap_or(""));
                        let hit = qnorm.is_empty() || stem.contains(&qnorm) || title.contains(&qnorm);
                        if hit {
                            out_items.push(json!({
                                "stem": it.get("stem").cloned().unwrap_or(Value::Null),
                                "answers": it.get("answers").cloned().unwrap_or(json!([])),
                                "subject": entry.get("subject").cloned().unwrap_or(Value::Null),
                                "exercise": ex.get("title").cloned().unwrap_or(Value::Null)
                            }));
                        }
                    }
                }
            }
        }
    }
    json!({"success": true, "count": out_items.len(), "answers": out_items})
}

pub fn export_payload() -> Value {
    let mut list: Vec<Value> = ST.lock().unwrap().answer_bank.values().cloned().collect();
    list.sort_by(|a, b| b.get("updated_at").and_then(|v| v.as_u64()).unwrap_or(0).cmp(&a.get("updated_at").and_then(|v| v.as_u64()).unwrap_or(0)));
    let subjects: Vec<Value> = list.iter().map(|e| {
        let exs = dedupe_exercises(e.get("exercises").and_then(|v| v.as_array()).unwrap_or(&Vec::new()));
        json!({
            "key": e.get("key").cloned().unwrap_or(Value::Null),
            "subject": e.get("subject").cloned().unwrap_or(Value::Null),
            "subject_label": subject_display(e),
            "cate": e.get("cate").cloned().unwrap_or(Value::Null),
            "courseware": e.get("courseware").cloned().unwrap_or(Value::Null),
            "olm_user": e.get("olm_user").cloned().unwrap_or(Value::Null),
            "sources": e.get("sources").cloned().unwrap_or(json!([])),
            "count": exs.iter().map(|x| x.get("count").and_then(|v| v.as_u64()).unwrap_or_else(|| x.get("items").and_then(|v| v.as_array()).map(|a| a.len() as u64).unwrap_or(0))).sum::<u64>(),
            "hits": num_hits(e.get("hits").unwrap_or(&Value::Null)),
            "created_at": e.get("created_at").cloned().unwrap_or(Value::Null),
            "updated_at": e.get("updated_at").cloned().unwrap_or(Value::Null),
            "exercises": exs.iter().map(|ex| json!({
                "key": ex.get("key").cloned().unwrap_or(Value::Null),
                "title": ex.get("title").cloned().unwrap_or(Value::Null),
                "cate": ex.get("cate").cloned().unwrap_or(Value::Null),
                "courseware": ex.get("courseware").cloned().unwrap_or(Value::Null),
                "count": ex.get("count").and_then(|v| v.as_u64()).unwrap_or_else(|| ex.get("items").and_then(|v| v.as_array()).map(|a| a.len() as u64).unwrap_or(0)),
                "hits": num_hits(ex.get("hits").unwrap_or(&Value::Null)),
                "updated_at": ex.get("updated_at").cloned().unwrap_or(Value::Null),
                "items": ex.get("items").and_then(|v| v.as_array()).map(|a| a.iter().map(|it| json!({
                    "index": it.get("index").cloned().unwrap_or(Value::Null),
                    "qid": it.get("qid").cloned().unwrap_or(Value::Null),
                    "title": it.get("title").cloned().unwrap_or(Value::Null),
                    "stem": it.get("stem").cloned().unwrap_or(Value::Null),
                    "answers": it.get("answers").cloned().unwrap_or(json!([]))
                })).collect::<Vec<_>>()).unwrap_or_default()
            })).collect::<Vec<_>>(),
            "items": e.get("items").cloned().unwrap_or(json!([]))
        })
    }).collect();
    json!({
        "exported_at": crate::crypto::chrono_iso(),
        "total_subjects": subjects.len(),
        "total_exercises": subjects.iter().map(|s| s.get("exercises").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0)).sum::<usize>(),
        "total_questions": subjects.iter().map(|s| s.get("count").and_then(|v| v.as_u64()).unwrap_or(0)).sum::<u64>(),
        "subjects": subjects
    })
}

pub fn answers_to_text(payload: &Value) -> String {
    let mut l: Vec<String> = vec![];
    let bar = "═══════════════════════════════════════════════════";
    l.push(bar.to_string());
    l.push("  📚 KHO ĐÁP ÁN THEO MÔN — GOD MODE ADMIN".to_string());
    l.push(format!("  Tổng môn: {} | Tổng bài tập: {} | Tổng câu: {}",
        payload.get("total_subjects").and_then(|v| v.as_u64()).unwrap_or(0),
        payload.get("total_exercises").and_then(|v| v.as_u64()).unwrap_or(0),
        payload.get("total_questions").and_then(|v| v.as_u64()).unwrap_or(0)));
    l.push(bar.to_string());
    if let Some(subs) = payload.get("subjects").and_then(|v| v.as_array()) {
        for (si, s) in subs.iter().enumerate() {
            l.push(String::new());
            let label = s.get("subject_label").and_then(|v| v.as_str()).unwrap_or("");
            l.push(format!("╔════════ MÔN {}: {} ════════╗", si + 1, label));
            if let Some(cate) = s.get("cate").and_then(|v| v.as_str()) { l.push(format!("  🆔 ID_CATE: {}", cate)); }
            if let Some(cw) = s.get("courseware").and_then(|v| v.as_str()) { l.push(format!("  🆔 ID_COURSEWARE: {}", cw)); }
            if let Some(u) = s.get("olm_user").and_then(|v| v.as_str()) { l.push(format!("  👤 Tài khoản nguồn: {}", u)); }
            if let Some(exs) = s.get("exercises").and_then(|v| v.as_array()) {
                for (ei, ex) in exs.iter().enumerate() {
                    l.push(String::new());
                    l.push(format!("  📝 Bài tập {}: {} ({} câu)", ei + 1,
                        ex.get("title").and_then(|v| v.as_str()).unwrap_or("Chưa rõ tên"),
                        ex.get("count").and_then(|v| v.as_u64()).unwrap_or(0)));
                    if let Some(items) = ex.get("items").and_then(|v| v.as_array()) {
                        for (i, it) in items.iter().enumerate() {
                            let stem = it.get("stem").and_then(|v| v.as_str()).unwrap_or("");
                            let answers: Vec<String> = it.get("answers").and_then(|v| v.as_array())
                                .map(|a| a.iter().filter_map(|x| x.as_str().filter(|s| !s.is_empty() && *s != "Không tự động trích xuất được." && *s != "Lỗi giải mã" && *s != "Dữ liệu câu hỏi quá lớn — bỏ qua").map(String::from)).collect())
                                .unwrap_or_default();
                            l.push(format!("  ❓ Câu {}", i + 1));
                            if !stem.is_empty() { l.push(format!("     Câu hỏi: {}", stem)); }
                            let ans = if answers.is_empty() { "(Chưa có đáp án)".to_string() } else { answers.join("  |  ") };
                            l.push(format!("  ✅ **ĐÁP ÁN: {}**", ans));
                        }
                    }
                }
            }
        }
    }
    l.push(String::new()); l.push(bar.to_string());
    l.push("  📢 THUÊ KEY — IB TÁO GIÁ HẠT RẺ".to_string());
    l.push("  ✍️  by THIÊN TAI TÙ TỘI".to_string());
    l.push(bar.to_string());
    l.join("\n") + "\n"
}
