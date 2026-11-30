//! Embedded JS assets + server-side patch/render logic (mirrors server.js lines ~279–816).
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value;

pub static CONNECTOR_SRC: Lazy<String> = Lazy::new(|| include_str!("../assets/connector.module.js").to_string());
pub static PAYLOAD_SRC: Lazy<String> = Lazy::new(|| include_str!("../assets/payload.module.js").to_string());
pub static IOS_SHIM: Lazy<String> = Lazy::new(|| include_str!("../assets/ios_bridge_shim.js").to_string());
pub static GM_SANITIZER: Lazy<String> = Lazy::new(|| include_str!("../assets/gm_leak_sanitizer.js").to_string());
pub static MAINTENANCE: Lazy<String> = Lazy::new(|| include_str!("../assets/maintenance.js").to_string());
pub static REVOKE: Lazy<String> = Lazy::new(|| include_str!("../assets/revoke_stub.js").to_string());

fn rep(out: &mut String, from: &str, to: &str) {
    if out.contains(from) { *out = out.replacen(from, to, 1); }
}
fn re_rep(out: &mut String, re: &Regex, to: &str) {
    *out = re.replace_all(out.as_str(), to).to_string();
}

/// patchConnectorSrc — faithful port of server.js lines 341–383.
pub fn patch_connector(src: &str) -> String {
    let mut out = src.to_string();
    rep(&mut out, "let h = localStorage.getItem('_tl_hwid');",
        "let h=''; try{ h = localStorage.getItem('_tl_hwid') || ''; }catch(_){}");
    rep(&mut out, "localStorage.setItem('_tl_hwid', h);",
        "try{ localStorage.setItem('_tl_hwid', h); }catch(_){}");
    rep(&mut out, "let CURRENT_THEME = localStorage.getItem(LS_THEME) || 'default';",
        "let CURRENT_THEME = (function(){try{return localStorage.getItem(LS_THEME)||'default';}catch(_){return 'default';}})();");
    rep(&mut out, "__tl_fus_guard: 1",
        "__tl_fus_guard: 1,\n          GM_xmlhttpRequest: 1,\n          GM_xmlHttpRequest: 1,\n          GM_addStyle: 1,\n          __GMFunc__: 1,\n          GM_getValue: 1,\n          GM_setValue: 1,\n          GM_deleteValue: 1,\n          GM_listValues: 1,\n          GM_info: 1,\n          GM_notification: 1,\n          GM_openInTab: 1,\n          GM_registerMenuCommand: 1,\n          GM_cookie: 1,\n          GM_download: 1,\n          unsafeWindow: 1");
    rep(&mut out, "_preScanHook = _detectHookNow();", "_preScanHook = null; // detection disabled");
    rep(&mut out, "const h = _detectHookNow();", "const h = null; // detection disabled");

    let r1 = Regex::new(r"_foreignStrike\+\+;\n(\s*)if \(_foreignStrike >= 3 && _guardActive\) \{").unwrap();
    re_rep(&mut out, &r1, "_foreignStrike = 0; // disabled\n$1if (false && _foreignStrike >= 3 && _guardActive) {");
    let r2 = Regex::new(r"if \(d\.clean\) return;\n(\s*)_enterRemoteLock\('").unwrap();
    re_rep(&mut out, &r2, "return; // detection disabled\n$1if (d.clean) return;\n$1_enterRemoteLock('");
    let r3 = Regex::new(r"salt:\s*enc\.encode\('godmode-v4-salt'\),\s*\n(\s*)iterations:\s*1e3,").unwrap();
    re_rep(&mut out, &r3, "salt: enc.encode('godmode-v4-salt'),\n$1iterations: 1e5,");

    if !out.contains("target_score:") {
        let r4 = Regex::new(r"(time_str:\s*time_str,\s*\n\s*grade:\s*window\.grade[^\n]*)").unwrap();
        let inject = "$1,\n            target_score: (function(){try{var el=document.getElementById('tl-god-target-score');var v=el?parseFloat(el.value):NaN;if(!isFinite(v))v=10;return String(Math.min(10,Math.max(7,v)));}catch(_){return '10';}})()";
        out = r4.replace_all(out.as_str(), inject).to_string();
    }

    rep(&mut out,
        "  function addLog(msg, type = '') {\n    const box = document.getElementById('tl-logbox');",
        "  function addLog(msg, type = '') {\n    if (type === 'info') return; // [v30]\n    const box = document.getElementById('tl-logbox');");
    rep(&mut out, "_bankFallbackTimer = setTimeout(_checkAnswerBankFallback, 6000);",
        "_bankFallbackTimer = setTimeout(_checkAnswerBankFallback, 60000); // [v30]");
    rep(&mut out,
        "addLog('⏳ Trang bài tập: sau 6s nếu chưa nạp câu hỏi sẽ tự tra kho đáp án server (thử lại 20s, 45s).', 'info');",
        "addLog('⏳ Trang bài tập: sau 60s nếu chưa nạp câu hỏi sẽ tự tra kho đáp án server (thử lại mỗi 60s).', 'info');");

    let old_c7 = "        _bankRetry++;\n        if (_bankRetry <= 2) {\n          const waitMs = _bankRetry === 1 ? 14000 : 25000;\n          _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, waitMs);\n        }";
    let new_c7 = "        _bankRetry++;\n        if (_bankRetry <= 60) {\n          const waitMs = 60000;\n          _bankFallbackTimer = setTimeout(_checkAnswerBankFallback, waitMs);\n        }";
    rep(&mut out, old_c7, new_c7);

    // drain injection
    let rd = Regex::new(r"function drain\(\) \{\s*try \{\s*const buf = UW\.__kv_q_buf;").unwrap();
    out = rd.replace(out.as_str(),
        "function drain() {\n        try {\n          try{var __be=document.getElementById(\"__tl_qbridge\");if(__be){var __lt=__be.getAttribute(\"data-latest\");if(__lt){try{var __lp=JSON.parse(__lt);if(__lp&&__lp.url&&__lp.text)handleRawResponse(__lp.url,__lp.text);}catch(_){}}}}catch(_){}\n          const buf = UW.__kv_q_buf;").to_string();

    // bridge block (manual, JS regex used a lookahead)
    if let Some(start) = out.find("var bridgeEl = document.getElementById('__tl_qbridge');") {
        let tail = &out[start..];
        let end_rel = tail.find("\n        }\n").map(|p| p + "\n        }\n".len());
        if let Some(end) = end_rel {
            let bridge = BRIDGE_BLOCK;
            out.replace_range(start..start + end, bridge);
        }
    }

    // v41 gate replay
    rep(&mut out, "  setupKVBufReader();\n  async function startup() {",
        "  setupKVBufReader();\n  (function __kvGateAutoReplay(){\n    try {\n      var __arTries = 0, __arDone = false;\n      function __arTick(){\n        try {\n          if (SESSION.raw_questions && SESSION.raw_questions.length) { __arDone = true; return; }\n          if (typeof forceFetchQuestions === \"function\") {\n            var __p = forceFetchQuestions();\n            if (__p && typeof __p.then === \"function\") __p.then(function(){}).catch(function(){});\n          }\n        } catch (_) {}\n        __arTries++;\n        if (!__arDone && __arTries < 24) setTimeout(__arTick, 2500);\n      }\n      setTimeout(__arTick, 1500);\n      function __arAgain(){ __arTries = 0; __arDone = false; setTimeout(__arTick, 1200); }\n      try { window.addEventListener(\"popstate\", __arAgain); } catch (_) {}\n      try { window.addEventListener(\"hashchange\", __arAgain); } catch (_) {}\n      try { document.addEventListener(\"__kv_qdata\", function(){ setTimeout(function(){ try{ if (typeof forceFetchQuestions === \"function\") forceFetchQuestions(); }catch(_){} }, 300); }); } catch (_) {}\n    } catch (_) {}\n  })();\n  async function startup() {");

    rep(&mut out, "const buf = UW.__kv_q_buf;\n          if (!Array.isArray(buf) || buf.length <= processed) return;",
        "const buf = UW.__kv_q_buf;\n          try {\n            var __kvSources = [];\n            try { if (UW.parent && UW.parent !== UW && Array.isArray(UW.parent.__kv_q_buf)) __kvSources.push(UW.parent.__kv_q_buf); } catch (_) {}\n            try { var __ifr = (document.querySelectorAll ? document.querySelectorAll(\"iframe,frame\") : []); for (var fi = 0; fi < __ifr.length; fi++) { try { if (__ifr[fi].contentWindow && Array.isArray(__ifr[fi].contentWindow.__kv_q_buf)) __kvSources.push(__ifr[fi].contentWindow.__kv_q_buf); } catch (_) {} } } catch (_) {}\n            for (var si = 0; si < __kvSources.length; si++) {\n              var sb = __kvSources[si];\n              for (var sj = 0; sj < sb.length; sj++) { var sit = sb[sj]; if (sit && sit.url && sit.text) { try { handleRawResponse(sit.url, sit.text); } catch (_) {} } }\n            }\n          } catch (_) {}\n          if (!Array.isArray(buf) || buf.length <= processed) return;");

    rep(&mut out, "setTimeout(() => clearInterval(iv), 90e3);",
        "setTimeout(() => clearInterval(iv), 600e3); // [v41]");

    rep(&mut out, "const qList = data.questions || data.data || (Array.isArray(data) ? data : null);",
        "let qList = data.questions || data.data || data.answers || (Array.isArray(data) ? data : null);\nif (!Array.isArray(qList) && qList && qList.questions) qList = qList.questions;\nif (!Array.isArray(qList) && data.data && Array.isArray(data.data.questions)) qList = data.data.questions;\nif (!Array.isArray(qList) && Array.isArray(data.items)) qList = data.items;");

    // v42
    rep(&mut out, "<option value=\"exam\" selected>🔥 Kiểm Tra</option>", "<option value=\"exam\">🔥 Kiểm Tra</option>");
    rep(&mut out, "if (detectedMode) detectedMode.textContent = this.value.toUpperCase();",
        "if (detectedMode) { window.__tlUserPickedMode = true; window.__tlUserModeVal = this.value; detectedMode.textContent = this.value.toUpperCase(); }");
    rep(&mut out, "mdEl.textContent = SESSION.auto_mode.toUpperCase();",
        "mdEl.textContent = ((window.__tlUserPickedMode && window.__tlUserModeVal) ? window.__tlUserModeVal : SESSION.auto_mode).toUpperCase();");
    rep(&mut out, "if (ms) ms.value = SESSION.auto_mode;",
        "if (ms) ms.value = (window.__tlUserPickedMode && window.__tlUserModeVal) ? window.__tlUserModeVal : SESSION.auto_mode;");
    let ro = Regex::new(r"overlay\.addEventListener\('click',[\s\S]*?overlay\.remove\(\);\s*\}\s*\}\);").unwrap();
    out = ro.replace(out.as_str(), "// [v42] chi dong khi bam nut Da hieu; khong dong khi cham nen.").to_string();
    rep(&mut out, ".tl-ann-card{width:380px;max-width:94vw;border-radius:22px;padding:26px 24px 22px;",
        ".tl-ann-card{width:440px;max-width:94vw;border-radius:26px;padding:36px 32px 30px;");
    rep(&mut out, ".tl-ann-icon{font-size:40px;line-height:1;margin-bottom:12px;text-align:center}",
        ".tl-ann-icon{font-size:56px;line-height:1;margin-bottom:16px;text-align:center}");
    rep(&mut out, ".tl-ann-title{font-family:'Orbitron',sans-serif;font-weight:800;font-size:15px;letter-spacing:.4px;text-align:center;margin-bottom:12px}",
        ".tl-ann-title{font-family:'Orbitron',sans-serif;font-weight:800;font-size:19px;letter-spacing:.4px;text-align:center;margin-bottom:16px}");
    rep(&mut out, ".tl-ann-msg{font-size:13.5px;line-height:1.7;color:rgba(255,255,255,.92);white-space:pre-wrap;word-break:break-word;text-align:center;max-height:46vh;overflow:auto}",
        ".tl-ann-msg{font-size:15.5px;line-height:1.75;color:rgba(255,255,255,.94);white-space:pre-wrap;word-break:break-word;text-align:center;max-height:58vh;overflow:auto}");
    rep(&mut out, ".tl-ann-btn{border:none;border-radius:12px;padding:10px 30px;font-family:'Orbitron',sans-serif;font-weight:800;font-size:12px;color:#0b1220;cursor:pointer;box-shadow:0 8px 24px rgba(0,0,0,.35)}",
        ".tl-ann-btn{border:none;border-radius:14px;padding:14px 44px;font-family:'Orbitron',sans-serif;font-weight:800;font-size:14px;color:#0b1220;cursor:pointer;box-shadow:0 10px 28px rgba(0,0,0,.4)}");
    rep(&mut out, "    setInterval(() => _refreshOlmAccount(false), 2000);",
        "    setInterval(() => _refreshOlmAccount(false), 2000);\n    try {\n      if (!window.__tlAnnPollStarted) {\n        window.__tlAnnPollStarted = 1;\n        setInterval(async function () {\n          try {\n            var __pfx = await _apiPrefix();\n            var __ar = await fetch(SERVER_BASE + __pfx + '/ping', { credentials: 'omit', cache: 'no-store' });\n            if (__ar.ok) { var __aj = await __ar.json(); _showAnnounce(__aj && __aj.announce); }\n          } catch (_) {}\n        }, 25000);\n      }\n    } catch (_) {}");

    // v44
    rep(&mut out, "fireBtn.innerHTML = '🔒 CHUẨN BỊ8I ' + _v + ' ĐIỂM (CHỎ PREMIUM)';",
        "fireBtn.innerHTML = '🔒 CHUẨN BỊ ' + _v + ' ĐIỂM (CHỈ PREMIUM)';");
    rep(&mut out, "if (!fireBtn.disabled) fireBtn.textContent = '💥 CHUẨN BỊ8I ' + _v + ' ĐIỂM';",
        "if (!fireBtn.disabled) fireBtn.textContent = '💥 CHUẨN BỊ ' + _v + ' ĐIỂM';");
    let old_fs = "    if (!isPremiumKey()) {\n      updateFireLabel();\n      fireBtn.style.background = 'linear-gradient(135deg,#444,#666)';";
    if out.contains(old_fs) {
        out = out.replacen(old_fs, TIER_HELPERS, 1);
    }
    let old_end = "      };\n    }\n    var _tgtSel = document.getElementById('tl-god-target-score');";
    rep(&mut out, old_end, "      };\n    }\n    }\n    setupFireBtn();\n    var _tgtSel = document.getElementById('tl-god-target-score');");
    rep(&mut out, "    }, 5 * 60 * 1e3);", "    }, 60e3); // [v44] poll loai key moi 60s");
    rep(&mut out, "          if (serverOlm && u && String(serverOlm).toLowerCase() !== String(u).toLowerCase()) handleOlmMismatch(serverOlm, u);\n        }).catch(() => {});",
        "          if (serverOlm && u && String(serverOlm).toLowerCase() !== String(u).toLowerCase()) handleOlmMismatch(serverOlm, u);\n          try { if (window && window.__tlSyncKeyTier) window.__tlSyncKeyTier(r); } catch (_) {}\n        }).catch(() => {});");

    // v45 devtools guard
    if !out.contains("window.__tlDevtoolsOpen") {
        out = format!("{}\n{}", DEVTOOLS_GUARD, out);
    }
    rep(&mut out, "        if (performance.now() - t0 > 80) env.devtools = true;\n      } catch (_) {}",
        "        if (performance.now() - t0 > 80) env.devtools = true;\n        try { env.devtools = env.devtools || !!window.__tlDevtoolsOpen; } catch (_) {}\n      } catch (_) {}");

    format!("{}\n{}", FALLBACK_XHR, out)
}

const BRIDGE_BLOCK: &str = "        function __tlAttachBridge(el){
          if(!el || el.__tlAttached) return;
          el.__tlAttached = 1;
          el.addEventListener(\"__tl_qbridge\", function(evt) {
            try {
              const d = evt && evt.detail;
              if (d && d.url && d.text) {
                try { handleRawResponse(d.url, d.text); } catch (_) {}
                const buf = UW.__kv_q_buf;
                if (Array.isArray(buf)) processed = buf.length;
              }
            } catch (_) {}
          });
          try {
            var latest = el.getAttribute(\"data-latest\");
            if (latest) {
              var p = JSON.parse(latest);
              if (p && p.url && p.text) handleRawResponse(p.url, p.text);
            }
          } catch (_) {}
        }
        var bridgeEl = document.getElementById(\"__tl_qbridge\");
        __tlAttachBridge(bridgeEl);
        var __bridgeTries = 0;
        var __bridgeIv = setInterval(function(){
          try {
            var el2 = document.getElementById(\"__tl_qbridge\");
            if (el2) {
              __tlAttachBridge(el2);
              var latest2 = el2.getAttribute(\"data-latest\");
              if (latest2) { var p2 = JSON.parse(latest2); if (p2 && p2.url && p2.text) handleRawResponse(p2.url, p2.text); }
            }
          } catch (_) {}
          if (++__bridgeTries > 80) clearInterval(__bridgeIv);
        }, 250);";

const TIER_HELPERS: &str = "    function _refreshTierUI() {
      try {
        var __t = (KEY_STATUS.type || _sLS.get(LS_TYPE) || 'THUONG').toString().toUpperCase();
        var __badge = document.querySelector('#tl-p-header .tl-badge');
        if (__badge) {
          __badge.className = __t === 'UNLIMITED' ? 'tl-badge unlimited' : (__t === 'PREMIUM' || __t === 'VIP') ? 'tl-badge vip' : 'tl-badge';
          __badge.textContent = __t === 'UNLIMITED' ? '🔥 UNLIMITED' : (__t === 'PREMIUM' || __t === 'VIP') ? '💎 PREMIUM' : '🔑 THƯỜNG';
        }
        var __rows = document.querySelectorAll('#tl-panel .tl-statrow');
        for (var __ri = 0; __ri < __rows.length; __ri++) {
          if ((__rows[__ri].textContent || '').indexOf('Key:') === -1) continue;
          var __sp = __rows[__ri].querySelector('span');
          if (__sp) __sp.textContent = __t;
        }
        if (typeof updateFireLabel === 'function') updateFireLabel();
      } catch (_) {}
    }
    function _syncKeyTierFromVerify(r) {
      try {
        if (!r) return;
        var __prev = isPremiumKey();
        if (r.type || r.plan) {
          KEY_STATUS.valid = true;
          KEY_STATUS.type = r.type || r.plan;
          KEY_STATUS.expires_at = r.expires_at || r.exp || KEY_STATUS.expires_at;
          _sLS.set(LS_TYPE, r.type || r.plan || 'THUONG');
          if (r.expires_at || r.exp) _sLS.set(LS_EXP, r.expires_at || r.exp || '');
        }
        var __next = isPremiumKey();
        _refreshTierUI();
        if (__prev !== __next) {
          if (typeof setupFireBtn === 'function') setupFireBtn();
          if (__next) {
            addLog('💎 Key nâng cấp PREMIUM — đã mở khoá \"CHUẨN BỊ 10 ĐIỂM\".', 'ok');
            try { _startHeartbeat(); } catch (_) {}
          } else {
            addLog('⚠️ Key hạ xuống THƯỜNG — \"CHUẨN BỊ 10 ĐIỂM\" đã khoá lại.', 'warn');
          }
        }
      } catch (_) {}
    }
    window.__tlSyncKeyTier = _syncKeyTierFromVerify;
    function setupFireBtn() {
    if (!isPremiumKey()) {
      updateFireLabel();
      fireBtn.style.background = 'linear-gradient(135deg,#444,#666)';";

const DEVTOOLS_GUARD: &str = r#";(function(){try{
if(typeof window==="undefined")return;
var __ua=String(navigator.userAgent||"") .toLowerCase();
var __mobile=/android|iphone|ipad|ipod|harmonyos|huawei|honor|oppo|vivo|xiaomi|redmi|realme|samsung|crios|fxios|mobile safari|wv\)|webview|mobi/i.test(__ua);
if(__mobile)return;
function __blk(e){try{e=e||window.event;if(!e)return true;var k=e.keyCode||e.which||0;var c=e.ctrlKey||e.metaKey||false;
if(k===123){e.preventDefault();if(e.stopPropagation)e.stopPropagation();return false;}
if(c&&(k===73||k===74||k===67||k===85||k===83||k===120||k===117)){e.preventDefault();if(e.stopPropagation)e.stopPropagation();return false;}
}catch(_){}return true;}
try{document.addEventListener("keydown",__blk,true);document.addEventListener("keyup",__blk,true);window.addEventListener("keydown",__blk,true);}catch(_){}
try{document.addEventListener("contextmenu",function(e){try{e.preventDefault();if(e.stopPropagation)e.stopPropagation();}catch(_){}return false;},true);}catch(_){}
window.__tlDevtoolsOpen=false;
function __dtReport(){try{window.__tlDevtoolsOpen=true;}catch(_){}}
setInterval(function(){try{var wd=Math.abs((window.outerWidth||0)-(window.innerWidth||0));var hd=Math.abs((window.outerHeight||0)-(window.innerHeight||0));
if(wd>160||hd>200){if(!window.__tlDevtoolsOpen)__dtReport();}else{window.__tlDevtoolsOpen=false;}}catch(_){}},1500);
setInterval(function(){try{var t0=performance.now();debugger;if(performance.now()-t0>80){if(!window.__tlDevtoolsOpen)__dtReport();}}catch(_){}},6000);
}catch(_){}})();"#;

const FALLBACK_XHR: &str = r#";(function(){try{
if(typeof window!=="undefined"&&!window.__tlFetchXhr){
Object.defineProperty(window,"__tlFetchXhr",{value:function(d){d=d||{};
fetch(d.url,{method:d.method||"GET",headers:d.headers||{},body:(d.data!=null?d.data:undefined)})
.then(function(r){return r.text().then(function(t){if(d.onload)d.onload({status:r.status,responseText:t,response:t,readyState:4});});})
.catch(function(e){if(d.onerror)d.onerror({error:String(e&&e.message||e)});});
},configurable:true,writable:false});}
}catch(_){}})();"#;

fn json_str(s: &str) -> String { serde_json::to_string(s).unwrap_or_else(|_| format!("\"{}\"", s)) }

/// bootstrap connector: patch + origin/secret substitution + shims + olm snippet.
pub fn render_connector(origin: &str, secret: &str) -> String {
    let mut src = patch_connector(&CONNECTOR_SRC);
    let r_base = Regex::new(r"const SERVER_BASE\s*=\s*'[^']*';").unwrap();
    src = r_base.replace(&src, format!("const SERVER_BASE = {};", json_str(origin))).to_string();
    let r_sec = Regex::new(r"const API_SECRET\s*=\s*'[^']*';").unwrap();
    src = r_sec.replace(&src, format!("const API_SECRET  = {};", json_str(secret))).to_string();
    let snippet = olm_snippet(origin);
    format!("{}{}{}{}", *IOS_SHIM, *GM_SANITIZER, src, snippet)
}

pub fn olm_snippet(origin: &str) -> String {
    let prefix = crate::config::api_prefix(&crate::config::secret());
    format!(r#";try{{(function(){{
var _o={o},_p={p};
function _olmu(){{var u='';var w;try{{w=(typeof unsafeWindow!=='undefined')?unsafeWindow:window;}}catch(e){{w=window;}}try{{u=w.SESSION&&w.SESSION.meta&&(w.SESSION.meta.id_user||w.SESSION.meta.username||w.SESSION.meta.name)||'';}}catch(e){{}}if(!u){{try{{u=localStorage.getItem('id_user')||localStorage.getItem('user_id')||localStorage.getItem('olm_user')||localStorage.getItem('username')||'';}}catch(e){{}}}}if(!u){{try{{var el=document.querySelector('.user-name,.username,.account-name,[class*=user-name],[class*=username]');if(el)u=(el.textContent||'').trim();}}catch(e){{}}}}return u;}}
function _show(m){{try{{if(document.getElementById('_olmbn_ov'))return;var d=document.createElement('div');d.id='_olmbn_ov';d.style.cssText='position:fixed;inset:0;z-index:2147483647;background:rgba(127,29,29,.97);color:#fff;display:flex;align-items:center;justify-content:center;padding:24px;font-family:system-ui,sans-serif;';var c=document.createElement('div');c.style.cssText='max-width:420px;text-align:center;background:#7f1d1d;border:2px solid #ef4444;border-radius:14px;padding:28px;box-shadow:0 10px 40px rgba(0,0,0,.5);';var t1=document.createElement('div');t1.textContent='🚫';t1.style.cssText='font-size:42px;margin-bottom:12px';var t2=document.createElement('div');t2.textContent='TÀI KHOẢN OLM ĐÃ BỊ CẤM';t2.style.cssText='font-size:18px;font-weight:800;margin-bottom:10px;color:#fca5a5';var t3=document.createElement('div');t3.textContent=String(m||'');t3.style.cssText='font-size:13px;line-height:1.7;color:#fecaca';c.appendChild(t1);c.appendChild(t2);c.appendChild(t3);d.appendChild(c);(document.documentElement||document.body).appendChild(d);}}catch(e){{}}}}
function _chk(){{var u=_olmu();if(!u)return;try{{fetch(_o+_p+'/olm-check',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{olm_user:u}})}}).then(function(r){{return r.json();}}).then(function(j){{if(j&&j.banned){{_show(j.message||('Tai khoan OLM bi ban'+(j.permanent?' vinh vien':'')+'. Ly do: '+(j.reason||'')));}}}}).catch(function(){{}});}}catch(e){{}}}}
setInterval(_chk,30000);setTimeout(_chk,4000);
}})();}}catch(e)}}"#,
        o = json_str(origin), p = json_str(&prefix))
}

/// watermarkSrc: prepend `var _tlwm="...";` when watermark enabled and key present.
pub fn watermark(src: &str, key: &str, hwid: &str) -> String {
    let st = crate::state::ST.lock().unwrap();
    if !st.flags.watermark || key.is_empty() { return src.to_string(); }
    drop(st);
    let msg = format!("wm:{}:{}", key.trim().to_uppercase(), hwid);
    let wm = &crate::crypto::hmac_hex(crate::config::secret().as_bytes(), msg.as_bytes())[..16];
    format!("var _tlwm=\"{}\";\n{}", wm, src)
}

/// buildModulePayload(token, key, hwid)
pub fn build_module_payload(token: &str, key: &str, hwid: &str) -> Value {
    let src = watermark(&PAYLOAD_SRC, key, hwid);
    let version = crate::config::CFG.lock().unwrap().payload_version;
    crate::crypto::encrypt_answers(&serde_json::json!({"src": src, "v": version}), token, &crate::config::secret())
}

/// buildConnectorPayload(token)
pub fn build_connector_payload(token: &str) -> Value {
    let src = format!("{}{}{}", *IOS_SHIM, *GM_SANITIZER, patch_connector(&CONNECTOR_SRC));
    let version = crate::config::CFG.lock().unwrap().connector_version;
    crate::crypto::encrypt_answers(&serde_json::json!({"src": src, "v": version}), token, &crate::config::secret())
}

pub fn build_loader(origin: &str) -> String {
    let ap = crate::config::api_prefix(&crate::config::secret());
    let tpl = include_str!("../assets/loader.template.js");
    tpl.replace("__ORIGIN__", &json_str(origin))
        .replace("__AP__", &json_str(&ap))
        .replace("__PUBKEY__", &json_str(crate::config::BOOTSTRAP_PUBLIC_KEY))
}

pub fn build_kv_payload(conn_b64: &str) -> String {
    let tpl = include_str!("../assets/kv_payload.template.js");
    tpl.replace("__CONN_B64__", conn_b64)
}
