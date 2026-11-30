// ==UserScript==
// @name         GOD MODE v10.1 Loader (iOS no-leak, fetch-based)
// @namespace    godmode.v9
// @version      10.3
// @description  v10.3 iOS-first: retry 8 lan + backoff mang yeu; ban thi bi revoked (xoa du lieu client); bridge cuc bo, KHONG gan window.GM_*
// @match        *://*.olm.vn/*
// @match        *://olm.vn/*
// @run-at       document-end
// @grant        none
// ==/UserScript==
;(function(){
  var SERVER_BASE = __ORIGIN__;
  var API_PREFIX = __AP__;
  var BOOT_KEY = __PUBKEY__;
  function _err(m){ try{ var d=document.createElement('div'); d.style.cssText='position:fixed;top:10px;left:10px;z-index:2147483647;background:#7f1d1d;color:#fff;padding:10px 14px;border-radius:8px;font:12px/1.5 monospace;max-width:85%'; d.textContent='GOD MODE: '+(m||''); (document.documentElement||document.body).appendChild(d); setTimeout(function(){try{d.remove();}catch(_){}},8000); }catch(_){} }
  function _b64dec(b64){ var bin=atob(b64); var bytes=new Uint8Array(bin.length); for(var i=0;i<bin.length;i++) bytes[i]=bin.charCodeAt(i); return bytes.buffer; }
  function _gmXhr(d){ d=d||{}; try{ var ctrl=(typeof AbortController!=='undefined')?new AbortController():null; var tmo=setTimeout(function(){if(ctrl)try{ctrl.abort();}catch(_){}}, d.timeout||20000); var opts={method:d.method||'GET',headers:d.headers||{}}; if(ctrl)opts.signal=ctrl.signal; if(d.data!==undefined&&d.data!==null)opts.body=d.data; fetch(d.url,opts).then(function(r){clearTimeout(tmo);return r.text().then(function(t){return{s:r.status,t:t};});}).then(function(o){if(d.onload)d.onload({status:o.s,responseText:o.t,response:o.t,readyState:4});}).catch(function(e){clearTimeout(tmo);if(d.onerror)d.onerror({error:String(e&&e.message||e)});}); }catch(e){ if(d.onerror)d.onerror({error:String(e&&e.message||e)}); } }
  function _gmStyle(css){ try{ var st=document.createElement('style'); st.textContent=css; (document.head||document.documentElement).appendChild(st); }catch(_){} }
  try{}catch(_){}
  var __uw=(typeof unsafeWindow!=='undefined')?unsafeWindow:window