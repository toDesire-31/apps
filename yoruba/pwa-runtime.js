/* pwa-runtime.js - shared browser runtime for the encrypted offline apps.
   Copied next to every app's index.html by make-pwa.py. Plain code, no private content.
   Provides: unlock screen (once per device), AES-GCM decrypt of the *.enc content files,
   blob: URLs for images and pages, localStorage export/import (sync without internet), service worker. */
(function () {
'use strict';
var SC = document.currentScript;
var APP = SC.getAttribute('data-app') || 'app';
var NAME = SC.getAttribute('data-name') || 'App';
var INC = (SC.getAttribute('data-ls-include') || '').split(',').filter(Boolean);
var EXC = (SC.getAttribute('data-ls-exclude') || '').split(',').filter(Boolean);
var FAB = SC.getAttribute('data-fab') || 'bottom:12px;left:12px';
var enc = new TextEncoder(), dec = new TextDecoder();
var META = null, KEY = null;
var rawSet = Storage.prototype.setItem, rawGet = Storage.prototype.getItem;
var MTK = 'pwa.mt.' + APP;
var MT = {};
try { MT = JSON.parse(rawGet.call(localStorage, MTK) || '{}') || {}; } catch (e) { MT = {}; }
var mtTimer = 0;
function flushMT() { clearTimeout(mtTimer); mtTimer = 0; try { rawSet.call(localStorage, MTK, JSON.stringify(MT)); } catch (e) {} }
function touch(k) { if (String(k).indexOf('pwa.') === 0) return; MT[k] = Date.now(); if (!mtTimer) mtTimer = setTimeout(flushMT, 600); }
addEventListener('pagehide', flushMT);
document.addEventListener('visibilitychange', function () { if (document.visibilityState === 'hidden') flushMT(); });

/* ---------- helpers ---------- */
function b64d(s) { var b = atob(s), u = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
function hex(buf) { var u = new Uint8Array(buf), s = ''; for (var i = 0; i < u.length; i++) s += (u[i] < 16 ? '0' : '') + u[i].toString(16); return s; }
var MIME = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', svg: 'image/svg+xml', gif: 'image/gif', webp: 'image/webp', html: 'text/html;charset=utf-8', json: 'application/json', md: 'text/plain;charset=utf-8', txt: 'text/plain;charset=utf-8', mp3: 'audio/mpeg', m4a: 'audio/mp4' };
function mimeOf(p) { var m = /\.([A-Za-z0-9]+)$/.exec(p); return (m && MIME[m[1].toLowerCase()]) || 'application/octet-stream'; }
function norm(rel, base) {
  try { var u = new URL(rel, 'http://x/' + (base || '')); return decodeURIComponent(u.pathname.slice(1)); } catch (e) { return rel; }
}
function idb() {
  return new Promise(function (res, rej) {
    var r = indexedDB.open('pwa-' + APP, 1);
    r.onupgradeneeded = function () { r.result.createObjectStore('k'); };
    r.onsuccess = function () { res(r.result); }; r.onerror = function () { rej(r.error); };
  });
}
function idbGet() { return idb().then(function (d) { return new Promise(function (res) { var q = d.transaction('k').objectStore('k').get('key'); q.onsuccess = function () { res(q.result || null); }; q.onerror = function () { res(null); }; }); }).catch(function () { return null; }); }
function idbPut(k) { return idb().then(function (d) { return new Promise(function (res) { var t = d.transaction('k', 'readwrite'); if (k) t.objectStore('k').put(k, 'key'); else t.objectStore('k').delete('key'); t.oncomplete = function () { res(true); }; t.onerror = function () { res(false); }; }); }).catch(function () { return false; }); }

/* ---------- crypto ---------- */
function nameFor(path) {
  return crypto.subtle.digest('SHA-256', enc.encode(META.salt + '|' + path)).then(function (h) { return 'c/' + hex(h).slice(0, 32) + '.enc'; });
}
function gunzip(u8) {
  return new Response(new Blob([u8]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
}
function decryptBuf(buf) {
  var u = new Uint8Array(buf), flag = u[0], iv = u.slice(1, 13), ct = u.slice(13);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, KEY, ct).then(function (p) { return flag === 1 ? gunzip(new Uint8Array(p)) : p; });
}
function read(path) {
  return nameFor(path).then(function (n) { return fetch(n); }).then(function (r) { if (!r.ok) throw new Error('missing ' + path); return r.arrayBuffer(); }).then(decryptBuf);
}
function text(path) { return read(path).then(function (b) { return dec.decode(b); }); }
var BLOBS = {};
function blobUrl(path) {
  if (!BLOBS[path]) BLOBS[path] = read(path).then(function (b) { return URL.createObjectURL(new Blob([b], { type: mimeOf(path) })); });
  return BLOBS[path];
}

/* ---------- images: swap relative img sources for decrypted blob: URLs ---------- */
function installImgObserver(doc, base) {
  function fix(img) {
    var s = img.getAttribute('data-pwa-src') || img.getAttribute('src');
    if (!s || /^(blob:|data:|https?:|\/\/)/i.test(s)) return;
    if (img.__pwaSrc === s) return; img.__pwaSrc = s;
    blobUrl(norm(s, base)).then(function (u) { img.removeAttribute('data-pwa-src'); img.__pwaSrc = u; img.setAttribute('src', u); }, function () { img.__pwaSrc = null; });
  }
  function scan(root) {
    if (!root || root.nodeType !== 1) return;
    if (root.tagName === 'IMG') fix(root);
    var l = root.querySelectorAll ? root.querySelectorAll('img[data-pwa-src],img[src]') : [];
    for (var i = 0; i < l.length; i++) fix(l[i]);
  }
  var MO = (doc.defaultView && doc.defaultView.MutationObserver) || MutationObserver;
  new MO(function (ms) {
    ms.forEach(function (m) {
      if (m.type === 'attributes') { if (m.target.tagName === 'IMG') fix(m.target); }
      else for (var i = 0; i < m.addedNodes.length; i++) scan(m.addedNodes[i]);
    });
  }).observe(doc, { childList: true, subtree: true, attributes: true, attributeFilter: ['src', 'data-pwa-src'] });
  scan(doc.documentElement);
}

/* ---------- localStorage change times (for merge) ---------- */
function hookStorage(win) {
  try {
    var P = win.Storage.prototype; if (P.__pwa) return; P.__pwa = 1;
    var si = P.setItem, ri = P.removeItem;
    P.setItem = function (k, v) { var r = si.apply(this, arguments); touch(k); return r; };
    P.removeItem = function (k) { var r = ri.apply(this, arguments); touch(k); return r; };
  } catch (e) {}
}
hookStorage(window);
function prepChild(win, base) { hookStorage(win); installImgObserver(win.document, base); }

/* ---------- pages in iframes ---------- */
var frameTok = 0;
function loadFrame(frame, path, hash) {
  var tok = ++frameTok;
  return text(path).then(function (html) {
    if (tok !== frameTok) return;
    var base = path.replace(/[^\/]*$/, '');
    html = html.replace(/(<img\b[^>]*?\s)src=(["'])(img\/[^"']+)\2/gi, '$1data-pwa-src=$2$3$2');
    var inj = '<script>try{parent.PWA.prepChild(window,' + JSON.stringify(base) + ')}catch(e){}<\/script>';
    html = /<head(?:\s[^>]*)?>/i.test(html) ? html.replace(/<head(?:\s[^>]*)?>/i, function (m) { return m + inj; }) : inj + html;
    var u = URL.createObjectURL(new Blob([html], { type: 'text/html;charset=utf-8' }));
    var old = frame.__pwaUrl; frame.__pwaUrl = u;
    frame.src = u + (hash ? '#' + hash : '');
    if (old) setTimeout(function () { URL.revokeObjectURL(old); }, 15000);
  });
}

/* ---------- UI ---------- */
var CSS = '.pwa-ov{position:fixed;inset:0;z-index:2147483600;background:#0b0b0c;color:#f2f2f2;font:16px/1.45 -apple-system,system-ui,Segoe UI,Arial,sans-serif;display:flex;align-items:center;justify-content:center;padding:calc(20px + env(safe-area-inset-top,0px)) calc(20px + env(safe-area-inset-right,0px)) calc(20px + env(safe-area-inset-bottom,0px)) calc(20px + env(safe-area-inset-left,0px))}' +
  '.pwa-card{width:100%;max-width:380px}.pwa-card h1{font-size:22px;margin:0 0 6px}.pwa-card p{margin:0 0 14px;color:#a9a9ae;font-size:14px}' +
  '.pwa-card input[type=password],.pwa-card input[type=text]{width:100%;box-sizing:border-box;font:inherit;font-size:17px;padding:12px;border-radius:12px;border:1px solid #3a3a3a;background:#1c1c1c;color:#fff}' +
  '.pwa-b{font:inherit;font-weight:600;min-height:44px;padding:0 16px;border-radius:12px;border:1px solid #3a3a3a;background:#2a2a2a;color:#fff;cursor:pointer}.pwa-b.p{background:#5b9bf0;border-color:#5b9bf0;color:#06121f}.pwa-b:disabled{opacity:.5}' +
  '.pwa-err{color:#ff6b61;min-height:20px;font-size:14px;margin:8px 0}' +
  '.pwa-fab{position:fixed;z-index:2147483000;width:34px;height:34px;border-radius:17px;border:1px solid rgba(128,128,128,.45);background:rgba(30,30,30,.55);color:#fff;font-size:17px;line-height:1;padding:0;opacity:.6;cursor:pointer;-webkit-backdrop-filter:blur(6px);backdrop-filter:blur(6px)}.pwa-fab:hover,.pwa-fab:focus-visible{opacity:1}' +
  '.pwa-sh{align-items:flex-end}.pwa-sh .pwa-card{background:#1c1c1c;border:1px solid #3a3a3a;border-radius:18px;padding:18px;max-height:88vh;overflow:auto}.pwa-sh .row{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}.pwa-sh small{color:#a9a9ae;display:block;margin-top:6px}';
function injectCSS() { var s = document.createElement('style'); s.textContent = CSS; document.documentElement.appendChild(s); }
function mk(tag, cls, txt) { var n = document.createElement(tag); if (cls) n.className = cls; if (txt != null) n.textContent = txt; return n; }
function ovl(extra) { var o = mk('div', 'pwa-ov' + (extra ? ' ' + extra : '')); document.documentElement.appendChild(o); return o; }

function deriveKey(pass) {
  return crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']).then(function (base) {
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: b64d(META.salt), iterations: META.iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  });
}
function verify(key) {
  KEY = key;
  return nameFor('__verify__').then(function (n) { return fetch(n); }).then(function (r) { return r.arrayBuffer(); }).then(decryptBuf).then(function (b) { return dec.decode(b) === 'ok'; }).catch(function () { return false; });
}
function unlock(ov) {
  return idbGet().then(function (k) { return k ? verify(k) : false; }).then(function (ok) {
    if (ok) return;
    KEY = null; idbPut(null);
    return new Promise(function (resolve) {
      ov.textContent = '';
      var c = mk('div', 'pwa-card'); c.appendChild(mk('h1', null, NAME)); c.appendChild(mk('p', null, 'Private study content. Enter your passphrase. You only do this once on each device; after that it opens instantly and works offline.'));
      var form = mk('form'); var inp = mk('input'); inp.type = 'password'; inp.autocomplete = 'current-password'; inp.autocapitalize = 'none'; inp.setAttribute('aria-label', 'Passphrase'); inp.name = 'pass';
      var err = mk('div', 'pwa-err'); var b = mk('button', 'pwa-b p', 'Unlock'); b.type = 'submit';
      form.appendChild(inp); form.appendChild(err); form.appendChild(b); c.appendChild(form); ov.appendChild(c); setTimeout(function () { inp.focus(); }, 50);
      form.addEventListener('submit', function (e) {
        e.preventDefault(); var v = inp.value.trim(); if (!v) return; b.disabled = true; err.textContent = 'Unlocking...';
        deriveKey(v).then(verify).then(function (good) {
          if (!good) { KEY = null; b.disabled = false; err.textContent = 'That passphrase did not work.'; inp.select(); return; }
          return idbPut(KEY).then(function () { resolve(); });
        }).catch(function (ex) { b.disabled = false; err.textContent = 'Could not unlock: ' + (ex && ex.message || ex); });
      });
    });
  });
}

/* ---------- export / import ---------- */
function owned(k) {
  if (k.indexOf('pwa.') === 0) return false;
  if (INC.length) return INC.some(function (p) { return k.indexOf(p) === 0; });
  return !EXC.some(function (p) { return k.indexOf(p) === 0; });
}
function ownedKeys() { var o = []; try { for (var i = 0; i < localStorage.length; i++) { var k = localStorage.key(i); if (owned(k)) o.push(k); } } catch (e) {} return o; }
function buildExport() {
  flushMT(); var keys = {};
  ownedKeys().forEach(function (k) { keys[k] = { v: localStorage.getItem(k), t: MT[k] || 0 }; });
  return { kind: 'pwa-progress', v: 1, app: APP, ts: Date.now(), keys: keys };
}
function doExport(msg) {
  var data = buildExport(), n = Object.keys(data.keys).length, d = new Date(), pad = function (x) { return (x < 10 ? '0' : '') + x; };
  var name = APP + '-progress-' + d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + '.json';
  var blob = new Blob([JSON.stringify(data)], { type: 'application/json' });
  var file; try { file = new File([blob], name, { type: 'application/json' }); } catch (e) {}
  function dl() { var a = mk('a'); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 4000); msg('Saved ' + name + ' (' + n + ' items).'); }
  if (file && navigator.canShare && navigator.canShare({ files: [file] })) {
    navigator.share({ files: [file], title: name }).then(function () { msg('Shared ' + name + ' (' + n + ' items).'); }, function (e) { if (e && e.name !== 'AbortError') dl(); });
  } else dl();
}
function isObj(x) { return x && typeof x === 'object' && !Array.isArray(x); }
function eq(a, b) { return JSON.stringify(a) === JSON.stringify(b); }
var RECENT = ['at', 'lastSeen'], BIGGER = ['reps', 'minutes'];
function pickLeaf(a, b) { // both plain objects that differ: pick one when a recency/progress field says so, else undefined
  for (var i = 0; i < RECENT.length; i++) { var f = RECENT[i]; if (a[f] != null && b[f] != null && a[f] !== b[f]) return a[f] > b[f] ? a : b; }
  for (var j = 0; j < BIGGER.length; j++) { var g = BIGGER[j]; if (typeof a[g] === 'number' && typeof b[g] === 'number' && a[g] !== b[g]) return a[g] > b[g] ? a : b; }
  return undefined;
}
function mergeObj(a, b, depth) { // returns {v, conflict}
  var out = {}, conflict = false, keys = {}; Object.keys(a).forEach(function (k) { keys[k] = 1; }); Object.keys(b).forEach(function (k) { keys[k] = 1; });
  Object.keys(keys).forEach(function (k) {
    if (!(k in a)) { out[k] = b[k]; return; } if (!(k in b)) { out[k] = a[k]; return; }
    if (eq(a[k], b[k])) { out[k] = a[k]; return; }
    if (isObj(a[k]) && isObj(b[k])) {
      var p = pickLeaf(a[k], b[k]); if (p) { out[k] = p; return; }
      if (depth < 3) { var m = mergeObj(a[k], b[k], depth + 1); out[k] = m.v; if (m.conflict) conflict = true; return; }
    }
    if (typeof a[k] === 'number' && typeof b[k] === 'number') { out[k] = Math.max(a[k], b[k]); return; }
    conflict = true; out[k] = a[k];
  });
  return { v: out, conflict: conflict };
}
function doImport(file, msg, done) {
  var fr = new FileReader();
  fr.onload = function () {
    var data; try { data = JSON.parse(fr.result); } catch (e) { msg('That file is not a progress export.'); return; }
    if (!data || data.kind !== 'pwa-progress' || !data.keys) { msg('That file is not a progress export.'); return; }
    if (data.app !== APP) { msg('That export is from a different app (' + data.app + ').'); return; }
    flushMT(); var take = 0, same = 0, kept = 0, ask = [];
    Object.keys(data.keys).forEach(function (k) {
      if (!owned(k)) return;
      var r = data.keys[k], rv = r.v, rt = r.t || 0, lv = localStorage.getItem(k), lt = MT[k] || 0;
      if (lv == null) { rawSet.call(localStorage, k, rv); MT[k] = rt || data.ts; take++; return; }
      if (lv === rv) { same++; return; }
      if (/^-?\d+(\.\d+)?$/.test(lv) && /^-?\d+(\.\d+)?$/.test(rv)) { if (+rv > +lv) { rawSet.call(localStorage, k, rv); take++; } else kept++; MT[k] = Math.max(lt, rt); return; }
      var a, b; try { a = JSON.parse(lv); b = JSON.parse(rv); } catch (e) { a = b = null; }
      if (isObj(a) && isObj(b)) {
        var m = mergeObj(a, b, 0);
        if (!m.conflict) { rawSet.call(localStorage, k, JSON.stringify(m.v)); MT[k] = Date.now(); take++; return; }
        if (lt && rt) { if (rt > lt) { rawSet.call(localStorage, k, rv); MT[k] = rt; take++; } else kept++; return; }
        ask.push({ k: k, rv: rv, rt: rt }); return;
      }
      if (lt && rt) { if (rt > lt) { rawSet.call(localStorage, k, rv); MT[k] = rt; take++; } else kept++; return; }
      ask.push({ k: k, rv: rv, rt: rt });
    });
    if (ask.length) {
      var all = ask.length > 4 ? confirm(ask.length + ' items differ and cannot be dated.\nOK = replace them all with the imported values.\nCancel = keep what is on this device.') : null;
      ask.forEach(function (x) {
        var yes = all !== null ? all : confirm('"' + x.k + '" differs.\nOK = replace with the imported value.\nCancel = keep this device\'s value.');
        if (yes) { rawSet.call(localStorage, x.k, x.rv); MT[x.k] = x.rt || Date.now(); take++; } else kept++;
      });
    }
    flushMT();
    msg('Imported: ' + take + ' updated, ' + same + ' identical, ' + kept + ' kept. Reloading...');
    setTimeout(done, 900);
  };
  fr.readAsText(file);
}

function fab() {
  var f = mk('button', 'pwa-fab', '⚙'); f.type = 'button'; f.setAttribute('aria-label', 'Sync and settings'); f.style.cssText = FAB; f.addEventListener('click', sheet);
  var pre = FAB.indexOf('bottom') >= 0 ? 'bottom' : '';
  document.body.appendChild(f);
}
function sheet() {
  var o = ovl('pwa-sh'), c = mk('div', 'pwa-card'); o.appendChild(c);
  c.appendChild(mk('h1', null, 'Sync and offline'));
  c.appendChild(mk('p', null, 'Your progress lives on this device. To move it to another device with no internet, export it here, AirDrop the file, then import it on the other device. Newer answers win.'));
  var st = mk('div', 'pwa-err'); st.style.color = '#8fd3a1'; var msg = function (t) { st.textContent = t; };
  var row = mk('div', 'row');
  var be = mk('button', 'pwa-b p', 'Export progress'); be.type = 'button'; be.addEventListener('click', function () { doExport(msg); });
  var bi = mk('button', 'pwa-b', 'Import progress'); bi.type = 'button';
  var fi = mk('input'); fi.type = 'file'; fi.accept = 'application/json,.json'; fi.style.display = 'none';
  bi.addEventListener('click', function () { fi.click(); });
  fi.addEventListener('change', function () { if (fi.files[0]) doImport(fi.files[0], msg, function () { location.reload(); }); });
  row.appendChild(be); row.appendChild(bi); row.appendChild(fi); c.appendChild(row); c.appendChild(st);
  var row2 = mk('div', 'row');
  var bu = mk('button', 'pwa-b', 'Check for update'); bu.type = 'button';
  bu.addEventListener('click', function () {
    if (!navigator.serviceWorker) { msg('Updates are not available here.'); return; }
    msg('Checking...');
    navigator.serviceWorker.getRegistration().then(function (r) { if (!r) { msg('Offline copy not installed yet.'); return; } return r.update().then(function () { msg('Checked. If a new version was found, close and reopen the app to use it.'); }); }).catch(function () { msg('Could not check (offline?).'); });
  });
  var bl = mk('button', 'pwa-b', 'Lock this device'); bl.type = 'button';
  bl.addEventListener('click', function () { if (confirm('Forget the passphrase on this device? Your progress stays. You will need the passphrase to open the app again.')) idbPut(null).then(function () { location.reload(); }); });
  var bc = mk('button', 'pwa-b', 'Close'); bc.type = 'button'; bc.addEventListener('click', function () { o.remove(); });
  row2.appendChild(bu); row2.appendChild(bl); row2.appendChild(bc); c.appendChild(row2);
  c.appendChild(mk('small', null, 'Content is stored encrypted. Version ' + (META && META.version || '') + '.'));
  o.addEventListener('click', function (e) { if (e.target === o) o.remove(); });
}

/* ---------- boot ---------- */
var readyRes, ready = new Promise(function (r) { readyRes = r; });
function runDeferred() {
  var jobs = [].slice.call(document.querySelectorAll('script[type="application/json"][data-pwa-src]')).map(function (s) { return text(s.getAttribute('data-pwa-src')).then(function (t) { s.textContent = t; }); });
  return Promise.all(jobs).then(function () {
    [].slice.call(document.querySelectorAll('script[type="text/pwa-defer"]')).forEach(function (s) {
      var n = document.createElement('script'); n.textContent = s.textContent; s.parentNode.insertBefore(n, s); s.remove();
    });
  });
}
function boot() {
  injectCSS();
  var ov = ovl(); // hides the page until unlocked
  if (navigator.serviceWorker) navigator.serviceWorker.register('sw.js').catch(function () {});
  if (!window.crypto || !crypto.subtle) { ov.textContent = 'This browser cannot run the encrypted app (needs https).'; return; }
  fetch('meta.json').then(function (r) { return r.json(); }).then(function (m) {
    META = m; return unlock(ov);
  }).then(function () {
    installImgObserver(document, '');
    return runDeferred();
  }).then(function () { ov.remove(); fab(); readyRes(); }).catch(function (e) {
    ov.textContent = ''; var c = mk('div', 'pwa-card'); c.appendChild(mk('h1', null, NAME)); c.appendChild(mk('p', null, 'Could not start: ' + (e && e.message || e) + '. If you have never opened this app online on this device, connect once and reload.'));
    var b = mk('button', 'pwa-b p', 'Reload'); b.type = 'button'; b.addEventListener('click', function () { location.reload(); }); c.appendChild(b); ov.appendChild(c);
  });
}
window.PWA = { ready: ready, read: read, text: text, json: function (p) { return text(p).then(JSON.parse); }, blobUrl: blobUrl, loadFrame: loadFrame, prepChild: prepChild, installImgObserver: installImgObserver,
  fetch: function (p) { return read(p).then(function (b) { return new Response(b, { status: 200, headers: { 'Content-Type': mimeOf(p) } }); }); },
  exportProgress: buildExport };
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
