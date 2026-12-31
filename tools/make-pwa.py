#!/usr/bin/env python3
"""make-pwa.py - build encrypted, offline-capable PWA copies of the study apps.

Usage:  python make-pwa.py [study|yoruba|all]      (default: all)

Needs: Python 3 + the 'cryptography' package (pip install cryptography). Pillow is used for icons if present.
Passphrase: read from C:/Users/akinb/GitHub/_keys/pwa-key.txt (created randomly if missing; never printed).
The source folders are only read. Output goes to <apps>/<app>/ (plain shell + encrypted c/*.enc files).
"""
import base64, gzip, hashlib, hmac, json, os, re, secrets, shutil, sys
from pathlib import Path

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    sys.exit("The 'cryptography' package is missing. Run:  pip install cryptography")

HERE = Path(__file__).resolve().parent
APPS = HERE.parent
KEYFILE = Path(r"C:\Users\akinb\GitHub\_keys\pwa-key.txt")
ITER = 210000
TEXT_EXT = {".html", ".json", ".svg", ".md", ".txt", ".css", ".js"}

PROFILES = {
    "study": {
        "name": "Study App", "short": "Study", "color": "#1f3a5f", "glyph": "S",
        "src": Path(r"C:\Users\akinb\OneDrive\Documents\Nursing School\Study App"),
        "content_globs": ["exams/**/*"],
        "ls_exclude": "yoruba-,pwa.", "fab": "bottom:12px;left:12px",
        # the exam list (inline JSON in the shell) moves into an encrypted file
        "extract_json_script": {"id": "manifest", "file": "manifest.json", "empty": '{"classes":[],"exams":[]}'},
        "defer_marker": "var M; try{ M=JSON.parse(document.getElementById('manifest').textContent)",
        "replace": [
            ("f.setAttribute('data-base',base); f.src=base+(hash?'#'+hash:'');", "f.setAttribute('data-base',base); PWA.loadFrame(f,base,hash);"),
            ("f.src=base+'#'+hash;", "PWA.loadFrame(f,base,hash);"),
            ("function renderMats(){", "function renderMats(){ if(window.PWA){ $('mats').textContent=''; return; }"),
        ],
    },
    "yoruba": {
        "name": "Yoruba Daily", "short": "Yoruba", "color": "#2d6a4f", "glyph": "Y",
        "src": Path(r"C:\Users\akinb\OneDrive\Documents\Yoruba\Yoruba App\dist"),
        "content_globs": ["content.json", "img/**/*", "snd/**/*"],
        "ls_include": "yoruba-", "fab": "bottom:calc(env(safe-area-inset-bottom,0px) + 96px);right:8px",
        "defer_marker": "function lsSave(){try{localStorage.setItem('yoruba-daily-v1'",
        "replace": [
            ("fetch('content.json')", "PWA.fetch('content.json')"),
            ("loading:'lazy',decoding:'async',src:inf.f}", "loading:'lazy',decoding:'async','data-pwa-src':inf.f}"),
            ("setStatus(remote?'Offline: will save later':'Not saving: open in Claude',true);", "setStatus('Saved on this device');"),
            # sounds: every recording is decrypted whole, so none is played straight from its address
            ("e.p=fetch('snd/'+f+'.mp3')", "e.p=PWA.fetch('snd/'+f+'.mp3')"),
            ("return !c&&k===id?'snd/'+id+'.mp3':'';", "return '';"),
            # swipe feed: the photo is a CSS background, which the picture swapper does not see
            ("e.style.backgroundImage=Math.abs(i-F.at)<3?'url(\"'+v.pic.f+'\")':'';",
             "if(Math.abs(i-F.at)<3)PWA.blobUrl(v.pic.f).then(function(u){e.style.backgroundImage='url(\"'+u+'\")';}).catch(function(){});else e.style.backgroundImage='';"),
            # the gear button stays out of the way during a session and in the feed
            (".tabs{position:fixed;", "body.inrun .pwa-fab,body.infeed .pwa-fab{display:none!important}.tabs{position:fixed;"),
        ],
    },
}


def passphrase():
    if KEYFILE.exists():
        p = KEYFILE.read_text(encoding="utf8").strip()
        if p:
            return p
    KEYFILE.parent.mkdir(parents=True, exist_ok=True)
    alpha = "abcdefghjkmnpqrstuvwxyz23456789"
    p = "-".join("".join(secrets.choice(alpha) for _ in range(5)) for _ in range(4))
    KEYFILE.write_text(p + "\n", encoding="utf8")
    print("Created a new passphrase file at", KEYFILE, "(contents not shown).")
    return p


def b64(b): return base64.b64encode(b).decode()


def derive(pw, salt):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(pw.encode("utf8"))


def seal(aes, ivkey, path, data):
    """flag byte (1=gzip) + 12-byte IV + AES-GCM ciphertext. IV is derived from path+plaintext so a rebuild of
    unchanged content gives identical bytes (git-friendly); the same IV is never used for different plaintext."""
    flag = 0
    if Path(path).suffix.lower() in TEXT_EXT:
        data = gzip.compress(data, 9, mtime=0); flag = 1
    iv = hmac.new(ivkey, path.encode() + b"\0" + data, hashlib.sha256).digest()[:12]
    return bytes([flag]) + iv + aes.encrypt(iv, data, None)


def icon(path, size, color, glyph):
    try:
        from PIL import Image, ImageDraw, ImageFont
        im = Image.new("RGB", (size, size), color)
        d = ImageDraw.Draw(im)
        f = None
        for name in ("arialbd.ttf", "arial.ttf", "DejaVuSans-Bold.ttf"):
            try: f = ImageFont.truetype(name, int(size * 0.6)); break
            except Exception: pass
        if f is None: f = ImageFont.load_default()
        b = d.textbbox((0, 0), glyph, font=f)
        d.text(((size - (b[2] - b[0])) / 2 - b[0], (size - (b[3] - b[1])) / 2 - b[1]), glyph, fill="white", font=f)
        im.save(path)
    except ImportError:
        import struct, zlib
        r, g, bl = (int(color[i:i + 2], 16) for i in (1, 3, 5))
        raw = b"".join(b"\0" + bytes([r, g, bl]) * size for _ in range(size))
        ch = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
        path.write_bytes(b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)) + ch(b"IDAT", zlib.compress(raw)) + ch(b"IEND", b""))


def patch_shell(html, prof, app):
    content = {}
    ex = prof.get("extract_json_script")
    if ex:
        pat = re.compile(r'<script type="application/json" id="%s">(.*?)</script>' % re.escape(ex["id"]), re.S)
        m = pat.search(html)
        if not m: sys.exit("shell patch failed: manifest script not found")
        content[ex["file"]] = m.group(1).encode("utf8")
        html = html[:m.start()] + '<script type="application/json" id="%s" data-pwa-src="%s">%s</script>' % (ex["id"], ex["file"], ex["empty"]) + html[m.end():]
    for old, new in prof.get("replace", []):
        if old not in html: sys.exit("shell patch failed, text not found: " + old[:60])
        html = html.replace(old, new)
    # defer the main script until after unlock
    idx = html.find(prof["defer_marker"])
    if idx < 0: sys.exit("shell patch failed: defer marker not found")
    s = html.rfind("<script>", 0, idx)
    if s < 0: sys.exit("shell patch failed: script tag not found")
    html = html[:s] + '<script type="text/pwa-defer">' + html[s + len("<script>"):]
    # head additions
    attrs = 'data-app="%s" data-name="%s"' % (app, prof["name"])
    if prof.get("ls_include"): attrs += ' data-ls-include="%s"' % prof["ls_include"]
    if prof.get("ls_exclude"): attrs += ' data-ls-exclude="%s"' % prof["ls_exclude"]
    attrs += ' data-fab="%s"' % prof["fab"]
    head = ('<meta charset="utf-8">\n<script src="pwa-runtime.js" %s></script>\n' % attrs)
    if not re.search(r'<meta[^>]+name="viewport"', html):
        head += '<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">\n'
    head += ('<link rel="manifest" href="manifest.webmanifest">\n<link rel="icon" type="image/png" href="icon-192.png">\n'
             '<link rel="apple-touch-icon" href="apple-touch-icon.png">\n<meta name="theme-color" content="%s">\n'
             '<meta name="apple-mobile-web-app-capable" content="yes">\n<meta name="mobile-web-app-capable" content="yes">\n'
             '<meta name="apple-mobile-web-app-status-bar-style" content="default">\n<meta name="apple-mobile-web-app-title" content="%s">\n') % (prof["color"], prof["short"])
    if re.search(r"<head(?:\s[^>]*)?>", html, re.I):
        html = re.sub(r"(<head(?:\s[^>]*)?>)", lambda m: m.group(1) + "\n" + head, html, count=1, flags=re.I)
    else:
        html = re.sub(r"(<html[^>]*>)", lambda m: m.group(1) + "\n<head>\n" + head + "</head>", html, count=1, flags=re.I) \
            if re.search(r"<html", html, re.I) else "<!doctype html><html><head>\n" + head + "</head>" + html + "</html>"
    return html, content


def build(app):
    prof = PROFILES[app]
    src, out = prof["src"], APPS / app
    pw = passphrase()
    old_meta = out / "meta.json"
    salt = None
    if old_meta.exists():  # keep the salt so unchanged files stay byte-identical between rebuilds
        try: salt = base64.b64decode(json.loads(old_meta.read_text())["salt"])
        except Exception: salt = None
    if not salt: salt = secrets.token_bytes(16)
    saltb64 = b64(salt)
    key = derive(pw, salt)
    aes = AESGCM(key)
    ivkey = hashlib.sha256(key + b"iv").digest()
    if out.exists(): shutil.rmtree(out)
    (out / "c").mkdir(parents=True)

    shell_html, content = patch_shell((src / "index.html").read_text(encoding="utf8"), prof, app)
    for g in prof["content_globs"]:
        for p in sorted(src.glob(g)):
            if p.is_file():
                content[p.relative_to(src).as_posix()] = p.read_bytes()
    content["__verify__"] = b"ok"

    files = []
    for path, data in content.items():
        name = "c/" + hashlib.sha256((saltb64 + "|" + path).encode()).hexdigest()[:32] + ".enc"
        (out / name).write_bytes(seal(aes, ivkey, path, data))
        files.append(name)

    (out / "index.html").write_text(shell_html, encoding="utf8")
    shutil.copy(HERE / "pwa-runtime.js", out / "pwa-runtime.js")
    icon(out / "icon-192.png", 192, prof["color"], prof["glyph"])
    icon(out / "icon-512.png", 512, prof["color"], prof["glyph"])
    icon(out / "apple-touch-icon.png", 180, prof["color"], prof["glyph"])
    (out / "manifest.webmanifest").write_text(json.dumps({
        "name": prof["name"], "short_name": prof["short"], "start_url": "./", "scope": "./", "display": "standalone",
        "theme_color": prof["color"], "background_color": "#0b0b0c",
        "icons": [{"src": "icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
                  {"src": "icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
                  {"src": "apple-touch-icon.png", "sizes": "180x180", "type": "image/png"}]}, indent=1), encoding="utf8")

    shell_files = ["index.html", "pwa-runtime.js", "manifest.webmanifest", "icon-192.png", "icon-512.png", "apple-touch-icon.png"]
    h = hashlib.sha256()
    for n in sorted(shell_files + files):
        h.update(n.encode()); h.update((out / n).read_bytes())
    version = h.hexdigest()[:10]
    (out / "meta.json").write_text(json.dumps({"v": 1, "app": app, "salt": saltb64, "iter": ITER, "alg": "AES-GCM/PBKDF2-SHA256", "version": version}), encoding="utf8")
    precache = ["./"] + shell_files + ["meta.json"] + files
    (out / "sw.js").write_text(SW % {"cache": "%s-%s" % (app, version), "prefix": app + "-", "files": json.dumps(precache)}, encoding="utf8")
    total = sum(f.stat().st_size for f in out.rglob("*") if f.is_file())
    print("%s: %d encrypted files, %.1f MB, version %s" % (app, len(files), total / 1048576, version))


SW = """// Generated by make-pwa.py. Cache-first; every file (including the encrypted ones) is precached on first visit.
const CACHE = '%(cache)s';
const PREFIX = '%(prefix)s';
const FILES = %(files)s;
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(FILES.map(f => new Request(f, {cache: 'reload'})))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith(PREFIX) && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== location.origin || req.headers.has('range')) return;
  e.respondWith(caches.open(CACHE).then(c => c.match(req, {ignoreSearch: true}).then(hit => hit || fetch(req).catch(() => req.mode === 'navigate' ? c.match('./index.html') : Response.error()))));
});
"""

if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    for a in (PROFILES if which == "all" else [which]):
        if a not in PROFILES: sys.exit("unknown app " + a)
        build(a)
