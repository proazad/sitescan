#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SiteScan
Defensive, non-destructive website audit for sites YOU own or have permission to test.
Stdlib only - works in Termux:  python sitescan.py
"""
import sys, os, re, ssl, socket, time, json, argparse, getpass, secrets, warnings
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin, quote, parse_qsl
from urllib.request import Request, urlopen, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError

UA = "SiteScan/1.3.1 (+defensive pro audit; authorised sites only)"
TIMEOUT = 12
findings = []  # dicts: sev, title, detail, fix, category
passes = []
google_results = {}
pages_crawled = 0
TARGET_HOST = ""
AUTH_COOKIE = ""  # in-memory only, never stored/logged/reported
inventory = {k: set() for k in ("pages","forms","inputs","parameters","api_endpoints",
             "external_domains","cookies","auth_pages","js_files","graphql_endpoints")}

def owasp_for(title, category=""):
    t = (title + " " + category).lower()
    if any(k in t for k in ("cors","csrf","origin","clickjacking","header","hsts","csp","content-security","referrer","permissions","x-")):
        return "A05:2021 Security Misconfiguration"
    if any(k in t for k in ("sensitive","exposed","accessible","directory","source map","secret","api key","private key",".env",".git","backup","jwt","cookie")):
        return "A01:2021 Broken Access Control / A02 Cryptographic Failures"
    if any(k in t for k in ("tls","certificate","https","mixed","cipher")):
        return "A02:2021 Cryptographic Failures"
    if any(k in t for k in ("login","password","rate-limit","lockout","auth","session")):
        return "A07:2021 Identification and Authentication Failures"
    if any(k in t for k in ("reflect","canary","eval","inline handler","javascript:","xss","redirect","host-header","host header")):
        return "A03:2021 Injection / XSS (canary evidence only)"
    if any(k in t for k in ("outdated","library","wordpress","version disclosed","jquery","bootstrap")):
        return "A06:2021 Vulnerable and Outdated Components"
    if any(k in t for k in ("spf","dmarc","caa","dns","subdomain","takeover","email")):
        return "A05:2021 Security Misconfiguration (DNS/email)"
    if any(k in t for k in ("method","graphql","api","server","trace","put","delete")):
        return "A05:2021 Security Misconfiguration / API exposure"
    if any(k in t for k in ("safe browsing","malware","phishing")):
        return "A08:2021 Software and Data Integrity Failures"
    return "A04:2021 Insecure Design / general hardening"

def add(sev, title, detail="", fix="", category="General"):
    findings.append(dict(sev=sev, title=title, detail=detail, evidence=detail, fix=fix,
                         category=category, owasp=owasp_for(title, category),
                         retest="Fix, redeploy, then re-run SiteScan Pro Audit on the same URL and confirm this finding is gone."))

def ok(title):
    passes.append(title)

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def fetch(url, method="GET", headers=None, follow=True, data=None, timeout=None, max_bytes=600_000):
    r = _fetch_once(url, method, headers, follow, data, timeout, max_bytes)
    # Retry once on network failure or empty 200 body (flaky proxy/CDN)
    if method == "GET" and (r["status"] == 0 or (r["status"] == 200 and not r["body"])):
        time.sleep(0.8)
        r2 = _fetch_once(url, method, headers, follow, data, timeout, max_bytes)
        if r2["status"] != 0 and (r2["body"] or not r["body"]):
            return r2
    return r

def _fetch_once(url, method="GET", headers=None, follow=True, data=None, timeout=None, max_bytes=600_000):
    h = {"User-Agent": UA, "Accept": "*/*"}
    if headers: h.update(headers)
    if AUTH_COOKIE and TARGET_HOST and urlparse(url).hostname == TARGET_HOST:
        h.setdefault("Cookie", AUTH_COOKIE)
    req = Request(url, headers=h, method=method, data=data)
    opener = build_opener() if follow else build_opener(NoRedirect)
    t0 = time.time()
    try:
        with opener.open(req, timeout=timeout or TIMEOUT) as r:
            try:
                body = r.read(max_bytes) if method in ("GET", "POST") else b""
            except Exception as e:
                body = getattr(e, "partial", b"") or b""
            return dict(status=r.status, headers=dict(r.headers), body=body,
                        set_cookies=(r.headers.get_all("Set-Cookie") or []),
                        final=r.geturl(), time=time.time()-t0)
    except HTTPError as e:
        try: body = e.read(200_000)
        except Exception: body = b""
        return dict(status=e.code, headers=dict(e.headers or {}), body=body,
                    set_cookies=((e.headers.get_all("Set-Cookie") or []) if e.headers else []),
                    final=url, time=time.time()-t0)
    except Exception as e:
        return dict(status=0, headers={}, body=b"", set_cookies=[], final=url,
                    time=time.time()-t0, error=str(e))

def hdr(headers, name):
    for k, v in headers.items():
        if k.lower() == name.lower(): return v
    return None

# ---------- DNS (stdlib, DNS-over-HTTPS) ----------
def dns_query(name, rtype):
    try:
        u = "https://dns.google/resolve?name=" + quote(name) + "&type=" + rtype
        r = fetch(u, headers={"Accept": "application/dns-json"})
        data = json.loads(r["body"].decode("utf-8", "ignore"))
        return [a.get("data", "").strip('"') for a in data.get("Answer", [])]
    except Exception:
        return []

def dns_txt(name):
    return dns_query(name, "TXT")

# ---------- Checks ----------
def check_tls(host):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                ver = ss.version()
                cipher = ss.cipher()
        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        if days < 0:
            add("CRITICAL", "TLS certificate expired", f"expired {exp.date()}", "Renew the certificate now (e.g. Let's Encrypt / Cloudflare).")
        elif days < 21:
            add("HIGH", "TLS certificate expiring soon", f"{days} days left ({exp.date()})", "Enable auto-renewal.")
        else:
            ok(f"TLS certificate valid ({days} days left)")
        if ver in ("TLSv1", "TLSv1.1", "SSLv3"):
            add("HIGH", f"Old TLS version {ver}", "", "Disable TLS below 1.2.")
        else:
            ok(f"TLS version {ver}")
        # issuer
        issuer = dict(x[0] for x in cert.get("issuer", []))
        ok(f"Certificate issuer: {issuer.get('organizationName','?')}")
        if cipher:
            ok(f"TLS cipher: {cipher[0]} ({cipher[2]} bits)")
            if cipher[2] and cipher[2] < 128:
                add("HIGH", "Weak TLS cipher", str(cipher), "Use modern TLS ciphers only.", "TLS")
        sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
        if sans:
            ok("Certificate covers (SAN): " + ", ".join(sans[:12]))
        # Old TLS probe (handshake only, no data sent).
        # Python deprecates the TLSv1/TLSv1_1 enum members themselves, so
        # merely reading/assigning them emits DeprecationWarning spam in
        # Termux. Suppress only that warning, only around this probe -
        # the probe itself is intentional: we are checking the *server*
        # does not still accept these old versions.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            tls_versions = getattr(ssl, "TLSVersion", None)
            old_versions = (("TLS 1.0", tls_versions and tls_versions.TLSv1),
                            ("TLS 1.1", tls_versions and tls_versions.TLSv1_1))
            for name, ver_const in old_versions:
                if not ver_const:
                    continue
                try:
                    c2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    c2.check_hostname = False
                    c2.verify_mode = ssl.CERT_NONE
                    c2.minimum_version = ver_const
                    c2.maximum_version = ver_const
                    with socket.create_connection((host, 443), timeout=6) as s2:
                        with c2.wrap_socket(s2, server_hostname=host):
                            add("MEDIUM", f"Old {name} still accepted", "", "Disable TLS below 1.2.", "TLS")
                except Exception:
                    pass
    except Exception as e:
        # Behind a proxy/VPN direct TLS may fail while HTTPS works fine.
        if os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY"):
            add("LOW", "TLS certificate could not be checked directly (proxy/VPN)", str(e), "Re-run without proxy to verify certificate expiry.")
        else:
            add("HIGH", "TLS/HTTPS connection problem", str(e), "Install a valid certificate and force HTTPS.")


# ---------- Attack-surface inventory + JS analysis (passive) ----------
SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}\b")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Generic secret assignment", re.compile(r"(?i)(?:api[_-]?key|client[_-]?secret|access[_-]?token)\s*[:=]\s*[\"']([0-9A-Za-z_\-]{16,})[\"']")),
]
def _mask(v):
    v = str(v)
    return (v[:4] + "..." + v[-2:]) if len(v) > 8 else "***"

def note_cookies(resp, where=""):
    for c in (resp.get("set_cookies") or []):
        name = c.split("=", 1)[0].strip()
        flags = [f for f in ("Secure", "HttpOnly", "SameSite") if f.lower() in c.lower()]
        inventory["cookies"].add(f"{name} ({', '.join(flags) if flags else 'no flags'})")
        if re.search(r"eyJ[0-9A-Za-z_\-]+\.[0-9A-Za-z_\-]+\.", c):
            add("LOW", f"JWT-looking token in cookie '{name}'", f"{where} value masked: {_mask(c.split('=',1)[1].split(';')[0])}",
                "Keep JWTs HttpOnly+Secure+SameSite, short expiry, strong signing key; never alg=none.", "Pro audit")

def scan_js_text(source, text):
    for m in re.finditer(r"""(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?|\$\.ajax|XMLHttpRequest)[^\"'\n]{0,40}[\"']([^\"']+)[\"']""", text):
        u = m.group(1)
        if u.startswith("/") or "/api" in u or "graphql" in u.lower():
            inventory["api_endpoints"].add(u[:160])
    for m in re.finditer(r"""[\"']((?:/api/|/v\d+/|/graphql)[^\"'\s<>]{0,140})[\"']""", text):
        inventory["api_endpoints"].add(m.group(1)[:160])
    for label, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(1) if m.lastindex else m.group(0)
            # Skip obvious placeholders / public IDs
            if re.search(r"(?i)example|placeholder|your[-_]|xxxx|test", val):
                continue
            add("HIGH", f"Possible secret in client code: {label}",
                f"{source} masked value {_mask(val)} (full value never printed)",
                "Remove from client code, rotate the secret, keep secrets server-side only.", "Pro audit")
            break
    if re.search(r"""alg["']?\s*[:=]\s*["']none["']""", text, re.I):
        add("HIGH", "JWT alg=none pattern in client code", source,
            "Reject alg=none server-side; verify signature with a fixed strong algorithm.", "Pro audit")
    if re.search(r"localStorage\.(?:setItem|getItem)\s*\(\s*[\"'][^\"']*(?:token|jwt|auth)", text, re.I):
        add("MEDIUM", "Auth token handled in localStorage (JS hint)", source,
            "Prefer HttpOnly+Secure+SameSite cookies; localStorage tokens are readable by any XSS.", "Pro audit")
    if re.search(r"eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]*", text):
        add("MEDIUM", "JWT-looking token embedded in client code", source + " (masked)",
            "Remove embedded tokens, rotate if real, issue short-lived tokens server-side.", "Pro audit")

def scan_html_inventory(url, html, host):
    inventory["pages"].add(url)
    if re.search(r"(login|signin|sign-in|/admin|dashboard)", url, re.I) or \
       re.search(r'type\s*=\s*["\']password["\']', html, re.I):
        inventory["auth_pages"].add(url)
    for form in re.findall(r"<form\b[^>]*>.*?</form>", html, re.I | re.S):
        tag = re.match(r"<form\b[^>]*>", form, re.I).group(0)
        am = re.search(r'action\s*=\s*["\']([^"\']*)', tag, re.I)
        mm = re.search(r'method\s*=\s*["\']([^"\']*)', tag, re.I)
        action = urljoin(url, am.group(1)) if am and am.group(1) else url
        inventory["forms"].add(f"{(mm.group(1) if mm else 'GET').upper()} {action}")
        for inp in re.findall(r"<(?:input|textarea|select)\b[^>]*>", form, re.I):
            nm = re.search(r'name\s*=\s*["\']([^"\']+)', inp, re.I)
            tp = re.search(r'type\s*=\s*["\']([^"\']+)', inp, re.I)
            if nm:
                inventory["inputs"].add(f"{nm.group(1)} ({tp.group(1) if tp else 'text'}) @ {action}")
    for href in re.findall(r'(?:href|src|action)\s*=\s*["\']([^"\']+)', html, re.I):
        full = urljoin(url, href)
        pu = urlparse(full)
        if pu.hostname and pu.hostname != host:
            inventory["external_domains"].add(pu.hostname)
        for k, _v in parse_qsl(pu.query):
            inventory["parameters"].add(f"{k} @ {pu.scheme}://{pu.netloc}{pu.path}")
        if "/api/" in pu.path or "graphql" in pu.path.lower():
            inventory["api_endpoints"].add(full[:160])
    for src in re.findall(r'<script[^>]+src\s*=\s*["\']([^"\']+)', html, re.I):
        inventory["js_files"].add(urljoin(url, src))
    # inline script endpoint/secret hints (passive read only)
    for block in re.findall(r"<script\b[^>]*>(.*?)</script>", html, re.I | re.S):
        if block.strip():
            scan_js_text(url + " (inline script)", block[:200000])

# ---------- Deep crawl (same-site, polite, capped) ----------
SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|webp|svg|ico|css|js|mjs|woff2?|ttf|eot|pdf|zip|gz|mp4|mp3|xml|json|txt)(\?|$)", re.I)
LIB_RULES = [
    ("jQuery", re.compile(r"jquery[-./](\d+)\.(\d+)\.(\d+)", re.I), (3, 5, 0)),
    ("Bootstrap", re.compile(r"bootstrap[-./](\d+)\.(\d+)\.(\d+)", re.I), (4, 6, 0)),
    ("AngularJS", re.compile(r"angular[-./](\d+)\.(\d+)\.(\d+)", re.I), (1, 8, 0)),
    ("Lodash", re.compile(r"lodash[-./](\d+)\.(\d+)\.(\d+)", re.I), (4, 17, 21)),
    ("Moment.js", re.compile(r"moment[-./](\d+)\.(\d+)\.(\d+)", re.I), (2, 29, 4)),
    ("Vue", re.compile(r"vue[-./](\d+)\.(\d+)\.(\d+)", re.I), (2, 7, 0)),
]

def clean_url(u):
    p = urlparse(u)
    return f"{p.scheme}://{p.netloc}{p.path or '/'}"

def deep_crawl(base, host, home_body, max_pages=30):
    global pages_crawled
    queue, seen = [], set()
    def enqueue(u):
        pu0 = urlparse(u)
        for k, _v in parse_qsl(pu0.query):
            inventory["parameters"].add(f"{k} @ {pu0.scheme}://{pu0.netloc}{pu0.path}")
        u = clean_url(u)
        p = urlparse(u)
        if p.hostname != host or SKIP_EXT.search(p.path):
            return
        if re.search(r"(logout|signout|delete|remove|unsubscribe)", p.path, re.I):
            return
        if u not in seen and u not in queue:
            queue.append(u)
    # Sitemap first
    try:
        sm = fetch(base + "/sitemap.xml", timeout=10)
        if sm["status"] == 200:
            for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sm["body"].decode("utf-8", "ignore")):
                enqueue(loc)
    except Exception:
        pass
    enqueue(base + "/")
    for href in re.findall(r'href\s*=\s*["\']([^"\']+)', home_body, re.I):
        enqueue(urljoin(base + "/", href))

    agg = {}  # key -> [count, example]
    def hit(key, example=""):
        c = agg.setdefault(key, [0, example])
        c[0] += 1
        if not c[1]:
            c[1] = example
    ext_scripts, libs_seen = set(), set()
    broken = []
    while queue and pages_crawled < max_pages:
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        r = fetch(url, timeout=10)
        if r["status"] == 0:  # one retry before calling it broken
            time.sleep(1)
            r = fetch(url, timeout=15)
        pages_crawled += 1
        time.sleep(0.3)  # polite rate
        if r["status"] >= 400:
            broken.append(f"{url} ({r['status']})")
            continue
        if r["status"] == 0:
            hit("unreachable_page", url)
            continue
        html = r["body"].decode("utf-8", "ignore")
        note_cookies(r, url)
        scan_html_inventory(url, html, host)
        ctype = (hdr(r["headers"], "Content-Type") or "").lower()
        if "html" not in ctype and "<html" not in html[:2000].lower():
            continue
        if len(html) < 500 or "</head>" not in html.lower():
            continue  # empty/truncated response - do not false-flag title/meta
        if not hdr(r["headers"], "Strict-Transport-Security"):
            hit("no_hsts_page", url)
        if len(r["body"]) > 500_000:
            hit("large_page", f"{url} {len(r['body'])//1024}KB")
        if r["time"] > 3:
            hit("slow_page", f"{url} {r['time']:.1f}s")
        if re.search(r'(?:src|href)\s*=\s*["\']http://', html, re.I):
            hit("mixed", url)
        if not re.search(r"<title[^>]*>[\s\S]*?\S[\s\S]*?</title>", html, re.I):
            hit("no_title", url)
        meta_tags = re.findall(r"<meta\b[^>]*>", html, re.I)
        if not any(re.search(r'name\s*=\s*["\']description["\']', t, re.I) and
                   re.search(r'content\s*=\s*["\']\S', t, re.I) for t in meta_tags):
            hit("no_meta_desc", url)
        imgs = re.findall(r"<img\b[^>]*>", html, re.I)
        no_alt = [i for i in imgs if not re.search(r'alt\s*=\s*["\']\S', i, re.I)]
        if no_alt:
            hit("img_no_alt", f"{url} ({len(no_alt)}/{len(imgs)} images)")
        if re.search(r'\son(click|load|error|mouseover|submit|focus)\s*=', html, re.I):
            hit("inline_handler", url)
        if re.search(r'href\s*=\s*["\']javascript:', html, re.I):
            hit("js_href", url)
        if re.search(r"\beval\s*\(|document\.write\s*\(", html):
            hit("eval_pattern", url)
        # Forms
        for form in re.findall(r"<form\b[^>]*>.*?</form>", html, re.I | re.S):
            tag = re.match(r"<form\b[^>]*>", form, re.I).group(0)
            action_m = re.search(r'action\s*=\s*["\']([^"\']*)', tag, re.I)
            action = urljoin(url, action_m.group(1)) if action_m and action_m.group(1) else url
            if action.startswith("http://"):
                hit("form_http", f"{url} -> {action}")
            if re.search(r'type\s*=\s*["\']password["\']', form, re.I):
                if not re.search(r'autocomplete\s*=\s*["\'](current-password|new-password)["\']', form, re.I):
                    hit("pw_no_autocomplete", url)
                if not action.startswith("https://"):
                    hit("pw_form_not_https", url)
        # External scripts + library versions
        for src in re.findall(r'<script[^>]+src\s*=\s*["\']([^"\']+)', html, re.I):
            full = urljoin(url, src)
            sp = urlparse(full)
            if sp.hostname and sp.hostname != host:
                ext_scripts.add(sp.hostname)
            for lib, rx, min_ver in LIB_RULES:
                m = rx.search(full)
                if m:
                    ver = tuple(int(x) for x in m.groups())
                    key = f"{lib} {'.'.join(map(str, ver))}"
                    if ver < min_ver and key not in libs_seen:
                        libs_seen.add(key)
                        add("MEDIUM", f"Outdated JavaScript library: {key}", url,
                            f"Update {lib} to {'.'.join(map(str, min_ver))} or newer (known XSS/bugs in old versions).", "Deep scan")
        # Discover more same-site links
        for href in re.findall(r'href\s*=\s*["\']([^"\']+)', html, re.I):
            if len(seen) + len(queue) < max_pages * 3:
                enqueue(urljoin(url, href))

    # Fetch up to 10 same-site JS files (passive read): endpoints, secrets, source maps
    js_same = [u for u in sorted(inventory["js_files"]) if urlparse(u).hostname == host][:10]
    for ju in js_same:
        jr = fetch(ju, timeout=10, max_bytes=400_000)
        if jr["status"] == 200:
            scan_js_text(ju, jr["body"].decode("utf-8", "ignore"))
        mr = fetch(ju + ".map", method="HEAD", follow=False, timeout=8)
        if mr["status"] == 200:
            add("MEDIUM", "JavaScript source map publicly accessible", ju + ".map",
                "Remove .map files from production or restrict access; they reveal original source.", "Pro audit")
        time.sleep(0.2)
    if js_same:
        ok(f"JavaScript files analysed (passive): {len(js_same)}")
    ok(f"Deep crawl: {pages_crawled} same-site pages checked")
    if ext_scripts:
        ok("External script domains: " + ", ".join(sorted(ext_scripts)[:10]))
    if broken:
        add("MEDIUM", f"Broken internal links/pages ({len(broken)})", "; ".join(broken[:5]),
            "Fix or remove broken links (bad for users and SEO).", "Deep scan")
    else:
        ok("No broken internal pages found in crawl")
    rules = [
        ("mixed", "MEDIUM", "Mixed content on crawled pages", "Load all resources over HTTPS."),
        ("form_http", "HIGH", "Form submits over HTTP (crawled page)", "Change form action to HTTPS."),
        ("pw_form_not_https", "CRITICAL", "Password form not over HTTPS (crawled page)", "Serve password forms only over HTTPS."),
        ("pw_no_autocomplete", "LOW", "Password field missing autocomplete", 'Add autocomplete="current-password".'),
        ("inline_handler", "LOW", "Inline event handlers (onclick= etc.)", "Move JS to files; helps CSP block XSS."),
        ("js_href", "LOW", "javascript: links found", "Use buttons + addEventListener instead."),
        ("eval_pattern", "MEDIUM", "eval()/document.write() pattern in page", "Remove eval/document.write; they enable XSS."),
        ("no_title", "LOW", "Pages missing <title>", "Add a unique title to every page (SEO)."),
        ("no_meta_desc", "LOW", "Pages missing meta description", "Add meta description to every page (SEO)."),
        ("img_no_alt", "LOW", "Images missing alt text", "Add alt text (accessibility + SEO)."),
        ("large_page", "LOW", "Large pages (>500KB HTML)", "Compress, paginate, lazy-load."),
        ("slow_page", "LOW", "Slow pages (>3s response)", "Use CDN/cache, optimise server."),
        ("no_hsts_page", "LOW", "Some pages missing HSTS header", "Send HSTS on every response."),
        ("unreachable_page", "LOW", "Pages unreachable during crawl (timeout, not proven broken)", "Check these pages load; may be slow server."),
    ]
    for key, sev, title, fix in rules:
        if key in agg:
            add(sev, f"{title} ({agg[key][0]} page(s))", agg[key][1], fix, "Deep scan")


# ---------- Pro Audit benign probes (canary only, no exploitation) ----------
def pro_checks(base, host):
    canary = "sscan" + secrets.token_hex(4)
    # 1) Reflected canary in discovered + common search parameters
    targets = []
    for item in sorted(inventory["parameters"]):
        if " @ " in item:
            k, u = item.split(" @ ", 1)
            if urlparse(u).hostname == host:
                targets.append((u, k))
    for k in ("q", "search", "query", "s", "keyword"):
        targets.append((base + "/", k))
    for sp in ("/search/", "/search"):
        targets.append((base + sp, "q"))
    seen_t, probes = set(), 0
    reflected, raw_reflected = [], []
    for u, k in targets:
        if (u, k) in seen_t or probes >= 20:
            continue
        seen_t.add((u, k)); probes += 1
        marker = f'{canary}<>"\''
        sep = "&" if "?" in u else "?"
        r = fetch(f"{u}{sep}{quote(k)}={quote(marker, safe='')}", timeout=10)
        body = r["body"].decode("utf-8", "ignore")
        if marker in body:
            raw_reflected.append(f"{u}?{k}=")
        elif canary in body:
            reflected.append(f"{u}?{k}=")
        time.sleep(0.25)
    if raw_reflected:
        add("MEDIUM", "Reflected canary returned UNENCODED (possible XSS surface)",
            "; ".join(raw_reflected[:5]) + f" | benign marker {canary} with <>\"' came back raw. No script payload was sent.",
            "HTML-encode all reflected input; add a strict CSP; retest with a browser-based DAST.", "Pro audit")
    elif reflected:
        ok(f"Reflected canary appears encoded/escaped on {len(reflected)} parameter(s) (no raw reflection)")
    else:
        ok("No reflected canary found in tested parameters/search")
    # 2) Open redirect on discovered redirect-like parameters (Location check only)
    redir_params = [t for t in targets if re.search(r"(next|url|redirect|return|continue|dest|target)", t[1], re.I)]
    found_redir = False
    for u, k in redir_params[:8]:
        sep = "&" if "?" in u else "?"
        r = fetch(f"{u}{sep}{quote(k)}={quote('https://example.com/', safe='')}", follow=False, timeout=10)
        loc = hdr(r["headers"], "Location") or ""
        if loc.startswith("https://example.com"):
            add("HIGH", f"Open redirect via parameter '{k}'", f"{u} -> {loc}",
                "Only allow relative/internal redirect targets (allowlist).", "Pro audit")
            found_redir = True
        time.sleep(0.2)
    if redir_params and not found_redir:
        ok("Discovered redirect parameters did not redirect to example.com")
    # 3) CORS probe on homepage + discovered API endpoints
    cors_targets = [base + "/"] + [u for u in sorted(inventory["api_endpoints"])
                                   if u.startswith("http") and urlparse(u).hostname == host][:5]
    for u in cors_targets:
        r = fetch(u, headers={"Origin": "https://example.com"}, timeout=10)
        acao = hdr(r["headers"], "Access-Control-Allow-Origin") or ""
        acac = (hdr(r["headers"], "Access-Control-Allow-Credentials") or "").lower()
        if acao == "https://example.com" and acac == "true":
            add("HIGH", "CORS reflects foreign Origin WITH credentials", u,
                "Allowlist trusted origins only; never reflect arbitrary Origin with credentials.", "Pro audit")
        elif acao == "https://example.com":
            add("MEDIUM", "CORS reflects foreign Origin", u,
                "Allowlist trusted origins only.", "Pro audit")
        time.sleep(0.2)
    ok(f"CORS foreign-Origin probe done on {len(cors_targets)} URL(s)")
    # 4) Host-header reflection canary
    try:
        fake = canary + ".example.com"
        r = fetch(base + "/", headers={"Host": fake}, follow=False, timeout=10)
        body = r["body"].decode("utf-8", "ignore")
        loc = hdr(r["headers"], "Location") or ""
        if fake in body or fake in loc:
            add("MEDIUM", "Host header reflected in response (canary)", f"Host: {fake} reflected in body/Location",
                "Validate Host against an allowlist; build absolute URLs from config, not Host header.", "Pro audit")
        else:
            ok("Host-header canary not reflected")
    except Exception:
        ok("Host-header probe skipped (request rejected/unreachable)")
    # 5) GraphQL endpoint presence (no introspection query sent)
    for path in ("/graphql", "/api/graphql", "/v1/graphql"):
        r = fetch(base + path, method="HEAD", follow=False, timeout=8)
        if r["status"] in (200, 400, 405):
            inventory["graphql_endpoints"].add(base + path + f" (HTTP {r['status']})")
            add("LOW", "GraphQL endpoint present (presence only, not queried)", base + path,
                "Disable introspection in production, enforce auth + query depth/complexity limits.", "Pro audit")
        time.sleep(0.15)
    # 6) Subdomain takeover hints (CNAME to known hosted services; hint only)
    takeover_svc = ("github.io", "herokuapp.com", "s3.amazonaws.com", "azurewebsites.net",
                    "cloudfront.net", "netlify.app", "vercel.app", "pages.dev", "bitbucket.io", "ghost.io")
    for sub in ("www", "blog", "shop", "app", "api", "dev", "staging", "mail", "cdn", "docs"):
        fqdn = f"{sub}.{host}"
        for cname in dns_query(fqdn, "CNAME"):
            if any(svc in cname.lower() for svc in takeover_svc):
                add("LOW", f"Possible subdomain-takeover surface: {fqdn}",
                    f"CNAME -> {cname} (hosted service). Hint only - verify the target is still claimed by you.",
                    "Remove dangling CNAMEs or reclaim the hosted target.", "Pro audit")
    ok("Subdomain CNAME takeover-hint check done (common subdomains)")

# ---------- Google checks ----------
def google_checks(base):
    # PageSpeed Insights (no key needed; optional PAGESPEED_API_KEY raises quota)
    try:
        cats = "&".join("category=" + c for c in ("performance", "seo", "accessibility", "best-practices"))
        u = ("https://www.googleapis.com/pagespeedonline/v5/runPagespeed?url=" + quote(base + "/", safe="")
             + "&strategy=mobile&" + cats)
        key = os.environ.get("PAGESPEED_API_KEY", "").strip()
        if key:
            u += "&key=" + quote(key)
        r = fetch(u, timeout=60, max_bytes=2_000_000)
        data = json.loads(r["body"].decode("utf-8", "ignore") or "{}")
        if data.get("error"):
            msg = str(data["error"].get("message", ""))[:160]
            google_results["pagespeed"] = "unavailable: " + msg
            ok("Google PageSpeed unavailable (quota/API), skipped - free PAGESPEED_API_KEY fixes quota (see README)")
            data = {}
        lh = data.get("lighthouseResult", {})
        scores = {}
        for cid, cat in (lh.get("categories") or {}).items():
            if cat.get("score") is not None:
                scores[cid] = round(cat["score"] * 100)
        if scores:
            google_results["pagespeed"] = scores
            ok("Google PageSpeed (mobile): " + ", ".join(f"{k} {v}" for k, v in scores.items()))
            for cid, v in scores.items():
                if v < 50:
                    add("MEDIUM", f"Google PageSpeed {cid} score low: {v}/100", "",
                        "Run PageSpeed Insights for the fix list; optimise images/scripts/server.", "Google")
                elif v < 90:
                    add("LOW", f"Google PageSpeed {cid} score: {v}/100", "",
                        "Small optimisations can raise this; see PageSpeed Insights report.", "Google")
        elif str(google_results.get("pagespeed", "")).startswith("unavailable"):
            pass  # already reported above
        else:
            google_results["pagespeed"] = "unavailable"
            ok("Google PageSpeed: no score returned (skipped, scan continued)")
    except Exception as e:
        google_results["pagespeed"] = "unavailable"
        ok(f"Google PageSpeed unavailable, skipped ({type(e).__name__})")
    # Safe Browsing (needs free API key; never embed one)
    sb_key = os.environ.get("SAFE_BROWSING_API_KEY", "").strip()
    if not sb_key:
        google_results["safe_browsing"] = "skipped (no SAFE_BROWSING_API_KEY)"
        ok("Google Safe Browsing: skipped - set SAFE_BROWSING_API_KEY (free key, see README)")
        return
    try:
        payload = json.dumps({
            "client": {"clientId": "sitescan", "clientVersion": "1.3.1"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": base + "/"}],
            },
        }).encode()
        r = fetch("https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + quote(sb_key),
                  method="POST", data=payload, headers={"Content-Type": "application/json"}, timeout=20)
        data = json.loads(r["body"].decode("utf-8", "ignore") or "{}")
        matches = data.get("matches") or []
        if matches:
            google_results["safe_browsing"] = "FLAGGED"
            add("CRITICAL", "Google Safe Browsing flags this site", str(matches)[:200],
                "Clean the site, then request review in Google Search Console.", "Google")
        elif r["status"] == 200:
            google_results["safe_browsing"] = "clean"
            ok("Google Safe Browsing: clean (not flagged)")
        else:
            google_results["safe_browsing"] = "unavailable"
            ok("Google Safe Browsing: check failed (key/quota?), skipped")
    except Exception as e:
        google_results["safe_browsing"] = "unavailable"
        ok(f"Google Safe Browsing unavailable, skipped ({type(e).__name__})")

def main():
    ap = argparse.ArgumentParser(description="Defensive website security checker (own site only)")
    ap.add_argument("url", nargs="?", help="Site URL, e.g. https://example.com")
    ap.add_argument("--json", action="store_true", help="Output JSON")
    ap.add_argument("--quick", action="store_true", help="Quick scan only (skip deep crawl + Google)")
    ap.add_argument("--deep", action="store_true", help="Deep scan (default)")
    ap.add_argument("--pages", type=int, default=30, help="Max pages to crawl in deep scan (default 30)")
    ap.add_argument("--no-google", action="store_true", help="Skip Google PageSpeed/Safe Browsing")
    ap.add_argument("--pro", action="store_true", help="Pro Audit mode (default with deep scan)")
    ap.add_argument("--confirm-domain", default="", help="Type the domain to confirm you own / have permission (required for deep/pro)")
    ap.add_argument("--auth-cookie-env", default="SITESCAN_COOKIE",
                    help="Env var holding a Cookie header for authenticated crawl (never stored/logged)")
    args = ap.parse_args()
    url = args.url
    if not url:
        print("SiteScan v1.3.1 - Pro Audit (penetration-test-style, defensive)")
        print("WARNING: Only test sites you own or have written permission for.")
        print("No exploitation, no brute force, no data extraction. Benign canary markers only.")
        url = input("Enter site URL (e.g. https://example.com): ").strip()
        mode = input("Pro Audit deep scan A-Z + Google checks? [Y/n]: ").strip().lower()
        if mode in ("n", "no"):
            args.quick = True
    if not re.match(r"^https?://", url):
        url = "https://" + url
    parsed = urlparse(url)
    host = parsed.hostname or ""
    base = f"{parsed.scheme}://{parsed.netloc}"
    global TARGET_HOST, AUTH_COOKIE
    TARGET_HOST = host
    if not args.quick:
        confirm = (args.confirm_domain or "").strip().lower()
        if confirm != host.lower():
            if sys.stdin.isatty():
                print(f"\nAUTHORISATION: Pro Audit sends benign canary probes to {host}.")
                confirm = input(f"Type the domain exactly to confirm you own it / have permission [{host}]: ").strip().lower()
            if confirm != host.lower():
                print("ERROR: Authorisation not confirmed. Deep/Pro mode aborted. "
                      "Use --quick, or re-run and type the domain / pass --confirm-domain " + host)
                return 2
        AUTH_COOKIE = os.environ.get(args.auth_cookie_env, "").strip()
        if not AUTH_COOKIE and sys.stdin.isatty() and not args.json:
            ans = input("Authenticated scan? Paste your Cookie header to crawl login-only pages? [y/N]: ").strip().lower()
            if ans in ("y", "yes"):
                AUTH_COOKIE = getpass.getpass("Cookie header (hidden input, never stored/logged, do not share): ").strip()
        if AUTH_COOKIE:
            ok("Authenticated scan: ON (cookie held in memory only, masked, never reported)")
    print(f"\nChecking: {base}\n" + "=" * 60, file=sys.stderr)

    # HTTP -> HTTPS redirect
    if parsed.scheme == "https":
        r = fetch(f"http://{parsed.netloc}/", method="HEAD", follow=False)
        loc = hdr(r["headers"], "Location") or ""
        if r["status"] in (301, 302, 307, 308) and loc.startswith("https://"):
            ok("HTTP redirects to HTTPS")
        elif r["status"] == 200:
            add("HIGH", "Site also opens over plain HTTP", f"http://{parsed.netloc}/ = 200", "Force HTTPS redirect (301).")
    else:
        add("CRITICAL", "Site URL is HTTP, not HTTPS", url, "Install TLS certificate and redirect to HTTPS.")

    check_tls(host) if parsed.scheme == "https" else None

    home = fetch(base + "/")
    if home["status"] == 0:
        print("ERROR: Site unreachable:", home.get("error"))
        return 1
    H, body = home["headers"], home["body"].decode("utf-8", "ignore")
    note_cookies(home, base + "/")
    scan_html_inventory(base + "/", body, host)
    ok(f"Homepage loads (HTTP {home['status']}, {home['time']:.2f}s)")
    if home["time"] > 3:
        add("LOW", "Slow homepage response", f"{home['time']:.2f}s", "Use CDN/cache, compress images.")
    if len(home["body"]) > 500_000:
        add("LOW", "Large homepage HTML", f"{len(home['body'])//1024} KB", "Reduce page size.")

    # Security headers
    checks = [
        ("Strict-Transport-Security", "HIGH", "HSTS missing",
         "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
        ("Content-Security-Policy", "MEDIUM", "Content-Security-Policy (CSP) missing - XSS risk",
         "Add a CSP header restricting script sources."),
        ("X-Content-Type-Options", "MEDIUM", "X-Content-Type-Options missing",
         "Add: X-Content-Type-Options: nosniff"),
        ("Referrer-Policy", "LOW", "Referrer-Policy missing",
         "Add: Referrer-Policy: strict-origin-when-cross-origin"),
        ("Permissions-Policy", "LOW", "Permissions-Policy missing",
         "Add Permissions-Policy to limit camera/mic/location."),
    ]
    for name, sev, title, fix in checks:
        if hdr(H, name): ok(f"{name} present")
        else: add(sev, title, "", fix)

    # Clickjacking
    xfo = hdr(H, "X-Frame-Options"); csp = hdr(H, "Content-Security-Policy") or ""
    if xfo or "frame-ancestors" in csp:
        ok("Clickjacking protection present")
    else:
        add("MEDIUM", "No clickjacking protection (X-Frame-Options / frame-ancestors)", "", "Add X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'.")

    # Info disclosure
    for name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
        v = hdr(H, name)
        if v and re.search(r"\d+\.\d+", v):
            add("LOW", f"Version disclosed in {name} header", v, "Hide version numbers in server config.")
        elif v:
            ok(f"{name}: {v} (no version)")

    # Cookies
    cookies = home.get("set_cookies") or [v for k, v in H.items() if k.lower() == "set-cookie"]
    # urllib collapses headers; also check raw via info if needed
    if not cookies:
        ok("No cookies set on homepage")
    for c in cookies:
        name = c.split("=")[0]
        for flag, sev in (("Secure", "MEDIUM"), ("HttpOnly", "MEDIUM"), ("SameSite", "LOW")):
            if flag.lower() not in c.lower():
                add(sev, f"Cookie '{name}' missing {flag} flag", "", f"Set cookie with {flag}.")

    # Mixed content + insecure forms
    if parsed.scheme == "https":
        mixed = re.findall(r'(?:src|href)\s*=\s*["\']http://[^"\']+', body, re.I)
        if mixed:
            add("MEDIUM", "Mixed content (http:// resources on https page)", f"{len(mixed)} found, e.g. {mixed[0][:80]}", "Load all resources over HTTPS.")
        else:
            ok("No mixed content on homepage")
    for m in re.finditer(r'<form[^>]*action\s*=\s*["\'](http://[^"\']+)', body, re.I):
        add("HIGH", "Form submits over HTTP", m.group(1), "Change form action to HTTPS.")

    # CORS
    r = fetch(base + "/", headers={"Origin": "https://evil.example.com"})
    acao = hdr(r["headers"], "Access-Control-Allow-Origin") or ""
    acac = (hdr(r["headers"], "Access-Control-Allow-Credentials") or "").lower()
    if acao == "*" and acac == "true":
        add("HIGH", "CORS allows any origin with credentials", "", "Restrict Access-Control-Allow-Origin to trusted domains.")
    elif acao == "https://evil.example.com":
        add("HIGH", "CORS reflects arbitrary Origin", acao, "Use an allowlist for CORS origins.")
    elif acao == "*":
        add("LOW", "CORS allows all origins (*)", "", "Restrict if the API returns private data.")
    else:
        ok("CORS not wide open")

    # Exposed sensitive paths (status only, never download contents beyond tiny check)
    sensitive = [
        ("/.env", "CRITICAL"), ("/.git/config", "CRITICAL"), ("/.git/HEAD", "CRITICAL"),
        ("/wp-config.php.bak", "CRITICAL"), ("/backup.zip", "HIGH"), ("/backup.sql", "CRITICAL"),
        ("/db.sql", "CRITICAL"), ("/config.php.bak", "HIGH"), ("/.DS_Store", "MEDIUM"),
        ("/phpinfo.php", "HIGH"), ("/server-status", "MEDIUM"), ("/.aws/credentials", "CRITICAL"),
        ("/composer.json", "LOW"), ("/package.json", "LOW"), ("/.svn/entries", "HIGH"),
        ("/.env.local", "CRITICAL"), ("/.env.production", "CRITICAL"), ("/.htpasswd", "CRITICAL"),
        ("/database.sql", "CRITICAL"), ("/dump.sql", "CRITICAL"), ("/credentials.json", "CRITICAL"),
        ("/service-account.json", "CRITICAL"), ("/id_rsa", "CRITICAL"), ("/private.key", "CRITICAL"),
        ("/.npmrc", "HIGH"), ("/config.json", "MEDIUM"), ("/docker-compose.yml", "MEDIUM"),
        ("/.gitlab-ci.yml", "LOW"), ("/backup.tar.gz", "HIGH"), ("/site.zip", "HIGH"), ("/www.zip", "HIGH"),
        ("/adminer.php", "HIGH"), ("/phpmyadmin/", "HIGH"), ("/pma/", "MEDIUM"),
        ("/actuator/env", "CRITICAL"), ("/storage/logs/laravel.log", "HIGH"), ("/error_log", "MEDIUM"),
        ("/.idea/workspace.xml", "MEDIUM"), ("/wp-config.php~", "CRITICAL"), ("/.docker/config.json", "CRITICAL"),
    ]
    for path, sev in sensitive:
        r = fetch(base + path, method="HEAD", follow=False)
        if r["status"] == 200:
            # confirm not a soft-404 SPA shell: compare content-type/size hint
            add(sev, f"Sensitive file publicly accessible: {path}", "HTTP 200", "Block access in server config and rotate any secrets inside.")
    ok("Sensitive-path scan done")

    # Directory listing
    for path in ("/images/", "/uploads/", "/files/", "/backup/"):
        r = fetch(base + path)
        if r["status"] == 200 and re.search(r"Index of /", r["body"].decode("utf-8", "ignore")):
            add("HIGH", f"Directory listing enabled: {path}", "", "Disable autoindex in server config.")

    # Admin / login exposure + login form audit
    login_paths = ["/admin", "/admin/", "/wp-admin/", "/wp-login.php", "/login", "/signin", "/dashboard"]
    login_pages = []
    for path in login_paths:
        r = fetch(base + path, follow=True)
        if r["status"] == 200:
            login_pages.append((path, r))
    if login_pages:
        ok("Login/admin pages found: " + ", ".join(p for p, _ in login_pages))
        for pth, _r in login_pages:
            inventory["auth_pages"].add(base + pth)
    for path, r in login_pages[:4]:
        html = r["body"].decode("utf-8", "ignore")
        if 'type="password"' in html.lower() or "type='password'" in html.lower():
            if not r["final"].startswith("https://"):
                add("CRITICAL", f"Login form not over HTTPS: {path}", r["final"], "Serve login only over HTTPS.")
            else:
                ok(f"Login form over HTTPS: {path}")
            if "autocomplete" not in html.lower():
                add("LOW", f"Login form missing autocomplete attributes: {path}", "", 'Add autocomplete="username" / "current-password".')
            # CSRF token presence (heuristic)
            if not re.search(r"(csrf|_token|authenticity_token)", html, re.I):
                add("LOW", f"CSRF protection could not be verified from outside: {path}",
                    "No token visible in the form. Protection may still exist server-side "
                    "(Origin/Referer check, SameSite cookie, or no session cookie at all) - "
                    "an outside scan cannot see that, so this is not proof of a problem.",
                    "Confirm CSRF token / Origin check / SameSite cookie is in place server-side.", "Login/Admin")
            else:
                ok(f"CSRF token present in form: {path}")
            # rate-limit / lockout indicators (headers/text only, no brute force)
            rl = [h for h in r["headers"] if "ratelimit" in h.lower() or "retry-after" in h.lower()]
            if rl or re.search(r"(too many|lock(ed)? out|captcha|turnstile|recaptcha|hcaptcha)", html, re.I):
                ok(f"Rate-limit/captcha indicator on login: {path}")
            else:
                add("LOW", f"Login rate-limit/lockout could not be verified from outside: {path}",
                    "No captcha/rate-limit sign visible. Lockout after failed attempts often "
                    "runs server-side and is invisible until triggered - this scan does not "
                    "brute-force, so it cannot prove absence.",
                    "Confirm login rate limiting + lockout/captcha after failed attempts.", "Login/Admin")
    # WordPress hints
    if "wp-content" in body or "wp-includes" in body:
        add("LOW", "WordPress detected", "", "Keep WP core/plugins/themes updated; hide version; limit wp-admin.")

    # Open redirect (safe probe: check Location only)
    for param in ("next", "url", "redirect", "return", "returnUrl"):
        r = fetch(f"{base}/?{param}=https://evil.example.com/", follow=False)
        loc = hdr(r["headers"], "Location") or ""
        if "evil.example.com" in loc:
            add("HIGH", f"Open redirect via ?{param}=", loc, "Only allow relative/internal redirect targets.")
            break
    else:
        ok("No open redirect found (basic params)")

    # robots / sitemap / security.txt
    for path, sev, title in [
        ("/robots.txt", "LOW", "robots.txt missing"),
        ("/sitemap.xml", "LOW", "sitemap.xml missing"),
        ("/.well-known/security.txt", "LOW", "security.txt missing"),
    ]:
        r = fetch(base + path, method="HEAD")
        if r["status"] != 200:  # some CDNs reject HEAD
            r = fetch(base + path, timeout=10, max_bytes=5000)
        if r["status"] == 200: ok(f"{path} present")
        else: add(sev, title, "", f"Add {path}.")

    # Email DNS: SPF / DMARC / DKIM hint
    txt = dns_txt(host)
    spf = [t for t in txt if "v=spf1" in t]
    if spf: ok("SPF record present")
    else: add("MEDIUM", "No SPF record (email spoofing risk)", "", "Add SPF TXT record for your domain.")
    dmarc = [t for t in dns_txt("_dmarc." + host) if "v=DMARC1" in t]
    if dmarc: ok("DMARC record present")
    else: add("MEDIUM", "No DMARC record (email spoofing risk)", "", "Add DMARC TXT at _dmarc subdomain.")
    # CAA
    try:
        u = "https://dns.google/resolve?name=" + quote(host) + "&type=CAA"
        r = fetch(u, headers={"Accept": "application/dns-json"})
        data = json.loads(r["body"].decode("utf-8", "ignore"))
        if data.get("Answer"): ok("CAA record present")
        else: add("LOW", "No CAA DNS record", "", "Add CAA record limiting who can issue certificates.")
    except Exception:
        pass

    # HTTP methods (OPTIONS only)
    try:
        r = fetch(base + "/", method="OPTIONS", follow=False)
        allow = (hdr(r["headers"], "Allow") or hdr(r["headers"], "Access-Control-Allow-Methods") or "").upper()
        bad = [m for m in ("TRACE", "PUT", "DELETE", "CONNECT") if m in allow]
        if bad:
            add("MEDIUM", "Risky HTTP methods allowed: " + ", ".join(bad), allow,
                "Disable TRACE/PUT/DELETE unless your app truly needs them.", "Server")
        elif allow:
            ok(f"HTTP methods allowed: {allow}")
    except Exception:
        pass

    # DNS MX / NS
    mx = dns_query(host, "MX")
    ok("MX records: " + (", ".join(mx[:3]) if mx else "none (domain receives no email)"))
    ns = dns_query(host, "NS")
    if ns:
        ok("Nameservers: " + ", ".join(ns[:4]))

    # Deep crawl + Google (default; --quick skips)
    if not args.quick:
        print(f"\nDeep scan: crawling up to {args.pages} same-site pages (polite, please wait)...", file=sys.stderr)
        deep_crawl(base, host, body, max_pages=max(1, args.pages))
        print("Pro Audit: benign canary / CORS / host-header / GraphQL / takeover-hint probes...", file=sys.stderr)
        pro_checks(base, host)
        if not args.no_google:
            print("Google checks: PageSpeed + Safe Browsing (please wait)...", file=sys.stderr)
            google_checks(base)

    # Auto-categorise older checks for grouped report
    for f in findings:
        if f.get("category") in (None, "General"):
            t = f["title"].lower()
            f["category"] = ("TLS/HTTPS" if any(k in t for k in ("tls", "https", "certificate", "mixed")) else
                             "Headers" if any(k in t for k in ("hsts", "csp", "content-security", "x-", "referrer", "permissions", "clickjacking")) else
                             "Login/Admin" if any(k in t for k in ("login", "csrf", "rate-limit", "password")) else
                             "Exposed files" if any(k in t for k in ("sensitive", "directory", "accessible")) else
                             "Email DNS" if any(k in t for k in ("spf", "dmarc", "caa")) else
                             "Content/SEO" if any(k in t for k in ("robots", "sitemap", "security.txt", "wordpress", "slow", "large")) else
                             "General")
    # Score
    weights = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 4, "LOW": 1}
    score = max(0, 100 - sum(weights[f["sev"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"

    if args.json:
        owasp_summary = {}
        for f in findings:
            owasp_summary[f["owasp"]] = owasp_summary.get(f["owasp"], 0) + 1
        print(json.dumps(dict(url=base, score=score, grade=grade, version="1.3.1",
                              mode=("quick" if args.quick else "pro-audit"),
                              authenticated=bool(AUTH_COOKIE),
                              pages_crawled=pages_crawled, google=google_results,
                              attack_surface={k: sorted(v)[:100] for k, v in inventory.items()},
                              owasp_summary=owasp_summary,
                              findings=findings, passes=passes), ensure_ascii=False, indent=2))
        return 0

    print(f"\nSCORE: {score}/100  (Grade {grade})")
    print(f"Problems: {len(findings)}   Passed: {len(passes)}   Pages crawled: {pages_crawled}")
    if google_results:
        print("Google: " + json.dumps(google_results))
    print("\nATTACK SURFACE INVENTORY:")
    labels = [("pages","Pages crawled"),("auth_pages","Auth/login pages"),("forms","Forms"),
              ("inputs","Form inputs"),("parameters","URL parameters"),("api_endpoints","API endpoints (HTML/JS)"),
              ("graphql_endpoints","GraphQL endpoints"),("external_domains","External domains"),
              ("cookies","Cookies (name + flags)"),("js_files","JS files")]
    for key, label in labels:
        vals = sorted(inventory[key])
        print(f"  {label}: {len(vals)}" + ((" | " + "; ".join(vals[:8])) if vals else ""))
    if AUTH_COOKIE:
        print("  Authenticated scan: yes (cookie masked, not stored)")
    owasp_summary = {}
    for f in findings:
        owasp_summary[f["owasp"]] = owasp_summary.get(f["owasp"], 0) + 1
    if owasp_summary:
        print("\nOWASP TOP 10 MAPPING (finding counts):")
        for k in sorted(owasp_summary):
            print(f"  {k}: {owasp_summary[k]}")
    if findings:
        print("\nPROBLEMS BY CATEGORY (most serious first in each):")
        cats = []
        for f in findings:
            if f.get("category", "General") not in cats:
                cats.append(f.get("category", "General"))
        for cat in cats:
            print(f"\n== {cat} ==")
            for f in sorted([x for x in findings if x.get("category", "General") == cat],
                            key=lambda x: -weights[x["sev"]]):
                print(f"\n[{f['sev']}] {f['title']}")
                print(f"   OWASP: {f['owasp']}")
                if f["detail"]: print(f"   Evidence: {f['detail']}")
                if f["fix"]: print(f"   Fix: {f['fix']}")
                print(f"   Retest: {f['retest']}")
    else:
        print("\nNo problems found!")
    print("\nPASSED:")
    for title in passes:
        print(f"   [OK] {title}")
    print("\nNote: Pro Audit = penetration-test-STYLE defensive assessment (DAST-lite).")
    print("No exploitation/brute force/data extraction was performed. A human pentester")
    print("with source access and manual testing can still find issues this tool cannot.")
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nStopped.")
