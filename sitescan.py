#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SiteScan
Defensive, non-destructive website audit for sites YOU own or have permission to test.
Stdlib only - works in Termux:  python sitescan.py
"""
import sys, os, re, ssl, socket, time, json, argparse
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin, quote
from urllib.request import Request, urlopen, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError

UA = "SiteScan/1.2 (+defensive audit; own-site only)"
TIMEOUT = 12
findings = []  # dicts: sev, title, detail, fix, category
passes = []
google_results = {}
pages_crawled = 0

def add(sev, title, detail="", fix="", category="General"):
    findings.append(dict(sev=sev, title=title, detail=detail, fix=fix, category=category))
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
                        final=r.geturl(), time=time.time()-t0)
    except HTTPError as e:
        try: body = e.read(200_000)
        except Exception: body = b""
        return dict(status=e.code, headers=dict(e.headers or {}), body=body,
                    final=url, time=time.time()-t0)
    except Exception as e:
        return dict(status=0, headers={}, body=b"", final=url,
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
        # Old TLS probe (handshake only, no data sent)
        for name, ver_const in (("TLS 1.0", getattr(ssl, "TLSVersion", None) and ssl.TLSVersion.TLSv1),
                                ("TLS 1.1", getattr(ssl, "TLSVersion", None) and ssl.TLSVersion.TLSv1_1)):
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
            "client": {"clientId": "sitescan", "clientVersion": "1.2"},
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
    args = ap.parse_args()
    url = args.url
    if not url:
        print("SiteScan v1.2 - Deep Website Security Checker")
        print("WARNING: Only test sites you own or have permission for.")
        url = input("Enter site URL (e.g. https://example.com): ").strip()
        mode = input("Deep scan A-Z + Google checks? [Y/n]: ").strip().lower()
        if mode in ("n", "no"):
            args.quick = True
    if not re.match(r"^https?://", url):
        url = "https://" + url
    parsed = urlparse(url)
    host = parsed.hostname or ""
    base = f"{parsed.scheme}://{parsed.netloc}"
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
    cookies = [v for k, v in H.items() if k.lower() == "set-cookie"]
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
        print(json.dumps(dict(url=base, score=score, grade=grade, version="1.2",
                              pages_crawled=pages_crawled, google=google_results,
                              findings=findings, passes=passes), ensure_ascii=False, indent=2))
        return 0

    print(f"\nSCORE: {score}/100  (Grade {grade})")
    print(f"Problems: {len(findings)}   Passed: {len(passes)}   Pages crawled: {pages_crawled}")
    if google_results:
        print("Google: " + json.dumps(google_results))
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
                if f["detail"]: print(f"   Detail: {f['detail']}")
                if f["fix"]: print(f"   Fix: {f['fix']}")
    else:
        print("\nNo problems found!")
    print("\nPASSED:")
    for title in passes:
        print(f"   [OK] {title}")
    print("\nNote: basic defensive audit only - not a full penetration test.")
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nStopped.")
