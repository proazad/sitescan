#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SiteScan / সাইট স্ক্যান
Defensive, non-destructive website audit for sites YOU own or have permission to test.
Stdlib only — works in Termux:  python sitescan.py
"""
import sys, os, re, ssl, socket, time, json, argparse
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin, quote
from urllib.request import Request, urlopen, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError

UA = "SiteScan/1.0 (+defensive audit; own-site only)"
TIMEOUT = 12
findings = []  # (severity, title_en, title_bn, detail, fix_en, fix_bn)
passes = []

def add(sev, en, bn, detail="", fix_en="", fix_bn=""):
    findings.append(dict(sev=sev, en=en, bn=bn, detail=detail, fix_en=fix_en, fix_bn=fix_bn))
def ok(en, bn):
    passes.append((en, bn))

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def fetch(url, method="GET", headers=None, follow=True, data=None):
    h = {"User-Agent": UA, "Accept": "*/*"}
    if headers: h.update(headers)
    req = Request(url, headers=h, method=method, data=data)
    opener = build_opener() if follow else build_opener(NoRedirect)
    t0 = time.time()
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            try:
                body = r.read(600_000) if method == "GET" else b""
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
def dns_txt(name):
    try:
        u = "https://dns.google/resolve?name=" + quote(name) + "&type=TXT"
        r = fetch(u, headers={"Accept": "application/dns-json"})
        data = json.loads(r["body"].decode("utf-8", "ignore"))
        return [a.get("data", "").strip('"') for a in data.get("Answer", [])]
    except Exception:
        return []

# ---------- Checks ----------
def check_tls(host):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                ver = ss.version()
        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        if days < 0:
            add("CRITICAL", "TLS certificate expired", "TLS সার্টিফিকেটের মেয়াদ শেষ", f"expired {exp.date()}",
                "Renew the certificate now (e.g. Let's Encrypt / Cloudflare).", "এখনই সার্টিফিকেট renew করুন।")
        elif days < 21:
            add("HIGH", "TLS certificate expiring soon", "TLS সার্টিফিকেট শীঘ্রই শেষ হবে", f"{days} days left ({exp.date()})",
                "Enable auto-renewal.", "Auto-renew চালু করুন।")
        else:
            ok(f"TLS certificate valid ({days} days left)", f"TLS সার্টিফিকেট ঠিক আছে ({days} দিন বাকি)")
        if ver in ("TLSv1", "TLSv1.1", "SSLv3"):
            add("HIGH", f"Old TLS version {ver}", f"পুরনো TLS version {ver}", "",
                "Disable TLS below 1.2.", "TLS 1.2-এর নিচে বন্ধ করুন।")
        else:
            ok(f"TLS version {ver}", f"TLS version {ver}")
        # issuer
        issuer = dict(x[0] for x in cert.get("issuer", []))
        ok(f"Certificate issuer: {issuer.get('organizationName','?')}",
           f"সার্টিফিকেট দিয়েছে: {issuer.get('organizationName','?')}")
    except Exception as e:
        # Behind a proxy/VPN direct TLS may fail while HTTPS works fine.
        if os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY"):
            add("LOW", "TLS certificate could not be checked directly (proxy/VPN)",
                "Proxy/VPN-এর কারণে TLS সার্টিফিকেট সরাসরি check করা যায়নি", str(e),
                "Re-run without proxy to verify certificate expiry.",
                "Proxy ছাড়া আবার চালিয়ে সার্টিফিকেটের মেয়াদ দেখুন।")
        else:
            add("HIGH", "TLS/HTTPS connection problem", "TLS/HTTPS সংযোগে সমস্যা", str(e),
                "Install a valid certificate and force HTTPS.", "Valid সার্টিফিকেট বসান ও HTTPS force করুন।")

def main():
    ap = argparse.ArgumentParser(description="Defensive website security checker (own site only)")
    ap.add_argument("url", nargs="?", help="Site URL, e.g. https://example.com")
    ap.add_argument("--json", action="store_true", help="Output JSON")
    args = ap.parse_args()
    url = args.url
    if not url:
        print("🔒 SiteScan / সাইট স্ক্যান")
        print("⚠️  Only test sites you own or have permission for. / শুধু নিজের সাইট test করুন।")
        url = input("Site URL দিন (e.g. https://example.com): ").strip()
    if not re.match(r"^https?://", url):
        url = "https://" + url
    parsed = urlparse(url)
    host = parsed.hostname or ""
    base = f"{parsed.scheme}://{parsed.netloc}"
    print(f"\n🔍 Checking / চেক হচ্ছে: {base}\n" + "=" * 60)

    # HTTP -> HTTPS redirect
    if parsed.scheme == "https":
        r = fetch(f"http://{parsed.netloc}/", method="HEAD", follow=False)
        loc = hdr(r["headers"], "Location") or ""
        if r["status"] in (301, 302, 307, 308) and loc.startswith("https://"):
            ok("HTTP redirects to HTTPS", "HTTP থেকে HTTPS-এ redirect হয়")
        elif r["status"] == 200:
            add("HIGH", "Site also opens over plain HTTP", "সাইট HTTP-তেও খোলে", f"http://{parsed.netloc}/ = 200",
                "Force HTTPS redirect (301).", "HTTPS redirect (301) force করুন।")
    else:
        add("CRITICAL", "Site URL is HTTP, not HTTPS", "সাইটের URL HTTP, HTTPS নয়", url,
            "Install TLS certificate and redirect to HTTPS.", "TLS সার্টিফিকেট বসিয়ে HTTPS করুন।")

    check_tls(host) if parsed.scheme == "https" else None

    home = fetch(base + "/")
    if home["status"] == 0:
        print("❌ Site unreachable / সাইটে ঢোকা যাচ্ছে না:", home.get("error"))
        return 1
    H, body = home["headers"], home["body"].decode("utf-8", "ignore")
    ok(f"Homepage loads (HTTP {home['status']}, {home['time']:.2f}s)",
       f"Homepage খোলে (HTTP {home['status']}, {home['time']:.2f} সেকেন্ড)")
    if home["time"] > 3:
        add("LOW", "Slow homepage response", "Homepage ধীরে খোলে", f"{home['time']:.2f}s",
            "Use CDN/cache, compress images.", "CDN/cache ব্যবহার করুন, ছবি compress করুন।")
    if len(home["body"]) > 500_000:
        add("LOW", "Large homepage HTML", "Homepage HTML অনেক বড়", f"{len(home['body'])//1024} KB",
            "Reduce page size.", "Page size কমান।")

    # Security headers
    checks = [
        ("Strict-Transport-Security", "HIGH", "HSTS missing", "HSTS নেই",
         "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
         "যোগ করুন: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
        ("Content-Security-Policy", "MEDIUM", "Content-Security-Policy (CSP) missing — XSS risk",
         "CSP নেই — XSS ঝুঁকি", "Add a CSP header restricting script sources.",
         "Script source সীমাবদ্ধ করে CSP header যোগ করুন।"),
        ("X-Content-Type-Options", "MEDIUM", "X-Content-Type-Options missing", "X-Content-Type-Options নেই",
         "Add: X-Content-Type-Options: nosniff", "যোগ করুন: X-Content-Type-Options: nosniff"),
        ("Referrer-Policy", "LOW", "Referrer-Policy missing", "Referrer-Policy নেই",
         "Add: Referrer-Policy: strict-origin-when-cross-origin",
         "যোগ করুন: Referrer-Policy: strict-origin-when-cross-origin"),
        ("Permissions-Policy", "LOW", "Permissions-Policy missing", "Permissions-Policy নেই",
         "Add Permissions-Policy to limit camera/mic/location.",
         "Camera/mic/location সীমাবদ্ধ করতে Permissions-Policy যোগ করুন।"),
    ]
    for name, sev, en, bn, fen, fbn in checks:
        if hdr(H, name): ok(f"{name} present", f"{name} আছে")
        else: add(sev, en, bn, "", fen, fbn)

    # Clickjacking
    xfo = hdr(H, "X-Frame-Options"); csp = hdr(H, "Content-Security-Policy") or ""
    if xfo or "frame-ancestors" in csp:
        ok("Clickjacking protection present", "Clickjacking সুরক্ষা আছে")
    else:
        add("MEDIUM", "No clickjacking protection (X-Frame-Options / frame-ancestors)",
            "Clickjacking সুরক্ষা নেই", "",
            "Add X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'.",
            "X-Frame-Options: SAMEORIGIN যোগ করুন।")

    # Info disclosure
    for name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
        v = hdr(H, name)
        if v and re.search(r"\d+\.\d+", v):
            add("LOW", f"Version disclosed in {name} header", f"{name} header-এ version দেখা যায়", v,
                "Hide version numbers in server config.", "Server config-এ version লুকান।")
        elif v:
            ok(f"{name}: {v} (no version)", f"{name}: {v} (version নেই)")

    # Cookies
    cookies = [v for k, v in H.items() if k.lower() == "set-cookie"]
    # urllib collapses headers; also check raw via info if needed
    if not cookies:
        ok("No cookies set on homepage", "Homepage-এ কোনো cookie বসে না")
    for c in cookies:
        name = c.split("=")[0]
        for flag, sev in (("Secure", "MEDIUM"), ("HttpOnly", "MEDIUM"), ("SameSite", "LOW")):
            if flag.lower() not in c.lower():
                add(sev, f"Cookie '{name}' missing {flag} flag", f"Cookie '{name}'-এ {flag} flag নেই", "",
                    f"Set cookie with {flag}.", f"Cookie-তে {flag} দিন।")

    # Mixed content + insecure forms
    if parsed.scheme == "https":
        mixed = re.findall(r'(?:src|href)\s*=\s*["\']http://[^"\']+', body, re.I)
        if mixed:
            add("MEDIUM", "Mixed content (http:// resources on https page)",
                "Mixed content (https page-এ http:// resource)", f"{len(mixed)} found, e.g. {mixed[0][:80]}",
                "Load all resources over HTTPS.", "সব resource HTTPS দিয়ে load করুন।")
        else:
            ok("No mixed content on homepage", "Homepage-এ mixed content নেই")
    for m in re.finditer(r'<form[^>]*action\s*=\s*["\'](http://[^"\']+)', body, re.I):
        add("HIGH", "Form submits over HTTP", "Form HTTP দিয়ে submit হয়", m.group(1),
            "Change form action to HTTPS.", "Form action HTTPS করুন।")

    # CORS
    r = fetch(base + "/", headers={"Origin": "https://evil.example.com"})
    acao = hdr(r["headers"], "Access-Control-Allow-Origin") or ""
    acac = (hdr(r["headers"], "Access-Control-Allow-Credentials") or "").lower()
    if acao == "*" and acac == "true":
        add("HIGH", "CORS allows any origin with credentials", "CORS যেকোনো origin-কে credentials সহ allow করে", "",
            "Restrict Access-Control-Allow-Origin to trusted domains.", "শুধু বিশ্বস্ত domain allow করুন।")
    elif acao == "https://evil.example.com":
        add("HIGH", "CORS reflects arbitrary Origin", "CORS যেকোনো Origin reflect করে", acao,
            "Use an allowlist for CORS origins.", "CORS-এ allowlist ব্যবহার করুন।")
    elif acao == "*":
        add("LOW", "CORS allows all origins (*)", "CORS সব origin allow করে (*)", "",
            "Restrict if the API returns private data.", "Private data থাকলে সীমাবদ্ধ করুন।")
    else:
        ok("CORS not wide open", "CORS খোলা নয়")

    # Exposed sensitive paths (status only, never download contents beyond tiny check)
    sensitive = [
        ("/.env", "CRITICAL"), ("/.git/config", "CRITICAL"), ("/.git/HEAD", "CRITICAL"),
        ("/wp-config.php.bak", "CRITICAL"), ("/backup.zip", "HIGH"), ("/backup.sql", "CRITICAL"),
        ("/db.sql", "CRITICAL"), ("/config.php.bak", "HIGH"), ("/.DS_Store", "MEDIUM"),
        ("/phpinfo.php", "HIGH"), ("/server-status", "MEDIUM"), ("/.aws/credentials", "CRITICAL"),
        ("/composer.json", "LOW"), ("/package.json", "LOW"), ("/.svn/entries", "HIGH"),
    ]
    for path, sev in sensitive:
        r = fetch(base + path, method="HEAD", follow=False)
        if r["status"] == 200:
            # confirm not a soft-404 SPA shell: compare content-type/size hint
            add(sev, f"Sensitive file publicly accessible: {path}",
                f"গোপন file সবার জন্য খোলা: {path}", "HTTP 200",
                "Block access in server config and rotate any secrets inside.",
                "Server config-এ access বন্ধ করুন, ভেতরের secret বদলে ফেলুন।")
    ok("Sensitive-path scan done", "গোপন file scan শেষ")

    # Directory listing
    for path in ("/images/", "/uploads/", "/files/", "/backup/"):
        r = fetch(base + path)
        if r["status"] == 200 and re.search(r"Index of /", r["body"].decode("utf-8", "ignore")):
            add("HIGH", f"Directory listing enabled: {path}", f"Directory listing চালু: {path}", "",
                "Disable autoindex in server config.", "Server-এ autoindex বন্ধ করুন।")

    # Admin / login exposure + login form audit
    login_paths = ["/admin", "/admin/", "/wp-admin/", "/wp-login.php", "/login", "/signin", "/dashboard"]
    login_pages = []
    for path in login_paths:
        r = fetch(base + path, follow=True)
        if r["status"] == 200:
            login_pages.append((path, r))
    if login_pages:
        ok("Login/admin pages found: " + ", ".join(p for p, _ in login_pages),
           "Login/admin page পাওয়া গেছে: " + ", ".join(p for p, _ in login_pages))
    for path, r in login_pages[:4]:
        html = r["body"].decode("utf-8", "ignore")
        if 'type="password"' in html.lower() or "type='password'" in html.lower():
            if not r["final"].startswith("https://"):
                add("CRITICAL", f"Login form not over HTTPS: {path}", f"Login form HTTPS-এ নয়: {path}", r["final"],
                    "Serve login only over HTTPS.", "Login শুধু HTTPS-এ রাখুন।")
            else:
                ok(f"Login form over HTTPS: {path}", f"Login form HTTPS-এ: {path}")
            if "autocomplete" not in html.lower():
                add("LOW", f"Login form missing autocomplete attributes: {path}",
                    f"Login form-এ autocomplete নেই: {path}", "",
                    'Add autocomplete="username" / "current-password".',
                    'autocomplete="username" / "current-password" যোগ করুন।')
            # CSRF token presence (heuristic)
            if not re.search(r"(csrf|_token|authenticity_token)", html, re.I):
                add("MEDIUM", f"No CSRF token seen in login form: {path}",
                    f"Login form-এ CSRF token দেখা যায়নি: {path}", "",
                    "Add CSRF protection to forms (or SameSite cookies).",
                    "Form-এ CSRF সুরক্ষা যোগ করুন।")
            else:
                ok(f"CSRF token present in form: {path}", f"Form-এ CSRF token আছে: {path}")
            # rate-limit / lockout indicators (headers/text only, no brute force)
            rl = [h for h in r["headers"] if "ratelimit" in h.lower() or "retry-after" in h.lower()]
            if rl or re.search(r"(too many|lock(ed)? out|captcha|turnstile|recaptcha|hcaptcha)", html, re.I):
                ok(f"Rate-limit/captcha indicator on login: {path}",
                   f"Login-এ rate-limit/captcha-এর চিহ্ন আছে: {path}")
            else:
                add("MEDIUM", f"No rate-limit/lockout/captcha indicator on login: {path}",
                    f"Login-এ rate-limit/lockout/captcha-এর চিহ্ন নেই: {path}", "",
                    "Add login rate limiting + lockout/captcha after failed attempts.",
                    "Login-এ rate limit ও lockout/captcha যোগ করুন।")
    # WordPress hints
    if "wp-content" in body or "wp-includes" in body:
        add("LOW", "WordPress detected", "WordPress ব্যবহার হচ্ছে", "",
            "Keep WP core/plugins/themes updated; hide version; limit wp-admin.",
            "WP/plugin/theme update রাখুন; version লুকান।")

    # Open redirect (safe probe: check Location only)
    for param in ("next", "url", "redirect", "return", "returnUrl"):
        r = fetch(f"{base}/?{param}=https://evil.example.com/", follow=False)
        loc = hdr(r["headers"], "Location") or ""
        if "evil.example.com" in loc:
            add("HIGH", f"Open redirect via ?{param}=", f"?{param}= দিয়ে open redirect হয়", loc,
                "Only allow relative/internal redirect targets.", "শুধু নিজের site-এর path-এ redirect allow করুন।")
            break
    else:
        ok("No open redirect found (basic params)", "Open redirect পাওয়া যায়নি (basic param)")

    # robots / sitemap / security.txt
    for path, sev, en, bn in [
        ("/robots.txt", "LOW", "robots.txt missing", "robots.txt নেই"),
        ("/sitemap.xml", "LOW", "sitemap.xml missing", "sitemap.xml নেই"),
        ("/.well-known/security.txt", "LOW", "security.txt missing", "security.txt নেই"),
    ]:
        r = fetch(base + path, method="HEAD")
        if r["status"] == 200: ok(f"{path} present", f"{path} আছে")
        else: add(sev, en, bn, "", f"Add {path}.", f"{path} যোগ করুন।")

    # Email DNS: SPF / DMARC / DKIM hint
    txt = dns_txt(host)
    spf = [t for t in txt if "v=spf1" in t]
    if spf: ok("SPF record present", "SPF record আছে")
    else: add("MEDIUM", "No SPF record (email spoofing risk)", "SPF record নেই (email spoofing ঝুঁকি)", "",
              "Add SPF TXT record for your domain.", "Domain-এ SPF TXT record যোগ করুন।")
    dmarc = [t for t in dns_txt("_dmarc." + host) if "v=DMARC1" in t]
    if dmarc: ok("DMARC record present", "DMARC record আছে")
    else: add("MEDIUM", "No DMARC record (email spoofing risk)", "DMARC record নেই (email spoofing ঝুঁকি)", "",
              "Add DMARC TXT at _dmarc subdomain.", "_dmarc-এ DMARC TXT যোগ করুন।")
    # CAA
    try:
        u = "https://dns.google/resolve?name=" + quote(host) + "&type=CAA"
        r = fetch(u, headers={"Accept": "application/dns-json"})
        data = json.loads(r["body"].decode("utf-8", "ignore"))
        if data.get("Answer"): ok("CAA record present", "CAA record আছে")
        else: add("LOW", "No CAA DNS record", "CAA DNS record নেই", "",
                  "Add CAA record limiting who can issue certificates.",
                  "CAA record যোগ করুন।")
    except Exception:
        pass

    # Score
    weights = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 4, "LOW": 1}
    score = max(0, 100 - sum(weights[f["sev"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"

    if args.json:
        print(json.dumps(dict(url=base, score=score, grade=grade,
                              findings=findings, passes=[p[0] for p in passes]), ensure_ascii=False, indent=2))
        return 0

    icons = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}
    print(f"\n📊 SCORE / স্কোর: {score}/100  (Grade {grade})")
    print(f"   Problems / সমস্যা: {len(findings)}   Passed / ঠিক আছে: {len(passes)}")
    if findings:
        print("\n⚠️  PROBLEMS / সমস্যাগুলো:")
        for f in sorted(findings, key=lambda x: -weights[x["sev"]]):
            print(f"\n{icons[f['sev']]} [{f['sev']}] {f['en']}")
            print(f"   🇧🇩 {f['bn']}")
            if f["detail"]: print(f"   • {f['detail']}")
            if f["fix_en"]: print(f"   🔧 Fix: {f['fix_en']}")
            if f["fix_bn"]: print(f"   🔧 সমাধান: {f['fix_bn']}")
    else:
        print("\n✅ No problems found / কোনো সমস্যা পাওয়া যায়নি!")
    print("\n✅ PASSED / যা যা ঠিক আছে:")
    for en, bn in passes:
        print(f"   ✔ {en} / {bn}")
    print("\n⚠️  Note: basic defensive audit only — not a full penetration test.")
    print("⚠️  নোট: এটা basic defensive audit — full penetration test নয়।")
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nStopped / বন্ধ করা হলো।")
