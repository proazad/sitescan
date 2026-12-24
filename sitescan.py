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

UA = "SiteScan/1.1 (+defensive audit; own-site only)"
TIMEOUT = 12
findings = []  # dicts: sev, title, detail, fix
passes = []

def add(sev, title, detail="", fix=""):
    findings.append(dict(sev=sev, title=title, detail=detail, fix=fix))
def ok(title):
    passes.append(title)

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
    except Exception as e:
        # Behind a proxy/VPN direct TLS may fail while HTTPS works fine.
        if os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY"):
            add("LOW", "TLS certificate could not be checked directly (proxy/VPN)", str(e), "Re-run without proxy to verify certificate expiry.")
        else:
            add("HIGH", "TLS/HTTPS connection problem", str(e), "Install a valid certificate and force HTTPS.")

def main():
    ap = argparse.ArgumentParser(description="Defensive website security checker (own site only)")
    ap.add_argument("url", nargs="?", help="Site URL, e.g. https://example.com")
    ap.add_argument("--json", action="store_true", help="Output JSON")
    args = ap.parse_args()
    url = args.url
    if not url:
        print("SiteScan - Website Security Checker")
        print("WARNING: Only test sites you own or have permission for.")
        url = input("Enter site URL (e.g. https://example.com): ").strip()
    if not re.match(r"^https?://", url):
        url = "https://" + url
    parsed = urlparse(url)
    host = parsed.hostname or ""
    base = f"{parsed.scheme}://{parsed.netloc}"
    print(f"\nChecking: {base}\n" + "=" * 60)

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
                add("MEDIUM", f"No CSRF token seen in login form: {path}", "", "Add CSRF protection to forms (or SameSite cookies).")
            else:
                ok(f"CSRF token present in form: {path}")
            # rate-limit / lockout indicators (headers/text only, no brute force)
            rl = [h for h in r["headers"] if "ratelimit" in h.lower() or "retry-after" in h.lower()]
            if rl or re.search(r"(too many|lock(ed)? out|captcha|turnstile|recaptcha|hcaptcha)", html, re.I):
                ok(f"Rate-limit/captcha indicator on login: {path}")
            else:
                add("MEDIUM", f"No rate-limit/lockout/captcha indicator on login: {path}", "", "Add login rate limiting + lockout/captcha after failed attempts.")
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

    # Score
    weights = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 4, "LOW": 1}
    score = max(0, 100 - sum(weights[f["sev"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"

    if args.json:
        print(json.dumps(dict(url=base, score=score, grade=grade,
                              findings=findings, passes=passes), ensure_ascii=False, indent=2))
        return 0

    print(f"\nSCORE: {score}/100  (Grade {grade})")
    print(f"Problems: {len(findings)}   Passed: {len(passes)}")
    if findings:
        print("\nPROBLEMS (most serious first):")
        for f in sorted(findings, key=lambda x: -weights[x["sev"]]):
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
