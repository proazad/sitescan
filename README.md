# SiteScan v1.2 - Deep Scan

**Defensive website security checker - deep A-to-Z scan for small/medium websites, with a clear English report.**

New in v1.2: **deep crawl** (up to 30 same-site pages from homepage + sitemap), **Google PageSpeed Insights** scores, **Google Safe Browsing** check (free API key), expanded exposed-file list, TLS cipher/SAN/old-version checks, DNS MX/NS records, HTTP method check, broken-link / SEO / outdated-JavaScript-library detection.

SiteScan checks your own website for common security weaknesses and explains every problem **and its fix** in clear **English**, with a score out of 100. It runs anywhere Python runs - especially **Termux on Android**. No extra packages needed (Python standard library only).

> **Disclaimer:** Only scan websites you own or have written permission to test. Scanning others' sites without permission may be illegal. SiteScan is a basic defensive audit, **not** a full penetration test, and it never exploits, brute-forces, or damages anything.
>
---

## What it checks (A to Z)

| Area | Checks |
|---|---|
| HTTPS/TLS | Certificate validity & expiry, TLS version, HTTP→HTTPS redirect |
| Security headers | HSTS, CSP, X-Frame-Options (clickjacking), X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Cookies | Secure, HttpOnly, SameSite flags |
| Login pages | Login form over HTTPS, password field, autocomplete, CSRF token, rate-limit/lockout/captcha indicators, exposed admin paths (`/admin`, `/wp-admin`, `/login`…) |
| Exposed files | `/.env`, `/.git/`, backup files (`backup.zip`, `db.sql`…), `phpinfo.php`, directory listing |
| CORS | Wide-open / reflected-origin CORS |
| Redirects | Open-redirect parameters (`?next=`, `?url=`…) |
| Content | Mixed content (http on https), forms submitting over HTTP, WordPress detection |
| Email DNS | SPF, DMARC, CAA records (email spoofing protection) |
| Basics | robots.txt, sitemap.xml, security.txt, server/version disclosure, homepage speed & size |
| **Deep crawl** | Up to 30 same-site pages (homepage + sitemap, polite rate): per-page headers, mixed content, forms (HTTPS action, password autocomplete), inline handlers, `eval()` patterns, external script domains, outdated JS libraries (jQuery/Bootstrap/Lodash…), broken internal links, missing title/meta description/image alt, large/slow pages |
| **Google PageSpeed** | Mobile Performance / SEO / Accessibility / Best-Practices scores from Google PageSpeed Insights |
| **Google Safe Browsing** | Checks if Google flags the site for malware/phishing (needs free API key, see below) |
| Server/DNS | HTTP methods (OPTIONS), TLS cipher + certificate SAN subdomains + old TLS 1.0/1.1, DNS SPF/DMARC/CAA/MX/NS |

> Note: some protections (CSRF Origin check, login lockout after failed attempts) run server-side and are invisible from outside. SiteScan reports those as **"could not be verified from outside"** (low severity) - that is not proof they are missing.

Every finding shows: **severity** (CRITICAL / HIGH / MEDIUM / LOW), the problem, and **how to fix it**. Final **score /100 with grade (A-F)**.

---

## Install in Termux (Android) - step by step

**Step 1.** Install **Termux** from F-Droid: https://f-droid.org/en/packages/com.termux/
(The Play Store version is outdated - get it from F-Droid.)

**Step 2.** Open Termux and update packages:
```bash
pkg update && pkg upgrade -y
```

**Step 3.** Install Python and Git:
```bash
pkg install python git -y
```

**Step 4.** Download SiteScan:
```bash
git clone https://github.com/proazad/sitescan.git
```

**Step 5.** Enter the folder:
```bash
cd sitescan
```

**Step 6.** Run it - it will ask for your site URL:
```bash
python sitescan.py
```
Then type your site link, e.g. `https://example.com` and press Enter.

**Or** give the URL directly:
```bash
python sitescan.py https://example.com
```

**JSON output** (for saving/sharing the report):
```bash
python sitescan.py https://example.com --json > report.json
```

**Deep scan options** (deep + Google is the default):
```bash
python sitescan.py https://example.com            # deep scan, 30 pages, Google checks
python sitescan.py https://example.com --pages 10 # crawl only 10 pages (faster)
python sitescan.py https://example.com --quick    # homepage-only quick scan
python sitescan.py https://example.com --no-google
```

### Optional free Google API keys
PageSpeed works without a key, but Google's shared quota often runs out ("quota exceeded"). A free key fixes that. Safe Browsing **needs** a free key; without it that one check is skipped and the scan still finishes.

1. Go to https://console.cloud.google.com/ and create a project (free).
2. Enable **PageSpeed Insights API** and **Safe Browsing API** (APIs & Services → Library).
3. APIs & Services → Credentials → Create credentials → API key.
4. In Termux, set the keys before running (never share/commit your keys):
```bash
export PAGESPEED_API_KEY="your-key-here"
export SAFE_BROWSING_API_KEY="your-key-here"
python sitescan.py https://example.com
```

### Update later
```bash
cd sitescan
git pull
```

---

## Install on PC (Windows / Linux / Mac)

1. Install Python 3.8+ from https://www.python.org/downloads/
2. Download/clone this repo:
   ```bash
   git clone https://github.com/proazad/sitescan.git
   cd sitescan
   ```
3. Run:
   ```bash
   python sitescan.py https://example.com
   ```
   (On some systems use `python3` instead of `python`.)

No `pip install` needed - **zero dependencies**.

---

## Advantages
- **Clean English report** with fix suggestions - renders correctly in Termux (Bangla script breaks in the Termux font, so output is English only)
- Runs in **Termux** on any Android phone; no PC needed
- **Zero dependencies** - only Python standard library, installs in seconds
- **Safe & non-destructive** - no exploitation, no brute force, no payloads; only normal requests like a browser
- Clear **score + grade**, problems grouped by category, so you can track improvement
- Deep crawl + Google scores in one run, still one Python file
- Free and open source (MIT)

## Limitations
- Defensive audit only - it cannot find deep bugs (SQL injection, logic flaws) like a full penetration test; no exploitation, brute force, or injection payloads, ever
- Deep crawl is capped (30 pages default) - made for small/medium sites, not every page of a huge site
- Google checks need internet and Google quota; if Google is unreachable/quota-exceeded they are skipped and the rest of the scan still finishes
- Some checks (TLS expiry) need a direct connection; behind a proxy/VPN they may be skipped
- Server-side protections (lockout, Origin check) cannot be verified from outside - reported as "could not verify", not as definite problems
- A good score does not guarantee the site can never be hacked - keep software updated

---

## License
MIT - free to use, copy and modify. See [LICENSE](LICENSE).

## Contributing
Issues and pull requests are welcome. Please keep checks defensive and non-destructive.
