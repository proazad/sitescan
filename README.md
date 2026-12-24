# 🔒 SiteScan (সাইট স্ক্যান)

**Defensive website security checker — নিজের সাইটের দুর্বলতা খুঁজুন, বাংলায় রিপোর্ট পান।**

SiteScan checks your own website for common security weaknesses and explains every problem **and its fix** in both **Bangla and English**, with a score out of 100. It runs anywhere Python runs — especially **Termux on Android**. No extra packages needed (Python standard library only).

> ⚠️ **Disclaimer / সতর্কতা:** Only scan websites you own or have written permission to test. Scanning others' sites without permission may be illegal. SiteScan is a basic defensive audit, **not** a full penetration test, and it never exploits, brute-forces, or damages anything.
>
> শুধু নিজের সাইট বা অনুমতি পাওয়া সাইট scan করুন। অনুমতি ছাড়া অন্যের সাইট scan করা বেআইনি হতে পারে।

---

## ✅ What it checks / কী কী check করে (A to Z)

| Area | Checks |
|---|---|
| 🔐 HTTPS/TLS | Certificate validity & expiry, TLS version, HTTP→HTTPS redirect |
| 🛡️ Security headers | HSTS, CSP, X-Frame-Options (clickjacking), X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| 🍪 Cookies | Secure, HttpOnly, SameSite flags |
| 🔑 Login pages | Login form over HTTPS, password field, autocomplete, CSRF token, rate-limit/lockout/captcha indicators, exposed admin paths (`/admin`, `/wp-admin`, `/login`…) |
| 📂 Exposed files | `/.env`, `/.git/`, backup files (`backup.zip`, `db.sql`…), `phpinfo.php`, directory listing |
| 🌐 CORS | Wide-open / reflected-origin CORS |
| ↪️ Redirects | Open-redirect parameters (`?next=`, `?url=`…) |
| 🧩 Content | Mixed content (http on https), forms submitting over HTTP, WordPress detection |
| 📧 Email DNS | SPF, DMARC, CAA records (email spoofing protection) |
| 📄 Basics | robots.txt, sitemap.xml, security.txt, server/version disclosure, homepage speed & size |

Every finding shows: **severity** (🔴 Critical / 🟠 High / 🟡 Medium / 🔵 Low), the problem in Bangla + English, and **how to fix it** in Bangla + English. Final **score /100 with grade (A–F)**.

প্রতিটা সমস্যার সাথে severity, বাংলায় ব্যাখ্যা আর **সমাধান** দেওয়া থাকে। শেষে **১০০-তে স্কোর**।

---

## 📱 Install in Termux (Android) — step by step

**Step 1.** Install **Termux** from F-Droid: https://f-droid.org/en/packages/com.termux/
(Play Store version is outdated — F-Droid থেকে নিন।)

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

**Step 6.** Run it — it will ask for your site URL:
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

### Update later / পরে update করতে
```bash
cd sitescan
git pull
```

---

## 💻 Install on PC (Windows / Linux / Mac)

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

No `pip install` needed — **zero dependencies**.

---

## 👍 Advantages / সুবিধা
- 🇧🇩 **Bangla + English** report with fix suggestions — beginners can understand
- 📱 Runs in **Termux** on any Android phone; no PC needed
- 🪶 **Zero dependencies** — only Python standard library, installs in seconds
- 🛡️ **Safe & non-destructive** — no exploitation, no brute force, no payloads; only normal requests like a browser
- 📊 Clear **score + grade** so you can track improvement
- 🆓 Free and open source (MIT)

## 👎 Limitations / অসুবিধা
- Basic audit only — it cannot find deep bugs (SQL injection, logic flaws) like a full penetration test
- Checks the homepage + common paths, not every page of a large site
- Some checks (TLS expiry) need a direct connection; behind a proxy/VPN they may be skipped
- A good score does not guarantee the site can never be hacked — keep software updated

---

## 📄 License
MIT — free to use, copy and modify. See [LICENSE](LICENSE).

## 🤝 Contributing
Issues and pull requests are welcome. Please keep checks defensive and non-destructive.
