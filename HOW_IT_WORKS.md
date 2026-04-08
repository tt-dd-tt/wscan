# How wscan works

wscan is a command-line tool that visits a website and looks for common security weaknesses.
It does this automatically, the same way a security professional would do it manually — but faster.

---

## The two modes

**Passive mode** (default) — safe, just looks and listens. No harmful input is sent.
**Active mode** (`--active`) — sends crafted inputs to find injection vulnerabilities.

---

## What happens step by step

### Step 1 — Crawling
wscan starts at the URL you give it and follows every link it finds, staying on the same domain.
It builds up a list of all the pages on the site to check.

Think of it like a spider walking across a web, mapping every thread.

---

### Step 2 — TLS / HTTPS check (passive)
wscan checks whether the site uses encrypted HTTPS or plain HTTP.

- Is the site served over HTTPS at all?
- If you visit the HTTP version, does it redirect you to HTTPS?
- Does the TLS handshake succeed, or is the certificate invalid/expired?

**Why it matters:** plain HTTP means anyone on the same network can read your traffic.

---

### Step 3 — Security headers check (passive)
When a server responds to a request, it sends back a set of "headers" — small pieces of metadata.
Some of these headers tell the browser how to behave securely.

wscan checks if these are present:

| Header | What it does |
|---|---|
| `Content-Security-Policy` | Tells the browser which scripts are allowed to run. Blocks XSS. |
| `Strict-Transport-Security` | Forces the browser to always use HTTPS. |
| `X-Frame-Options` | Prevents your site being embedded in an iframe (clickjacking). |
| `X-Content-Type-Options` | Stops the browser guessing what type a file is. |
| `Referrer-Policy` | Controls how much URL info is shared when clicking links. |
| `Permissions-Policy` | Restricts access to camera, mic, location, etc. |

It also flags headers that give away too much info about the server:

| Header | Problem |
|---|---|
| `Server` | Reveals what web server software you're running. |
| `X-Powered-By` | Reveals the framework (e.g. PHP, Express). |

**Why it matters:** missing headers leave the browser without instructions, making attacks easier.

---

### Step 4 — CORS check (passive)
CORS (Cross-Origin Resource Sharing) is a rule that controls which websites are allowed to
make requests to your site using JavaScript.

wscan sends a request pretending to come from `https://evil.attacker.com` and checks:

- Does the server respond with `Access-Control-Allow-Origin: *`? (allows everyone)
- Does it reflect the attacker origin back and also allow cookies?

**Why it matters:** a misconfigured CORS policy lets other websites silently read your users' data.

---

### Step 5 — Sensitive file disclosure (passive)
wscan tries visiting a list of file paths that should never be public.
If any return a real response, that's a finding.

Examples of what it checks:

| File | What it could expose |
|---|---|
| `/.env` | Database passwords, API keys, secrets |
| `/.git/config` | Your source code repository |
| `/wp-config.php` | WordPress database credentials |
| `/phpinfo.php` | Full server configuration |
| `/dump.sql` | Your entire database |
| `/.htpasswd` | Hashed user passwords |
| `/api/swagger.json` | All API endpoints and their parameters |

**Why it matters:** these files are sometimes accidentally left accessible and can hand an attacker everything they need.

---

### Step 6 — CSRF check (passive)
CSRF (Cross-Site Request Forgery) is an attack where a malicious website tricks your browser
into submitting a form on your behalf without you knowing.

wscan looks at every form on every page and checks whether it includes a secret token field
(like `csrf_token` or `authenticity_token`). Without one, forms can be submitted from anywhere.

**Why it matters:** without CSRF protection, an attacker can make logged-in users take actions they didn't intend.

---

### Step 7 — Reflected XSS probes (active only)
XSS (Cross-Site Scripting) is when an attacker injects their own code into your page,
which then runs in another user's browser.

wscan injects a harmless probe string (e.g. `<wscan-probe>wscan_xss_probe</wscan-probe>`)
into every URL parameter and form field, then checks whether it appears in the response
without being escaped.

- If the server echoes `<wscan-probe>` back as raw HTML → vulnerable.
- If it echoes `&lt;wscan-probe&gt;` (encoded) → safe.

**Why it matters:** XSS lets attackers steal session cookies, redirect users, or completely take over a page.

---

### Step 8 — SQL injection probes (active only)
SQL injection is when user input is inserted directly into a database query without sanitisation,
letting an attacker read, modify, or delete data.

wscan injects characters that break SQL syntax (like `'`, `'; --`, `" OR "1"="1`) into every
URL parameter and form field, then checks whether the response contains a database error message.

Examples of errors it looks for:
- MySQL: `You have an error in your SQL syntax`
- PostgreSQL: `syntax error at or near`
- MSSQL: `Unclosed quotation mark`
- Oracle: `ORA-01756`

**Why it matters:** SQL injection is one of the most dangerous vulnerabilities. It can expose your entire database.

---

### Step 9 — Open redirect probes (active only)
An open redirect is when a URL parameter on your site can redirect users to any external website.
Attackers use this to send phishing links that appear to come from a trusted domain.

wscan looks for parameters with names like `redirect`, `url`, `next`, `return`, `goto`, etc.,
injects an external URL as the value, and checks whether the server actually redirects there.

**Why it matters:** users trust links from familiar domains. Open redirects exploit that trust.

---

## How findings are rated

Every finding is given a severity level:

| Level | Meaning |
|---|---|
| **Critical** | Immediate risk. Data exposure or full compromise possible. |
| **High** | Serious weakness. Should be fixed urgently. |
| **Medium** | Meaningful risk, but harder to exploit or limited impact. |
| **Low** | Minor issue. Good hygiene fix. |
| **Info** | Not a vulnerability, but worth knowing. |

---

## Output

Results are printed to the terminal with colours and a summary.
With `--output report.json` you also get a machine-readable JSON file with all findings,
URLs, evidence, and remediation advice.
