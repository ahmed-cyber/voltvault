# Secure Version: How Each Endpoint Should Be Written

The fix is the same in all three cases. **Never put user input into the SQL string.**
Pass it separately as a bound parameter (`?` placeholders in `sqlite3`). The database
driver sends the query structure and the values on separate channels, so input is always
treated as *data* and is never parsed as SQL, whatever quotes or keywords it contains.

## 1. `/login`

**Vulnerable**
```python
sql = "SELECT * FROM users WHERE username='" + u + "' AND password='" + p + "'"
rows = conn.execute(sql).fetchall()
```

**Fixed**
```python
row = conn.execute(
    "SELECT id, username, role FROM users WHERE username = ? AND password = ?",
    (u, p),
).fetchone()
```

Beyond SQLi: store passwords hashed with a slow algorithm such as
`werkzeug.security.generate_password_hash` (or bcrypt/argon2). Look up the user by
username only, then call `check_password_hash(row["password_hash"], p)`. Never compare
plaintext passwords in SQL.

## 2. `/search`

**Vulnerable**
```python
sql = f"SELECT id, name, price, description FROM parts WHERE name LIKE '%{q}%'"
rows = conn.execute(sql).fetchall()
```

**Fixed**
```python
rows = conn.execute(
    "SELECT id, name, price, description FROM parts WHERE name LIKE ?",
    (f"%{q}%",),
).fetchall()
```

The `%` wildcards go into the **parameter value**, not into the SQL text. If you also want
users to search for a literal `%` or `_`, escape them in the value and add
`ESCAPE '\'`:

```python
safe = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
rows = conn.execute(
    "SELECT id, name, price, description FROM parts WHERE name LIKE ? ESCAPE '\\'",
    (f"%{safe}%",),
).fetchall()
```

## 3. `/part`

**Vulnerable**
```python
sql = f"SELECT * FROM parts WHERE id={pid}"
rows = conn.execute(sql).fetchall()
```

**Fixed**
```python
try:
    pid = int(request.args.get("id", ""))
except ValueError:
    abort(400)

row = conn.execute(
    "SELECT id, name, price, description FROM parts WHERE id = ?",
    (pid,),
).fetchone()
if row is None:
    abort(404)
```

The parameter alone fixes the injection. Validating the type with `int()` adds defense in
depth and rejects garbage early.

## Other things the vulnerable app does wrong

| Problem | Fix |
|---|---|
| Raw DB exceptions are shown to the user | Log them on the server. Show the user a generic error page. |
| `debug=True` (the Werkzeug debugger can run code) | Always `debug=False` outside local dev. |
| Executed SQL is shown on the page | Never show queries to end users. |
| `SELECT *` | Select only the columns you need. A password column should never reach the template. |
| One DB user with full rights | Connect with a least-privilege account (on a server DB such as Postgres/MySQL). |

**Dynamic identifiers.** Placeholders work for *values* only. They can't stand in for
table names, column names, or `ORDER BY` direction. If you need those to be dynamic, map
user input against a hard-coded allowlist (for example
`{"price": "price", "name": "name"}[user_choice]`). Never interpolate the raw input.

---

# XSS Fixes

## Reflected XSS: `/greet`

**Vulnerable** (`templates/greet.html` (uses `|safe` in vulnerable mode))
```jinja
<p>Hello, {{ name|safe }}!</p>
```

**Fixed**
```jinja
<p>Hello, {{ name }}!</p>
```

Jinja auto-escapes by default, turning `<` into `&lt;`, `"` into `&quot;` and so on. The
`|safe` filter (or `Markup(...)` in Python) switches that off. The fix is to stop opting
out. Only use `|safe` on HTML your own code produced, never on user input.

## Stored XSS: `/reviews`

**Vulnerable**
```jinja
<p>{{ body|safe }}</p>
```

**Fixed**
```jinja
<p>{{ body }}</p>
```

Store the raw text and **escape on output**. Escaping at output time is correct for
whatever context the text lands in. "Sanitizing on input" breaks legitimate text and
misses contexts you didn't think of. If you really must allow some HTML (rich-text
comments), run it through an allowlist sanitizer such as `nh3` or `bleach` with a short
list of permitted tags, and never allow attributes like `on*`, `style`, or `javascript:`
URLs.

## Defense in depth for XSS

| Control | What it does |
|---|---|
| `Content-Security-Policy: default-src 'self'; script-src 'self'` | The browser refuses inline scripts and event handlers, so most payloads die even if escaping fails. |
| `session` cookie with `HttpOnly` (Flask's default) | Page JavaScript can't read the cookie, so XSS can't steal it directly. |
| `SESSION_COOKIE_SAMESITE="Lax"` | Limits cross-site use of the cookie. |
| Context-aware escaping | HTML body, attributes, URLs, and JS strings each need different encoding. Never build `<script>` blocks or `href`s by concatenating user input. Use `|tojson` to pass data into JS. |

Example CSP in Flask:
```python
@app.after_request
def set_csp(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'"
    return resp
```

---

# IDOR Fix: `/order`

**Vulnerable**
```python
rows, _ = run_query(
    "SELECT id, user_id, item, total, address, note FROM orders WHERE id = ?",
    (oid,),
)
```

**Fixed**: scope the lookup to the logged-in user.
```python
row = conn.execute(
    "SELECT id, item, total, address, note FROM orders WHERE id = ? AND user_id = ?",
    (oid, session["user_id"]),
).fetchone()
if row is None:
    abort(404)   # 404, not 403: don't confirm that someone else's order exists
```

Notes:
- **Authentication ≠ authorization.** Being logged in answers "who are you?". It
  doesn't answer "may you see *this* record?". Check ownership (or role) on
  **every** request that takes an object ID: reads, updates, deletes, downloads, and
  API endpoints too.
- **Random IDs (UUIDs) are not a fix.** They make IDs harder to guess, but IDs leak
  through URLs, logs, emails, and Referer headers. The server-side ownership check is
  the fix. Unguessable IDs are only an extra layer.
- **Centralize it.** In bigger apps, put the check in one helper or decorator (e.g.
  `get_order_for_user(oid, user)`) so a new route can't forget it.
- If admins legitimately need to see all orders, make that an explicit role check:
  `WHERE id = ? AND (user_id = ? OR ? = 1)` with params `(oid, uid, int(is_admin))`. Don't let it happen just because the
  check is missing.


---

# Command Injection Fix: `/ping`

**Vulnerable**
```python
cmd = f"ping -c 1 {host}"
subprocess.run(cmd, shell=True, ...)
```

**Fixed**
```python
import ipaddress

try:
    ip = str(ipaddress.ip_address(host))      # 1. validate: must be a real IP
except ValueError:
    abort(400)

result = subprocess.run(
    ["ping", "-c", "1", "--", ip],             # 2. argument list, no shell
    capture_output=True, text=True, timeout=10,
)
```

- **No `shell=True`.** With an argument list, `;`, `|`, `&&`, `$()` and backticks are just
  characters inside one argument. No shell ever interprets them.
- **Validate against an allowlist** (a real IP, or a strict hostname regex) so the program
  never gets unexpected input.
- `--` stops input that starts with `-` being read as an option ("argument injection").
- **Better still:** avoid shelling out at all. Use a library that does the job in Python.
- Run the app as a low-privilege user, so a successful injection can do less damage.

---

# Path Traversal Fix: `/download`

**Vulnerable**
```python
path = os.path.join(FILES_DIR, name)
open(path)
```

**Fixed**
```python
from flask import send_from_directory

return send_from_directory(FILES_DIR, name)   # Flask rejects paths that escape FILES_DIR
```

Or by hand: resolve the path, then confirm it is still inside the base directory.
```python
base = os.path.realpath(FILES_DIR)
target = os.path.realpath(os.path.join(base, name))
if os.path.commonpath([base, target]) != base or not os.path.isfile(target):
    abort(404)
```

- **Check after resolving.** `realpath` collapses `..`, symlinks, and absolute paths.
  Checking the *raw* string for `"../"` misses encodings, absolute paths, and symlinks.
- **Best:** don't take file paths from users at all. Map an ID to a filename on the server,
  e.g. `{"returns": "returns_policy.txt", ...}[doc_id]`, or look it up in the DB.
- Keep secrets and source code outside any directory the app serves files from.

---

# SSTI Fix: `/preview`

**Vulnerable**
```python
render_template_string(f"<p>{msg}</p>")        # user input becomes template CODE
```

**Fixed**
```python
render_template_string("<p>{{ msg }}</p>", msg=msg)   # user input is template DATA
```

or simply put `{{ msg }}` in a template file and call `render_template(..., msg=msg)`.

- This is the same lesson as SQL injection: **keep code and data separate.** The template
  is code. User input must only ever be passed in as a variable.
- Auto-escaping does **not** protect you here. The injection happens before rendering,
  when the template source is built.
- If users really must write templates (e.g. email designers), use Jinja's
  `SandboxedEnvironment` or a logic-less format, and treat it as a high-risk feature.

---

# Authentication Fixes: `/account/login` and `/panel`

## 1. Password hashing

**Vulnerable**
```python
def md5(s):
    return hashlib.md5(s.encode()).hexdigest()   # fast, unsalted
```

**Fixed** — use a slow, salted, purpose-built password hash:
```python
from werkzeug.security import generate_password_hash, check_password_hash

# at signup:
pw_hash = generate_password_hash(password)   # PBKDF2/scrypt, random salt, many rounds

# at login:
if check_password_hash(row["pw_hash"], password):
    ...
```
bcrypt and argon2 (`argon2-cffi`) are also good choices. The point:
- **Salted:** a random per-user salt means identical passwords get different hashes, so one
  precomputed table can't crack them all.
- **Slow:** thousands of rounds make offline guessing expensive. MD5/SHA-256 are *fast*,
  which is exactly wrong for passwords.

## 2. Rate limiting / brute-force protection

- Limit attempts per account and per IP (e.g. `Flask-Limiter`), with increasing delays.
- Lock or add a cooldown after N failures; alert on bursts.
- Add a CAPTCHA or step-up challenge after repeated failures.
- Prefer MFA — even a correct password shouldn't be enough on its own for sensitive accounts.

## 3. Username enumeration

**Vulnerable**
```python
if not rows:
    error = "No account with that username."
elif rows[0][0] != md5(p):
    error = "Wrong password for that user."
```

**Fixed** — one generic message, and constant-ish work either way:
```python
error = "Invalid username or password."   # identical for both cases
```
Also avoid timing leaks: verify a password hash even when the user doesn't exist (hash a
dummy value) so the response time doesn't reveal which usernames are real. The same applies
to signup ("if this email exists we've sent a link") and password reset.

## 4. Authorization via cookies

**Vulnerable**
```python
resp.set_cookie("auth_role", role)         # client can edit this
...
if request.cookies.get("auth_role") == "admin":   # trusts it
```

**Fixed** — never trust a client-supplied value for authorization. Store only an opaque
session ID in the cookie and keep the real identity/role on the server:
```python
session["user_id"] = user_id        # Flask signs the cookie; tampering invalidates it
...
role = db_lookup_role(session["user_id"])   # re-read role from the DB, server-side
if role == "admin":
    ...
```
- Flask's `session` is **signed** with `secret_key`, so edits are detected and rejected.
  (That only works if `secret_key` is secret — see the path-traversal lab for why leaking
  source is so bad.)
- Set cookies `HttpOnly`, `Secure`, and `SameSite`.
- Signed ≠ encrypted: don't put secrets *in* the session cookie; keep sensitive state
  server-side and reference it by ID.

---

# CSRF Fix: `/account/profile`

The server must verify that a state-changing request came from *its own* pages, not just
that a valid cookie was attached.

**Anti-CSRF token** (the standard fix). Easiest with `Flask-WTF`:
```python
from flask_wtf import CSRFProtect
csrf = CSRFProtect(app)
```
```jinja
<form method="post">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  ...
</form>
```
The token is random per session, embedded in the form, and checked on submit. An attacker
page can't read it (same-origin policy) or guess it, so a forged request is rejected.

**Defense in depth:**
- `SESSION_COOKIE_SAMESITE = "Lax"` (or `"Strict"`) — the browser won't send the session
  cookie on cross-site POSTs. Flask defaults to `Lax`. Good, but don't rely on it alone;
  not every client enforces it the same way.
- Never perform state changes on `GET`. Use `POST`/`PUT`/`DELETE` so a link or `<img>` can't
  trigger them.
- For sensitive changes (password, email), re-prompt for the current password.
- For APIs, require a custom header (e.g. a bearer token) that cross-site forms can't set.

---

# File Upload Fix: `/upload`

**Vulnerable**
```python
path = os.path.join(UPLOADS_DIR, f.filename)   # trusts client filename + any type
f.save(path)
# served inline from the app origin via /uploads/<name>
```

**Fixed** — allowlist the type, generate your own name, serve safely:
```python
import os, uuid
from werkzeug.utils import secure_filename

ALLOWED = {".png", ".jpg", ".jpeg", ".pdf"}

ext = os.path.splitext(f.filename)[1].lower()
if ext not in ALLOWED:
    abort(400)

name = f"{uuid.uuid4().hex}{ext}"            # never reuse the client's name
f.save(os.path.join(UPLOADS_DIR, name))
```
Serve downloads so the browser never renders them as active content:
```python
return send_from_directory(
    UPLOADS_DIR, name,
    as_attachment=True,                       # download, don't render inline
    mimetype="application/octet-stream",
)
```

Checklist:
- **Allowlist** extensions *and* verify the real content type (magic bytes), not just the
  name. Extensions lie.
- **Generate the stored filename** yourself (UUID). This kills path traversal via the name,
  overwrites, and surprising characters. `secure_filename` strips dangerous parts if you
  must keep something human-readable.
- **Store uploads outside the web root**, or serve them only through a handler that forces
  download and sets a restrictive `Content-Type` and `Content-Disposition: attachment`.
- Serve user uploads from a **separate domain** (e.g. a sandbox/CDN host) so even an HTML
  file can't run in your app's origin or read its cookies.
- **Limit size** (`MAX_CONTENT_LENGTH`) and strip metadata where relevant.
- On servers that execute scripts, make the upload directory non-executable.

---

# Security Misconfiguration Fixes

These are setup problems, so the fixes are in configuration and deployment, not one route.

## Debug mode & error handling
```python
app.run(host="127.0.0.1", port=5000)     # debug defaults to False
# In production, run under gunicorn/uwsgi, never the dev server.
```
- **Never** run with `debug=True` outside your own machine. The interactive debugger can
  execute code.
- Show users a generic error page; log the details server-side only:
```python
@app.errorhandler(500)
def server_error(e):
    app.logger.exception("Unhandled error")
    return render_template("error.html"), 500
```

## Secret key
- Load it from the environment or a secrets manager, never hard-code or commit it:
```python
app.secret_key = os.environ["SECRET_KEY"]   # fail fast if unset
```
- Make it long and random (`secrets.token_hex(32)`). If it leaks, rotate it — every signed
  session becomes forgeable (this is why the path-traversal source leak was so serious).

## Secure cookies
```python
app.config.update(
    SESSION_COOKIE_SECURE=True,      # only sent over HTTPS
    SESSION_COOKIE_HTTPONLY=True,    # JS can't read it (Flask default)
    SESSION_COOKIE_SAMESITE="Lax",   # limits cross-site sending (CSRF defense)
)
```

## Security response headers
Set these on every response (or use `flask-talisman`, which does most of it):
```python
@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"          # or CSP frame-ancestors 'none'
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    return resp
```
| Header | What it stops |
|---|---|
| `Content-Security-Policy` | Most XSS, by refusing inline/foreign scripts |
| `X-Content-Type-Options: nosniff` | Browser guessing a file's type (e.g. running a "text" file as script) |
| `X-Frame-Options` / `frame-ancestors` | Clickjacking (your page inside someone's iframe) |
| `Strict-Transport-Security` | Downgrade to plain HTTP |
| `Referrer-Policy` | Leaking URLs (which can contain IDs/tokens) to other sites |

## General hygiene
- Keep dependencies patched (`pip-audit`, Dependabot). Known-vulnerable libraries are a
  Top-10 category on their own.
- Disable or protect admin/debug endpoints; remove sample data and default accounts.
- Run with least privilege; don't expose the dev server; bind to loopback in development.
