"""
!!! INTENTIONALLY VULNERABLE WEB SECURITY LAB — "VoltVault" electronics store !!!

A deliberately insecure e-commerce app for hands-on web-security practice. Every lab can
run in two modes, flipped at runtime:
  - VULNERABLE (default): the bug is live and exploitable.
  - SECURE (safe mode): the fixed code runs, so you can watch the same attack fail.

Toggle per request with ?safe=1 / ?safe=0, or set a default on the settings bar.
In-app docs live at /learn. The catalog of bugs is defined once in labs.py.

RUN LOCALLY ONLY. Bound to 127.0.0.1. Intentionally vulnerable — never deploy this.
"""
import hashlib
import ipaddress
import os
import sqlite3
import subprocess
import uuid

from flask import (
    Flask, abort, make_response, redirect, render_template, render_template_string,
    request, send_from_directory, session, url_for,
)

from labs import all_bugs, get_bug
from seed import DB_PATH, seed

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FILES_DIR = os.path.join(BASE_DIR, "files")
UPLOADS_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOADS_DIR, exist_ok=True)

ALLOWED_UPLOAD_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".txt"}

app = Flask(__name__)
app.secret_key = "lab-only-not-secret"  # weak on purpose (see the misconfig lab)
app.config["LAB_FLAG"] = "FLAG{sst1_c0nf1g_l34k_93fa}"  # SSTI target


# --------------------------------------------------------------------------------------
# Safe-mode toggle: the heart of the lab. Every vulnerable endpoint branches on this.
# --------------------------------------------------------------------------------------
def is_safe():
    """True if the fixed code path should run for this request.

    Priority: explicit ?safe= on the request, else the session default, else False
    (vulnerable). A missing/blank value falls through to the default.
    """
    q = request.args.get("safe")
    if q is None:
        q = request.form.get("safe")
    if q is not None and q != "":
        return q in ("1", "true", "on", "yes")
    return bool(session.get("safe_mode", False))


@app.context_processor
def inject_globals():
    return {
        "current_user": session.get("username"),
        "safe_mode": is_safe(),
        "cart_count": sum(session.get("cart", {}).values()),
    }


def run_query(sql, params=()):
    """Execute SQL, log it, and return (rows, error_text)."""
    print(f"[SQL] {sql}" + (f"  params={params}" if params else ""), flush=True)
    conn = sqlite3.connect(DB_PATH)
    try:
        rows = conn.execute(sql, params).fetchall()
        conn.commit()
        return rows, None
    except Exception as e:
        print(f"[SQL ERROR] {type(e).__name__}: {e}", flush=True)
        return [], f"{type(e).__name__}: {e}"
    finally:
        conn.close()


# ======================================================================================
# SETTINGS: flip the global default safe mode
# ======================================================================================
@app.route("/settings/safe-mode", methods=["POST"])
def set_safe_mode():
    session["safe_mode"] = request.form.get("safe_mode") == "on"
    return redirect(request.form.get("next") or "/")


# ======================================================================================
# STOREFRONT (the "real app" shell)
# ======================================================================================
@app.route("/")
def index():
    rows, _ = run_query("SELECT id, name, price, description FROM parts ORDER BY id LIMIT 6")
    return render_template("index.html", featured=rows)


@app.route("/catalog")
def catalog():
    rows, _ = run_query("SELECT id, name, price, description FROM parts ORDER BY name")
    return render_template("catalog.html", parts=rows)


# --- SQLi: product search (UNION) ---
@app.route("/search")
def search():
    q = request.args.get("q", "")
    if is_safe():
        sql = "SELECT id, name, price, description FROM parts WHERE name LIKE ?"
        rows, error = run_query(sql, (f"%{q}%",))
        shown_sql = "SELECT id, name, price, description FROM parts WHERE name LIKE ?  (param)"
    else:
        shown_sql = f"SELECT id, name, price, description FROM parts WHERE name LIKE '%{q}%'"
        rows, error = run_query(shown_sql)
    return render_template("search.html", q=q, rows=rows, error=error, sql=shown_sql)


# --- SQLi: product detail (error/blind) ---
@app.route("/part")
def part():
    pid = request.args.get("id", "1")
    error = None
    if is_safe():
        try:
            pid_int = int(pid)
        except ValueError:
            abort(404)
        shown_sql = "SELECT * FROM parts WHERE id = ?  (param)"
        rows, error = run_query("SELECT * FROM parts WHERE id = ?", (pid_int,))
    else:
        shown_sql = f"SELECT * FROM parts WHERE id={pid}"
        rows, error = run_query(shown_sql)
    item = rows[0] if rows else None
    return render_template("part.html", pid=pid, item=item, error=error, sql=shown_sql)


# ======================================================================================
# CART & CHECKOUT
# ======================================================================================
@app.route("/cart")
def cart():
    cart = session.get("cart", {})
    items, total = [], 0.0
    for pid, qty in cart.items():
        rows, _ = run_query("SELECT id, name, price FROM parts WHERE id = ?", (int(pid),))
        if rows:
            _id, name, price = rows[0]
            items.append({"id": _id, "name": name, "price": price, "qty": qty,
                          "line": round(price * qty, 2)})
            total += price * qty
    return render_template("cart.html", items=items, total=round(total, 2))


@app.route("/cart/add", methods=["POST"])
def cart_add():
    pid = request.form.get("id")
    if pid:
        cart = session.get("cart", {})
        cart[pid] = cart.get(pid, 0) + 1
        session["cart"] = cart
    return redirect(request.form.get("next") or "/catalog")


@app.route("/cart/clear", methods=["POST"])
def cart_clear():
    session.pop("cart", None)
    return redirect("/cart")


@app.route("/checkout", methods=["POST"])
def checkout():
    if "user_id" not in session:
        return redirect("/login")
    cart = session.get("cart", {})
    if not cart:
        return redirect("/cart")
    rows, _ = run_query("SELECT email FROM users WHERE id = ?", (session["user_id"],))
    address = rows[0][0] if rows else "-"
    for pid, qty in cart.items():
        p, _ = run_query("SELECT name, price FROM parts WHERE id = ?", (int(pid),))
        if p:
            name, price = p[0]
            run_query(
                "INSERT INTO orders (user_id, item, total, address, note) VALUES (?,?,?,?,?)",
                (session["user_id"], f"{name} x{qty}", round(price * qty, 2), address, "-"),
            )
    session.pop("cart", None)
    return redirect("/orders")


# ======================================================================================
# SQLi: AUTH-BYPASS LOGIN
# ======================================================================================
@app.route("/login", methods=["GET", "POST"])
def login():
    user = error = shown_sql = None
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        if is_safe():
            shown_sql = "SELECT id, username, password, pw_md5, role FROM users " \
                        "WHERE username = ? AND password = ?  (param)"
            rows, error = run_query(
                "SELECT id, username, password, pw_md5, role FROM users "
                "WHERE username = ? AND password = ?", (u, p))
        else:
            shown_sql = "SELECT * FROM users WHERE username='" + u + "' AND password='" + p + "'"
            rows, error = run_query(shown_sql)
        if rows:
            user = rows[0]  # (id, username, password, pw_md5, role, email)
            session["user_id"], session["username"] = user[0], user[1]
        elif not error:
            error = "Invalid username or password."
    return render_template("login.html", user=user, error=error, sql=shown_sql)


@app.route("/logout")
def logout():
    for k in ("user_id", "username"):
        session.pop(k, None)
    return redirect("/")


# ======================================================================================
# XSS: reflected (greeting) and stored (product reviews)
# ======================================================================================
@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    safe = is_safe()
    # In safe mode the template escapes; in vuln mode it uses |safe.
    return render_template("greet.html", name=name, unsafe=not safe)


@app.route("/reviews", methods=["GET", "POST"])
def reviews():
    if request.method == "POST":
        author = request.form.get("author", "anonymous") or "anonymous"
        body = request.form.get("body", "")
        run_query("INSERT INTO comments (author, body) VALUES (?, ?)", (author, body))
        return redirect(url_for("reviews", safe=request.form.get("safe") or None))
    rows, _ = run_query("SELECT author, body FROM comments ORDER BY id")
    return render_template("reviews.html", comments=rows, unsafe=not is_safe())


# ======================================================================================
# IDOR: orders
# ======================================================================================
@app.route("/orders")
def orders():
    if "user_id" not in session:
        return redirect("/login")
    rows, _ = run_query(
        "SELECT id, item, total FROM orders WHERE user_id = ?", (session["user_id"],))
    return render_template("orders.html", orders=rows)


@app.route("/order")
def order():
    if "user_id" not in session:
        return redirect("/login")
    oid = request.args.get("id", "")
    if is_safe():
        # Fixed: scope the lookup to the logged-in user.
        rows, _ = run_query(
            "SELECT id, user_id, item, total, address, note FROM orders "
            "WHERE id = ? AND user_id = ?", (oid, session["user_id"]))
    else:
        # Vulnerable: no ownership check.
        rows, _ = run_query(
            "SELECT id, user_id, item, total, address, note FROM orders WHERE id = ?", (oid,))
    return render_template("order.html", o=rows[0] if rows else None, oid=oid)


# ======================================================================================
# COMMAND INJECTION: ping tool
# ======================================================================================
@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    cmd = output = error = None
    if host:
        if is_safe():
            try:
                ip = str(ipaddress.ip_address(host))
            except ValueError:
                error = "Enter a valid IP address."
                return render_template("ping.html", host=host, cmd=None, output=None, error=error)
            cmd = ["ping", "-c", "1", "--", ip]
            print(f"[CMD] {cmd}", flush=True)
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=10, cwd=BASE_DIR)
                output = r.stdout + r.stderr
            except subprocess.TimeoutExpired:
                output = "Command timed out."
            cmd = " ".join(cmd)
        else:
            cmd = f"ping -c 1 {host}"
            print(f"[CMD] {cmd}", flush=True)
            try:
                r = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                                   timeout=10, cwd=BASE_DIR)
                output = r.stdout + r.stderr
            except subprocess.TimeoutExpired:
                output = "Command timed out."
    return render_template("ping.html", host=host, cmd=cmd, output=output, error=error)


# ======================================================================================
# PATH TRAVERSAL: document download
# ======================================================================================
@app.route("/download")
def download():
    name = request.args.get("file")
    content = error = path = None
    if name:
        if is_safe():
            base = os.path.realpath(FILES_DIR)
            target = os.path.realpath(os.path.join(base, name))
            path = target
            if os.path.commonpath([base, target]) != base or not os.path.isfile(target):
                error = "Access denied."
            else:
                with open(target, encoding="utf-8", errors="replace") as f:
                    content = f.read()
        else:
            path = os.path.join(FILES_DIR, name)
            print(f"[FILE] {path}", flush=True)
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    content = f.read()
            except Exception as e:
                error = f"{type(e).__name__}: {e}"
    files = sorted(os.listdir(FILES_DIR))
    return render_template("download.html", files=files, name=name, content=content,
                           error=error, path=path)


# ======================================================================================
# SSTI: announcement preview
# ======================================================================================
@app.route("/preview")
def preview():
    msg = request.args.get("msg", "")
    error = None
    if is_safe():
        rendered = render_template_string("<p>{{ msg }}</p>", msg=msg) if msg else ""
    else:
        try:
            rendered = render_template_string(f"<p>{msg}</p>") if msg else ""
        except Exception as e:
            rendered = ""
            error = f"{type(e).__name__}: {e}"
    return render_template("preview.html", msg=msg, rendered=rendered, error=error)


# ======================================================================================
# AUTH LABS: weak hash, brute force, enumeration (separate account login)
# ======================================================================================
def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


@app.route("/account/login", methods=["GET", "POST"])
def account_login():
    error = None
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        rows, _ = run_query("SELECT pw_md5, role FROM users WHERE username = ?", (u,))
        if is_safe():
            # Fixed: generic message either way (no enumeration); note the real hashing fix
            # is bcrypt/argon2 — documented on the lab page.
            if not rows or rows[0][0] != md5(p):
                error = "Invalid username or password."
            else:
                resp = make_response(redirect("/panel"))
                session["panel_user"], session["panel_role"] = u, rows[0][1]
                return resp
        else:
            if not rows:
                error = "No account with that username."
            elif rows[0][0] != md5(p):
                error = "Wrong password for that user."
            else:
                resp = make_response(redirect("/panel"))
                resp.set_cookie("auth_user", u)
                resp.set_cookie("auth_role", rows[0][1])
                return resp
    return render_template("account_login.html", error=error)


@app.route("/panel")
def panel():
    if is_safe():
        user = session.get("panel_user")
        role = session.get("panel_role")  # trusted: server-side session
    else:
        user = request.cookies.get("auth_user")
        role = request.cookies.get("auth_role")  # trusted: client cookie (bug)
    if not user:
        return redirect("/account/login")
    flag = "FLAG{c00k13_r0l3_tamp3r1ng_6f2d}" if role == "admin" else None
    return render_template("panel.html", user=user, role=role, flag=flag)


@app.route("/account/logout")
def account_logout():
    for k in ("panel_user", "panel_role"):
        session.pop(k, None)
    resp = make_response(redirect("/account/login"))
    resp.delete_cookie("auth_user")
    resp.delete_cookie("auth_role")
    return resp


# ======================================================================================
# CSRF: change email
# ======================================================================================
def _csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = uuid.uuid4().hex
    return session["csrf_token"]


@app.route("/account/profile", methods=["GET", "POST"])
def profile():
    if "user_id" not in session:
        return redirect("/login")
    saved = error = None
    if request.method == "POST":
        if is_safe():
            if request.form.get("csrf_token") != session.get("csrf_token"):
                error = "CSRF token missing or invalid — request rejected."
        if not error:
            new_email = request.form.get("email", "")
            run_query("UPDATE users SET email = ? WHERE id = ?",
                      (new_email, session["user_id"]))
            saved = new_email
    rows, _ = run_query("SELECT username, email FROM users WHERE id = ?", (session["user_id"],))
    username, email = rows[0] if rows else ("?", "?")
    return render_template("profile.html", username=username, email=email, saved=saved,
                           error=error, csrf_token=_csrf_token())


@app.route("/evil")
def evil():
    return render_template("evil.html")


# ======================================================================================
# FILE UPLOAD
# ======================================================================================
@app.route("/upload", methods=["GET", "POST"])
def upload():
    saved = error = None
    if request.method == "POST":
        f = request.files.get("file")
        if f and f.filename:
            if is_safe():
                ext = os.path.splitext(f.filename)[1].lower()
                if ext not in ALLOWED_UPLOAD_EXT:
                    error = f"File type {ext or '(none)'} not allowed."
                else:
                    name = f"{uuid.uuid4().hex}{ext}"
                    f.save(os.path.join(UPLOADS_DIR, name))
                    saved = name
            else:
                f.save(os.path.join(UPLOADS_DIR, f.filename))  # trusts name + any type
                saved = f.filename
                print(f"[UPLOAD] saved {f.filename}", flush=True)
    files = sorted(os.listdir(UPLOADS_DIR))
    return render_template("upload.html", files=files, saved=saved, error=error)


@app.route("/uploads/<path:name>")
def serve_upload(name):
    if is_safe():
        # Fixed: force download, never render inline in our origin.
        return send_from_directory(UPLOADS_DIR, name, as_attachment=True,
                                   mimetype="application/octet-stream")
    return send_from_directory(UPLOADS_DIR, name)  # inline (bug)


# ======================================================================================
# SECURITY MISCONFIGURATION
# ======================================================================================
SECURITY_HEADERS = [
    "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options",
    "Strict-Transport-Security", "Referrer-Policy",
]


@app.after_request
def maybe_security_headers(resp):
    # In safe mode, add the headers the misconfig lab says are missing.
    if is_safe():
        resp.headers.setdefault("Content-Security-Policy", "default-src 'self'")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Strict-Transport-Security",
                                "max-age=63072000; includeSubDomains")
    return resp


@app.route("/config-check")
def config_check():
    safe = is_safe()
    sample = app.test_client().get("/" + ("?safe=1" if safe else ""))
    present = {h: sample.headers.get(h) for h in SECURITY_HEADERS}
    findings = {
        "debug_mode": app.debug,
        "secret_key_is_weak": app.secret_key in ("lab-only-not-secret", "dev", "", None),
        "secret_key_value": "(hidden in safe mode)" if safe else app.secret_key,
        "session_cookie_secure": app.config.get("SESSION_COOKIE_SECURE"),
        "session_cookie_httponly": app.config.get("SESSION_COOKIE_HTTPONLY", True),
        "session_cookie_samesite": app.config.get("SESSION_COOKIE_SAMESITE"),
    }
    return render_template("config_check.html", findings=findings, headers=present,
                           flag="FLAG{d3bug_m0d3_4nd_n0_h34d3rs_2b5c}")


@app.route("/boom")
def boom():
    if is_safe():
        return render_template("boom_safe.html"), 500
    data = {"parts": 10}
    return f"There are {data['prts']} products."  # KeyError on purpose


# ======================================================================================
# LEARN: the in-app documentation site, generated from labs.py
# ======================================================================================
@app.route("/learn")
def learn_index():
    return render_template("learn_index.html", bugs=all_bugs())


@app.route("/learn/<bug_id>")
def learn_bug(bug_id):
    bug = get_bug(bug_id)
    if not bug:
        abort(404)
    return render_template("learn_bug.html", bug=bug)


if __name__ == "__main__":
    seed()
    print("\n  *** VoltVault — INTENTIONALLY VULNERABLE — http://127.0.0.1:5000 ***")
    print("  *** Localhost only. Never deploy. Visit /learn to start. ***\n")
    app.run(host="127.0.0.1", port=5000, debug=True)
