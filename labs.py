"""
Single source of truth for the lab catalog.

Every lab is described here once. The /learn pages, the index, the per-bug docs,
and the README are all generated from this list, so the docs can never drift from
the code. Each endpoint in app.py reads `safe mode` at runtime (see is_safe) and
runs either its vulnerable path or its fixed path, so a learner can flip the same
page between broken and fixed behaviour and watch the difference.

Fields per bug:
  id          short slug, used in URLs (/learn/<id>) and ?safe toggles
  title       human name
  category    OWASP Top 10 (2021) category
  severity    high | medium | low   (rough, for sorting/filtering)
  difficulty  easy | medium | hard  (how hard to exploit by hand)
  routes      the app routes where you practise this
  summary     one-line description
  idea        2-3 sentences: what the bug is and why it happens
  server_side True if exploiting it runs code / reads files ON THE SERVER
              (these are the ones that would be dangerous to host publicly)
  test_steps  ordered list of "how to test it yourself" (techniques, not spoilers)
  bad         what the VULNERABLE behaviour looks like
  good        what the SECURE behaviour looks like
  fix         short code/explanation of the fix (full detail lives on the page)
"""

BUGS = [
    {
        "id": "sqli-login",
        "title": "SQL Injection — Auth Bypass",
        "category": "A03: Injection",
        "severity": "high",
        "difficulty": "easy",
        "routes": ["/login"],
        "server_side": False,
        "summary": "Log in without a valid password by injecting into the login query.",
        "idea": (
            "The login query is built by pasting your input straight into a SQL string. "
            "By closing the quote and commenting out the rest, you can make the WHERE "
            "clause always true and skip the password check entirely."
        ),
        "test_steps": [
            "Log in normally first so you see a success message to compare against.",
            "In the username field, close the string with a single quote, then neutralise "
            "the password check — either make the condition always true, or comment out the "
            "rest of the query.",
            "Try to land specifically as 'admin' rather than just the first row.",
            "Read the 'Executed SQL' box on the page to see exactly what your input built.",
        ],
        "examples": [
            {
                "label": 'Type in the Username field, put anything in Password, click Log in',
                "kind": 'paste',
                "code": "admin'-- ",
            },
            {
                "label": 'Or this in the Username field (always-true condition)',
                "kind": 'paste',
                "code": "' OR '1'='1'-- ",
            },
            {
                "label": 'Compare with the fixed version — same input now fails',
                "kind": 'steps',
                "code": 'Flip Safe mode ON (top bar).\nType the same payload in Username, click Log in.\nYou get “Invalid username or password.”',
            },
        ],
        "bad": "Any password works; you log in as admin. The raw SQL is shown and the "
               "query structure bends to your input.",
        "good": "The same payloads fail with 'Invalid username or password'. Your input is "
                "sent as a bound parameter, so quotes and comments are just text.",
        "fix": "Use a parameterized query: "
               "`WHERE username = ? AND password = ?` with the values passed separately. "
               "Also hash passwords and look up by username only.",
    },
    {
        "id": "sqli-union",
        "title": "SQL Injection — UNION Extraction",
        "category": "A03: Injection",
        "severity": "high",
        "difficulty": "medium",
        "routes": ["/search"],
        "server_side": False,
        "summary": "Pull data out of other tables through the product search.",
        "idea": (
            "Search builds a LIKE clause from your input. By closing the string and adding "
            "a UNION SELECT, you append rows from any table you like to the results."
        ),
        "test_steps": [
            "Search normally and note how many columns the results table has.",
            "Work out the column count the query returns (ORDER BY n, or add NULLs).",
            "Close the LIKE string, UNION SELECT your own columns, and comment out the "
            "trailing %'.",
            "Use sqlite_master to list tables, then read from the one holding the flag.",
        ],
        "examples": [
            {
                "label": 'Type in the Search box, click Search — first find the column count',
                "kind": 'paste',
                "code": "zzz' ORDER BY 4-- ",
            },
            {
                "label": 'Type in the Search box — then build your UNION to pull from another table',
                "kind": 'paste',
                "code": "zzz' UNION SELECT 1,name,price,description FROM parts-- ",
            },
            {
                "label": 'Goal: reach the secrets table. Adapt the UNION above to SELECT from it.',
                "kind": 'steps',
                "code": 'Use the column count you confirmed.\nSwap the table/columns to target the secrets table.\nThe flag appears as one of the result rows.',
            },
        ],
        "bad": "The results table fills with rows from other tables, including the secrets "
               "flag.",
        "good": "The % wildcards go into a bound parameter; a UNION in the box is matched "
                "as literal text and returns nothing.",
        "fix": "`WHERE name LIKE ?` with the value `f\"%{q}%\"` passed as a parameter. "
               "Escape LIKE wildcards if users should search for literal % or _.",
    },
    {
        "id": "sqli-blind",
        "title": "SQL Injection — Error & Blind",
        "category": "A03: Injection",
        "severity": "high",
        "difficulty": "hard",
        "routes": ["/part"],
        "server_side": False,
        "summary": "Extract data with no quotes, via errors and true/false differences.",
        "idea": (
            "The product id is dropped into the query with no quotes, so anything after the "
            "number is raw SQL. Even with no visible output, a true/false condition that "
            "changes the page becomes a one-bit oracle you can repeat per character."
        ),
        "test_steps": [
            "Send a stray quote or bad token and read the error text on the page.",
            "Compare `id=1 AND 1=1` (shows the part) with `id=1 AND 1=2` (not found) — that "
            "difference is your oracle.",
            "Use substr()/unicode()/length() on a subquery to recover a value one character "
            "at a time.",
            "For a time-based version, make the DB do heavy work only when a condition is "
            "true (SQLite has no SLEEP — think randomblob) and compare response times.",
        ],
        "examples": [
            {
                "label": 'Type in the Product ID box, click View — triggers a visible error',
                "kind": 'paste',
                "code": "1'",
            },
            {
                "label": 'Type in the Product ID box — TRUE condition shows the product',
                "kind": 'paste',
                "code": '1 AND 1=1',
            },
            {
                "label": 'Type in the Product ID box — FALSE condition shows “not found”',
                "kind": 'paste',
                "code": '1 AND 1=2',
            },
            {
                "label": 'Turn that into a yes/no oracle',
                "kind": 'steps',
                "code": "Replace 1=1 with a condition about data you want, using substr()/length() on a subquery.\nIf the product shows, the condition is TRUE; if “not found”, it's FALSE.\nRepeat per character to recover a value.",
            },
        ],
        "bad": "Raw database errors are shown, and true vs false conditions change the page "
               "so you can read any value bit by bit.",
        "good": "id is validated as an integer and bound as a parameter; junk is rejected "
                "and errors are generic.",
        "fix": "`WHERE id = ?` with `int(id)` validation, and show a generic error page "
               "instead of the exception.",
    },
    {
        "id": "xss-reflected",
        "title": "Reflected XSS",
        "category": "A03: Injection",
        "severity": "medium",
        "difficulty": "easy",
        "routes": ["/greet"],
        "server_side": False,
        "summary": "Get the browser to run your script from a crafted URL.",
        "idea": (
            "Your input is echoed into the page without escaping (the template opts out with "
            "|safe). The browser can't tell your text from the page's own HTML, so markup you "
            "send is parsed and scripts run."
        ),
        "test_steps": [
            "Submit harmless HTML (bold/italic). Does it render as formatting or show as text?",
            "View page source to see exactly where your input lands.",
            "Try script execution — with a <script> tag, then with an event handler that "
            "fires on its own (e.g. a broken image).",
            "Prove impact on your own lab: read document.cookie or the logged-in name and "
            "log it to the console.",
        ],
        "examples": [
            {
                "label": 'Type in the ‘Your name’ box, click Greet me',
                "kind": 'paste',
                "code": '<b>hello</b>',
            },
            {
                "label": 'Type in the box — pops an alert (proves script runs)',
                "kind": 'paste',
                "code": '<img src=x onerror=alert(document.domain)>',
            },
            {
                "label": 'Compare with the fix',
                "kind": 'steps',
                "code": 'Flip Safe mode ON.\nType the same payload, click Greet me.\nIt now shows as plain text instead of running.',
            },
        ],
        "bad": "Your HTML/JS runs in the page as if the site wrote it.",
        "good": "The same input shows up as literal text; angle brackets are escaped.",
        "fix": "Let Jinja auto-escape (drop |safe). Add a Content-Security-Policy as defence "
               "in depth.",
    },
    {
        "id": "xss-stored",
        "title": "Stored XSS",
        "category": "A03: Injection",
        "severity": "high",
        "difficulty": "easy",
        "routes": ["/reviews"],
        "server_side": False,
        "summary": "Persist a script that runs for every visitor.",
        "idea": (
            "A review/comment is saved as-is and rendered raw for everyone who views the "
            "page. Unlike reflected XSS, no crafted link is needed — the payload runs for "
            "every future visitor."
        ),
        "test_steps": [
            "Post a comment containing markup and reload — is it rendered or shown as text?",
            "Log out or open a private window: the payload still runs, for everyone.",
            "Keep payloads harmless (console.log). A page-breaking one clears on the next "
            "restart (the DB reseeds).",
        ],
        "examples": [
            {
                "label": 'In the Review box type this, then click Post review',
                "kind": 'paste',
                "code": '<b>stored test</b>',
            },
            {
                "label": 'A script payload that runs for every visitor',
                "kind": 'paste',
                "code": "<img src=x onerror=alert('stored xss')>",
            },
            {
                "label": 'See that it persists',
                "kind": 'steps',
                "code": 'Post the review, then reload /reviews — it runs again.\nOpen a private window (logged out) and visit /reviews — it still runs, for everyone.\nFlip Safe mode ON and reload: it shows as text instead.',
            },
        ],
        "bad": "Everyone who opens the page runs your stored script.",
        "good": "Stored text is escaped on output and shows literally.",
        "fix": "Escape on output (drop |safe). If some HTML must be allowed, run it through "
               "an allowlist sanitizer (nh3/bleach).",
    },
    {
        "id": "idor",
        "title": "IDOR — Broken Access Control",
        "category": "A01: Broken Access Control",
        "severity": "high",
        "difficulty": "easy",
        "routes": ["/orders", "/order"],
        "server_side": False,
        "summary": "Read other people's orders by changing the id in the URL.",
        "idea": (
            "The order page checks that you are logged in, but not that the order belongs to "
            "you. Changing the id returns anyone's record."
        ),
        "test_steps": [
            "Log in normally (no SQLi needed) and note your own order ids.",
            "Change the id to one that isn't yours — what leaks about other customers?",
            "Script a loop over a range of ids with your session cookie to find them all, "
            "including the one with a flag.",
            "Ask: would random UUID ids actually fix this, or just hide it?",
        ],
        "examples": [
            {
                "label": 'Log in, open your orders, then change the id',
                "kind": 'steps',
                "code": "Log in via /login as alice / alice123.\nClick Orders (top right) to see your own orders.\nClick one — note the URL ends with ?id=<number>.\nIn the Order ID box type a different number (e.g. 4) and click View.\nYou see an order that isn't yours — one holds a flag.\nFlip Safe mode ON and try id=4 again: “Order not found.”",
            },
        ],
        "bad": "You can open any order id and read another customer's details.",
        "good": "Orders that aren't yours return 'not found'; the lookup is scoped to you.",
        "fix": "`WHERE id = ? AND user_id = ?`, returning 404 if no row. Authentication is "
               "not authorization — check ownership on every object access.",
    },
    {
        "id": "cmdi",
        "title": "Command Injection",
        "category": "A03: Injection",
        "severity": "high",
        "difficulty": "medium",
        "routes": ["/ping"],
        "server_side": True,
        "summary": "Run arbitrary shell commands via a 'ping a host' tool.",
        "idea": (
            "Your input is pasted into a shell command string and run with shell=True. Shell "
            "metacharacters let you end the ping and start your own command."
        ),
        "test_steps": [
            "Ping a normal host and read the 'Executed command' box.",
            "Chain a second command with a shell separator, then with command substitution.",
            "List the project dir and read the command-injection flag file.",
            "Keep to read-only commands (ls, whoami, cat). Never delete or modify anything.",
        ],
        "examples": [
            {
                "label": 'Paste into the Host box, click Ping — runs ping then prints your username',
                "kind": 'paste',
                "code": '127.0.0.1; whoami',
            },
            {
                "label": 'Paste into the Host box — runs a second command if ping succeeds',
                "kind": 'paste',
                "code": '127.0.0.1 && echo INJECTED',
            },
            {
                "label": 'Paste into the Host box — command substitution inside echo',
                "kind": 'paste',
                "code": '127.0.0.1; echo "user: $(whoami)"',
            },
            {
                "label": 'Swap in any read-only command (ls, cat <file>, pwd, uname -a)',
                "kind": 'paste',
                "code": '127.0.0.1; YOUR_COMMAND_HERE',
            },
            {
                "label": 'Compare with the fix',
                "kind": 'steps',
                "code": 'Flip Safe mode ON.\nPaste “127.0.0.1; whoami” in the Host box, click Ping.\nIt refuses: only a bare IP is accepted.',
            },
        ],
        "bad": "Your extra command runs on the server and its output comes back.",
        "good": "Input is validated as an IP and passed as an argument list with no shell, so "
                "metacharacters are inert.",
        "fix": "No shell=True. Use an argument list `['ping','-c','1','--',ip]` and validate "
               "the host (ipaddress / strict regex).",
    },
    {
        "id": "path-traversal",
        "title": "Path Traversal",
        "category": "A01: Broken Access Control",
        "severity": "high",
        "difficulty": "medium",
        "routes": ["/download"],
        "server_side": True,
        "summary": "Read files outside the intended documents folder.",
        "idea": (
            "The filename you give is joined onto a base folder with no check that the result "
            "stays inside it. '..' climbs out; an absolute path escapes entirely."
        ),
        "test_steps": [
            "Open a normal document and read the 'Resolved path' box.",
            "Use the parent-directory component to climb out and read a file in the project "
            "root (one holds a flag).",
            "Try reading the app source — why is leaking source dangerous?",
            "Try an absolute path as the filename, and URL-encoded traversal.",
        ],
        "examples": [
            {
                "label": 'Paste in the browser address bar — reads a normal document',
                "kind": 'url',
                "code": 'http://127.0.0.1:5000/download?file=welcome.txt',
            },
            {
                "label": 'Paste in the address bar — climbs out of the documents folder',
                "kind": 'url',
                "code": 'http://127.0.0.1:5000/download?file=../secret_config.txt',
            },
            {
                "label": 'Scaffold — try other targets',
                "kind": 'steps',
                "code": 'Add more ../ to climb higher (e.g. ../../etc/hosts).\nTry ../app.py to read the source.\nFlip Safe mode ON and retry ../secret_config.txt: “Access denied.”',
            },
        ],
        "bad": "You can read arbitrary files the server process can access.",
        "good": "Requests that escape the folder are rejected (404); only listed files open.",
        "fix": "Use send_from_directory, or realpath the result and confirm it stays under "
               "the base dir. Better: map an id to a filename, don't take paths from users.",
    },
    {
        "id": "ssti",
        "title": "Server-Side Template Injection",
        "category": "A03: Injection",
        "severity": "high",
        "difficulty": "hard",
        "routes": ["/preview"],
        "server_side": True,
        "summary": "Get the server to evaluate template expressions you supply.",
        "idea": (
            "Your message is concatenated into the template SOURCE before rendering, so Jinja "
            "evaluates any template syntax in it. This runs on the server, not the browser, "
            "and typically escalates to remote code execution."
        ),
        "test_steps": [
            "Submit a simple arithmetic expression in template delimiters — does the page "
            "show the result instead of your text?",
            "Explore the globals Flask exposes to templates and print one.",
            "Find the flag stored in the app config.",
            "Read (don't run) a write-up on how SSTI reaches RCE via the object model.",
        ],
        "examples": [
            {
                "label": 'Type in the Message box, click Preview — if it shows 49, it was evaluated',
                "kind": 'paste',
                "code": '{{7*7}}',
            },
            {
                "label": 'Type in the Message box — reads the app config',
                "kind": 'paste',
                "code": '{{ config.items() }}',
            },
            {
                "label": 'Compare with the fix',
                "kind": 'steps',
                "code": 'Flip Safe mode ON.\nType {{7*7}} and click Preview.\nIt shows the literal text {{7*7}}, not 49.',
            },
        ],
        "bad": "Your template expression is evaluated server-side; config and more leak.",
        "good": "Your input is passed as a template variable and rendered as plain text.",
        "fix": "Never build template source from input. Pass it as data: "
               "`render_template_string('<p>{{ msg }}</p>', msg=msg)`.",
    },
    {
        "id": "auth-weak-hash",
        "title": "Weak Password Hashing",
        "category": "A02: Cryptographic Failures",
        "severity": "high",
        "difficulty": "medium",
        "routes": ["/account/login"],
        "server_side": False,
        "summary": "Crack dumped password hashes because they're unsalted MD5.",
        "idea": (
            "Passwords are stored as fast, unsalted MD5. Identical passwords hash identically, "
            "so rainbow tables and dictionary attacks crack them trivially."
        ),
        "test_steps": [
            "Dump the pw_md5 column via the SQLi labs.",
            "Confirm it's plain MD5 by hashing a known password and comparing.",
            "Crack admin's weak password offline (wordlist, or a public reverse-MD5 lookup).",
            "Compare against a salted slow hash (bcrypt/argon2) and see why it resists this.",
        ],
        "examples": [
            {
                "label": 'First, dump the hashes',
                "kind": 'steps',
                "code": "Use the UNION lab (/search) to select username and pw_md5 from the users table.\nCopy admin's 32-character hash.",
            },
            {
                "label": "Confirm it's plain MD5 (run in a terminal)",
                "kind": 'paste',
                "code": 'python3 -c "import hashlib; print(hashlib.md5(b\'alice123\').hexdigest())"',
            },
            {
                "label": 'Crack it offline',
                "kind": 'steps',
                "code": "Paste admin's hash into a public reverse-MD5 lookup (e.g. crackstation.net).\nOr hash a wordlist locally and compare.\nIt resolves because the hash is unsalted — a salted, slow hash (bcrypt/argon2) would not.",
            },
        ],
        "bad": "A leaked hash is reversed to the password in seconds.",
        "good": "A salted, slow hash (bcrypt/argon2) makes offline cracking impractical and "
                "rainbow tables useless.",
        "fix": "Use werkzeug generate_password_hash / check_password_hash, or bcrypt/argon2.",
    },
    {
        "id": "auth-brute-force",
        "title": "No Rate Limiting (Brute Force)",
        "category": "A07: Identification & Auth Failures",
        "severity": "medium",
        "difficulty": "easy",
        "routes": ["/account/login"],
        "server_side": False,
        "summary": "Guess passwords unlimited times with no lockout.",
        "idea": (
            "The login accepts unlimited attempts with no delay, lockout, or CAPTCHA, so an "
            "automated guesser can try thousands of passwords."
        ),
        "test_steps": [
            "Script a loop trying a small wordlist against admin until the response changes.",
            "Note there's nothing slowing you down.",
            "Think about what the server should track to stop this.",
        ],
        "examples": [
            {
                "label": 'Try guesses by hand on /account/login',
                "kind": 'steps',
                "code": 'Username admin, try a common password (password, 123456, iloveyou…), click Log in.\nNotice nothing throttles or locks you out between attempts.\nKeep going until the message changes from “Wrong password” to a successful redirect.',
            },
            {
                "label": "The real attack is automated — note there's no rate limit",
                "kind": 'steps',
                "code": "An attacker scripts thousands of guesses per second because the app never delays or locks the account.\nFlip Safe mode ON: the message becomes generic, and in a real fix you'd add rate-limiting/lockout.",
            },
        ],
        "bad": "Unlimited guesses at full speed; weak passwords fall quickly.",
        "good": "Attempts are throttled/locked after repeated failures.",
        "fix": "Rate-limit per account and IP (Flask-Limiter), add lockout/backoff, prefer "
               "MFA.",
    },
    {
        "id": "auth-enum",
        "title": "Username Enumeration",
        "category": "A07: Identification & Auth Failures",
        "severity": "low",
        "difficulty": "easy",
        "routes": ["/account/login"],
        "server_side": False,
        "summary": "Tell real usernames apart by the error message.",
        "idea": (
            "A bad username and a bad password return different messages, so you can confirm "
            "which usernames exist without knowing any password."
        ),
        "test_steps": [
            "Submit a fake username, then a real one with a wrong password.",
            "Compare the two error messages.",
            "Consider how a script turns that difference into a list of valid users.",
        ],
        "examples": [
            {
                "label": 'Submit a fake username on /account/login',
                "kind": 'steps',
                "code": 'Username: ghost, Password: x, click Log in.\nRead the message: “No account with that username.”',
            },
            {
                "label": 'Now a real username with a wrong password',
                "kind": 'steps',
                "code": 'Username: alice, Password: x, click Log in.\nMessage: “Wrong password for that user.”\nThe two different messages confirm which usernames exist.\nFlip Safe mode ON: both show the same generic message.',
            },
        ],
        "bad": "Different messages reveal whether a username exists.",
        "good": "One identical generic message for both cases (and constant-ish timing).",
        "fix": "Return the same 'Invalid username or password' either way; verify a dummy "
               "hash when the user is missing to avoid timing leaks.",
    },
    {
        "id": "cookie-tamper",
        "title": "Editable Role Cookie",
        "category": "A01: Broken Access Control",
        "severity": "high",
        "difficulty": "easy",
        "routes": ["/panel"],
        "server_side": False,
        "summary": "Become admin by editing a plaintext cookie.",
        "idea": (
            "Your role is stored in a plain, client-side cookie that the server trusts. Edit "
            "it and you change your privileges."
        ),
        "test_steps": [
            "Log in via /account/login as a normal user and open /panel.",
            "In DevTools, change the auth_role cookie to admin and reload.",
            "Compare with Flask's signed session cookie — try editing that and see it fail.",
        ],
        "examples": [
            {
                "label": 'Log in, then edit the role cookie in DevTools',
                "kind": 'steps',
                "code": "Log in via /account/login as alice / alice123 — you land on /panel as a normal member.\nOpen DevTools (F12) → Application tab → Storage → Cookies → http://127.0.0.1:5000.\nFind the cookie named auth_role, double-click its value, change user to admin, press Enter.\nReload /panel — you're now admin and the flag appears.\nFlip Safe mode ON and repeat: the forged cookie is ignored (role comes from the signed session).",
            },
        ],
        "bad": "Changing a cookie value grants admin and reveals the admin flag.",
        "good": "Role is re-read server-side from the session; a tampered cookie is rejected.",
        "fix": "Store only a signed session id; keep role server-side and re-check it. Never "
               "trust client-supplied values for authorization.",
    },
    {
        "id": "csrf",
        "title": "Cross-Site Request Forgery",
        "category": "A01: Broken Access Control",
        "severity": "medium",
        "difficulty": "medium",
        "routes": ["/account/profile"],
        "server_side": False,
        "summary": "Make the victim's browser change their account from another page.",
        "idea": (
            "The change-email form accepts a POST on the session cookie alone, with no "
            "anti-CSRF token. Any page the victim visits can submit it as them, because the "
            "browser attaches the cookie automatically."
        ),
        "test_steps": [
            "Log in via /login and note your email on /account/profile.",
            "Open the /evil page in the same browser; watch your email change by itself.",
            "Inspect the POST in DevTools — the cookie rides along, no token is checked.",
            "Think: what could the server add that an attacker page can't read or guess?",
        ],
        "examples": [
            {
                "label": 'Log in first so you have a session',
                "kind": 'steps',
                "code": 'Log in via /login as alice / alice123.\nOpen /account/profile and note your current email.',
            },
            {
                "label": 'Open the attacker page in the same browser',
                "kind": 'url',
                "code": 'http://127.0.0.1:5000/evil',
            },
            {
                "label": 'Watch the forgery land',
                "kind": 'steps',
                "code": "The /evil page auto-submits a hidden form to /account/profile using your cookie.\nGo back to /account/profile — your email changed to attacker@evil.test, with no action from you.\nFlip Safe mode ON and try /evil again: it's rejected (missing CSRF token).",
            },
        ],
        "bad": "A third-party page silently changes your account.",
        "good": "The forged request is rejected because it lacks a valid CSRF token.",
        "fix": "Per-session CSRF token in every state-changing form (Flask-WTF), SameSite "
               "cookies, no state changes over GET.",
    },
    {
        "id": "file-upload",
        "title": "Unrestricted File Upload",
        "category": "A05: Security Misconfiguration",
        "severity": "high",
        "difficulty": "medium",
        "routes": ["/upload"],
        "server_side": True,
        "summary": "Store a hostile file and have it served from the site's origin.",
        "idea": (
            "Uploads accept any type and filename, and are served back inline from the app's "
            "own origin. An uploaded HTML/SVG file then runs as same-origin content (stored "
            "XSS); on servers that execute uploads it can be RCE."
        ),
        "test_steps": [
            "Upload a normal file and note the /uploads/<name> URL and its origin.",
            "Upload an HTML file with a harmless script; open it and watch it run as the site.",
            "Try filename tricks (overwrite, traversal, odd characters).",
            "Upload HTML bytes with a .jpg name — what does the browser do?",
        ],
        "examples": [
            {
                "label": 'Upload a hostile file through the form',
                "kind": 'steps',
                "code": "Create a file pwn.html containing: <script>alert(document.domain)</script>\nOn /upload, choose it and click Upload.\nClick the uploaded file link — it opens from this site's origin and the script runs (stored XSS via upload).\nFlip Safe mode ON and upload it again: the .html type is rejected.",
            },
        ],
        "bad": "Any file is stored and served inline; HTML runs in the site's origin.",
        "good": "Only allowed types are accepted, names are server-generated, files download "
                "instead of rendering.",
        "fix": "Allowlist type + verify content, generate a UUID filename, serve with "
               "Content-Disposition: attachment (ideally from a separate host), limit size.",
    },
    {
        "id": "misconfig",
        "title": "Security Misconfiguration",
        "category": "A05: Security Misconfiguration",
        "severity": "medium",
        "difficulty": "easy",
        "routes": ["/config-check", "/boom"],
        "server_side": False,
        "summary": "Debug mode, weak secret key, missing security headers, insecure cookies.",
        "idea": (
            "These are setup problems, not one input: the app runs with debug on, a weak "
            "committed secret_key, no security response headers, and cookies without the "
            "Secure flag. Each makes the other bugs worse."
        ),
        "test_steps": [
            "Open /config-check and read each flagged setting and missing header.",
            "Open /boom to see the interactive debugger a user gets on an error.",
            "Run `curl -I` against the site and note which security headers are absent.",
            "Connect the dots: no CSP worsens XSS; a leaked secret_key forges sessions.",
        ],
        "examples": [
            {
                "label": 'See the missing headers and settings',
                "kind": 'steps',
                "code": 'Open /config-check — every red row is a real misconfiguration.\nFlip Safe mode ON and reload: the rows turn green as the headers get added.',
            },
            {
                "label": 'See what debug mode leaks on an error',
                "kind": 'url',
                "code": 'http://127.0.0.1:5000/boom',
            },
            {
                "label": 'Note the difference',
                "kind": 'steps',
                "code": 'In vulnerable mode /boom shows the full interactive debugger (source, variables).\nFlip Safe mode ON and open /boom: a generic error page instead.',
            },
        ],
        "bad": "Errors leak source and locals; no protective headers; a guessable secret "
               "signs sessions.",
        "good": "Debug off, generic error pages, secret from the environment, security "
                "headers set, Secure/HttpOnly/SameSite cookies.",
        "fix": "debug=False in prod, load SECRET_KEY from env, set CSP/XFO/nosniff/HSTS/"
               "Referrer-Policy, secure cookie flags, keep deps patched.",
    },
]

BUGS_BY_ID = {b["id"]: b for b in BUGS}

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def all_bugs():
    return sorted(BUGS, key=lambda b: (SEVERITY_ORDER[b["severity"]], b["title"]))


def get_bug(bug_id):
    return BUGS_BY_ID.get(bug_id)
