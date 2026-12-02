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
                "label": 'Baseline — a normal failed login',
                "code": "curl -s -X POST http://127.0.0.1:5000/login \\\n  --data-urlencode 'username=admin' \\\n  --data-urlencode 'password=wrong' | grep -i 'welcome\\|invalid'",
            },
            {
                "label": 'Scaffold — put your auth-bypass payload in the username',
                "code": 'curl -s -X POST http://127.0.0.1:5000/login \\\n  --data-urlencode "username=YOUR_PAYLOAD_HERE" \\\n  --data-urlencode \'password=x\' | grep -i \'role is\\|invalid\'',
            },
            {
                "label": 'Compare against the fixed version (should fail)',
                "code": 'curl -s -X POST \'http://127.0.0.1:5000/login?safe=1\' \\\n  --data-urlencode "username=YOUR_PAYLOAD_HERE" \\\n  --data-urlencode \'password=x\' | grep -i \'role is\\|invalid\'',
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
                "label": 'Baseline search',
                "code": "curl -s -G http://127.0.0.1:5000/search --data-urlencode 'q=laptop'",
            },
            {
                "label": 'Scaffold — drop your UNION payload into q (-G url-encodes it for you)',
                "code": "curl -s -G http://127.0.0.1:5000/search --data-urlencode 'q=YOUR_PAYLOAD_HERE'",
            },
            {
                "label": 'Find the column count (increase the number until the error stops)',
                "code": 'curl -s -G http://127.0.0.1:5000/search --data-urlencode "q=zzz\' ORDER BY 5-- " | grep -i \'error\\|OperationalError\'',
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
                "label": 'Trigger an error (confirm the injection point)',
                "code": 'curl -s -G http://127.0.0.1:5000/part --data-urlencode "id=1\'" | grep -i \'OperationalError\'',
            },
            {
                "label": 'The boolean oracle: TRUE shows the product, FALSE says not found',
                "code": "echo TRUE:; curl -s -G http://127.0.0.1:5000/part --data-urlencode 'id=1 AND 1=1' | grep -o 'Product Detail\\|not found'\necho FALSE:; curl -s -G http://127.0.0.1:5000/part --data-urlencode 'id=1 AND 1=2' | grep -o 'Product Detail\\|not found'",
            },
            {
                "label": 'Python scaffold for per-character extraction (fill in the condition)',
                "code": 'import requests\nB=\'http://127.0.0.1:5000/part\'\ndef truthy(cond):\n    r=requests.get(B, params={\'id\': f\'1 AND {cond}\'})\n    return \'not found\' not in r.text.lower()\n# Example: is the first char of some value \'a\'?  Build your own condition with substr().\nprint(truthy("1=1"), truthy("1=2"))  # -> True False',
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
                "label": 'See your input reflected (open in a browser to run it)',
                "code": 'http://127.0.0.1:5000/greet?name=<b>hello</b>',
            },
            {
                "label": 'Same input in the fixed version (escaped, not executed)',
                "code": 'http://127.0.0.1:5000/greet?name=<b>hello</b>&safe=1',
            },
            {
                "label": 'Check the raw HTML from the terminal',
                "code": "curl -s -G http://127.0.0.1:5000/greet --data-urlencode 'name=<b>hello</b>'",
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
                "label": 'Post a review from the terminal (then reload /reviews in a browser)',
                "code": "curl -s -X POST http://127.0.0.1:5000/reviews \\\n  --data-urlencode 'author=tester' \\\n  --data-urlencode 'body=<b>stored test</b>'",
            },
            {
                "label": 'Read the reviews page back',
                "code": 'curl -s http://127.0.0.1:5000/reviews | grep -A1 stored',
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
                "label": 'Log in and save the session cookie to a jar',
                "code": "curl -s -c jar.txt -X POST 'http://127.0.0.1:5000/login?safe=1' \\\n  --data-urlencode 'username=alice' --data-urlencode 'password=alice123' -o /dev/null",
            },
            {
                "label": "Request an order id that isn't yours (vulnerable)",
                "code": "curl -s -b jar.txt 'http://127.0.0.1:5000/order?id=4'",
            },
            {
                "label": 'Enumerate a range of order ids',
                "code": 'for i in $(seq 1 6); do echo "--- id=$i ---"; \\\n  curl -s -b jar.txt "http://127.0.0.1:5000/order?id=$i" | grep -i \'Item:\\|not found\'; done',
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
                "label": 'Paste into the Host box — proves injection (runs ping, then prints your username)',
                "code": "127.0.0.1; whoami",
            },
            {
                "label": 'Paste into the Host box — runs a second command only if ping succeeds',
                "code": "127.0.0.1 && echo INJECTED",
            },
            {
                "label": 'Paste into the Host box — command substitution runs inside the echo',
                "code": '127.0.0.1; echo "user: $(whoami)"',
            },
            {
                "label": 'Scaffold — swap in any read-only command (ls, cat <file>, pwd, uname -a)',
                "code": "127.0.0.1; YOUR_COMMAND_HERE",
            },
            {
                "label": 'Terminal equivalent, if you prefer curl',
                "code": "curl -s -G http://127.0.0.1:5000/ping --data-urlencode 'host=127.0.0.1; whoami'",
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
                "label": 'Read a normal document',
                "code": "curl -s -G http://127.0.0.1:5000/download --data-urlencode 'file=welcome.txt'",
            },
            {
                "label": 'Scaffold — climb out of the documents folder',
                "code": "curl -s -G http://127.0.0.1:5000/download --data-urlencode 'file=../YOUR_TARGET_HERE'",
            },
            {
                "label": 'The fixed version blocks the escape',
                "code": "curl -s -G 'http://127.0.0.1:5000/download?safe=1' --data-urlencode 'file=../secret_config.txt' | grep -i 'denied'",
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
                "label": 'Detection: if the page shows 49, your input was evaluated',
                "code": "curl -s -G http://127.0.0.1:5000/preview --data-urlencode 'msg={{7*7}}'",
            },
            {
                "label": 'Fixed version renders it as literal text',
                "code": "curl -s -G 'http://127.0.0.1:5000/preview?safe=1' --data-urlencode 'msg={{7*7}}'",
            },
            {
                "label": 'Scaffold — explore template globals (fill in your expression)',
                "code": "curl -s -G http://127.0.0.1:5000/preview --data-urlencode 'msg={{ YOUR_EXPRESSION_HERE }}'",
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
                "label": "Dump the hashes via the UNION lab, then confirm it's plain MD5",
                "code": 'python3 -c "import hashlib; print(hashlib.md5(b\'alice123\').hexdigest())"',
            },
            {
                "label": 'Dictionary-crack scaffold (compare a wordlist against a target hash)',
                "code": "python3 - <<'PY'\nimport hashlib\ntarget='PASTE_ADMIN_HASH_HERE'\nfor w in ['password','123456','iloveyou','admin','qwerty','letmein']:\n    if hashlib.md5(w.encode()).hexdigest()==target:\n        print('cracked:', w); break\nelse:\n    print('not in list')\nPY",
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
                "label": 'Brute-force scaffold against the account login',
                "code": "python3 - <<'PY'\nimport requests\nB='http://127.0.0.1:5000/account/login'\nfor pw in ['password','123456','iloveyou','admin','qwerty','letmein']:\n    r=requests.post(B, data={'username':'admin','password':pw}, allow_redirects=False)\n    if r.status_code==302:\n        print('FOUND:', pw); break\n    print('tried', pw)\nPY",
            },
            {
                "label": "Note there's no throttling — fixed mode returns a generic message",
                "code": "curl -s -X POST 'http://127.0.0.1:5000/account/login?safe=1' \\\n  --data-urlencode 'username=admin' --data-urlencode 'password=x' | grep -i invalid",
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
                "label": 'Fake username vs real username — compare the messages (vulnerable)',
                "code": "echo FAKE:; curl -s -X POST http://127.0.0.1:5000/account/login \\\n  --data-urlencode 'username=ghost' --data-urlencode 'password=x' | grep -i 'no account\\|wrong password'\necho REAL:; curl -s -X POST http://127.0.0.1:5000/account/login \\\n  --data-urlencode 'username=alice' --data-urlencode 'password=x' | grep -i 'no account\\|wrong password'",
            },
            {
                "label": 'Fixed mode gives one identical message either way',
                "code": "curl -s -X POST 'http://127.0.0.1:5000/account/login?safe=1' \\\n  --data-urlencode 'username=ghost' --data-urlencode 'password=x' | grep -i invalid",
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
                "label": 'Log in, then view the panel with a forged admin cookie (vulnerable)',
                "code": "curl -s -b 'auth_user=alice; auth_role=admin' http://127.0.0.1:5000/panel | grep -i 'FLAG\\|member area'",
            },
            {
                "label": 'Same forged cookie against the fixed version (ignored)',
                "code": "curl -s -b 'auth_user=alice; auth_role=admin' 'http://127.0.0.1:5000/panel?safe=1' | grep -i 'FLAG\\|login'",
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
                "label": 'Log in and save the cookie',
                "code": "curl -s -c jar.txt -X POST http://127.0.0.1:5000/login \\\n  --data-urlencode 'username=alice' --data-urlencode 'password=alice123' -o /dev/null",
            },
            {
                "label": 'Forge the email change with just the cookie, no token (vulnerable)',
                "code": "curl -s -b jar.txt -X POST http://127.0.0.1:5000/account/profile \\\n  --data-urlencode 'email=attacker@evil.test' | grep -i 'updated to'",
            },
            {
                "label": 'In a browser: open /evil while logged in and watch the email change',
                "code": 'http://127.0.0.1:5000/evil',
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
                "label": 'Upload an HTML file (vulnerable mode accepts any type)',
                "code": "curl -s -F 'file=@-;filename=pwn.html' http://127.0.0.1:5000/upload <<< '<b>uploaded</b>' | grep -i uploaded",
            },
            {
                "label": 'The fixed version rejects disallowed types',
                "code": "curl -s -F 'file=@-;filename=pwn.html;type=text/html' 'http://127.0.0.1:5000/upload?safe=1' <<< 'x' | grep -i 'not allowed'",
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
                "label": 'List which security headers are missing',
                "code": "curl -sI http://127.0.0.1:5000/ | grep -iE 'content-security-policy|x-frame-options|x-content-type-options|strict-transport-security|referrer-policy' || echo 'none set'",
            },
            {
                "label": 'Same request in safe mode (headers now present)',
                "code": "curl -sI 'http://127.0.0.1:5000/?safe=1' | grep -iE 'content-security-policy|x-frame-options'",
            },
            {
                "label": 'Trigger the debug error page (open in a browser)',
                "code": 'http://127.0.0.1:5000/boom',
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
