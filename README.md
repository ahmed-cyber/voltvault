# VoltVault — a deliberately vulnerable web security lab

> ## ⚠️ INTENTIONALLY VULNERABLE — RUN LOCALLY ONLY ⚠️
> VoltVault is a fake electronics store that is **insecure on purpose**, for learning web
> security hands-on. It contains real, exploitable vulnerabilities — including ones that
> **run commands and read files on the host machine**.
>
> - ✅ Run it on your own computer, bound to `127.0.0.1`.
> - ❌ **Never** deploy it to a server, a shared machine, or the public internet.
> - ❌ Never point it at data or a network you care about.
>
> You are responsible for only attacking this app, on your own machine.

VoltVault looks and works like a small e-commerce site — browse products, search, add to cart,
log in, check out, leave reviews. Every feature also hides a classic web vulnerability, and
each one can be flipped between a **vulnerable** and a **fixed** version at the click of a
button, so you can exploit it and then watch the fix defeat your own attack.

## Quick start

**macOS / Linux**
```bash
git clone https://github.com/ahmed-cyber/voltvault.git
cd voltvault
./run.sh
```

**Windows**
```bat
git clone https://github.com/ahmed-cyber/voltvault.git
cd voltvault
run.bat
```

**Or by hand (any OS)**
```bash
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Then open **http://127.0.0.1:5000** and click **Learn** to begin.

The database (`lab.db`) is deleted and reseeded on every startup, so you can break things
freely — just restart to get a clean slate.

## How to use it

1. Open **/learn** — the in-app catalog of every vulnerability.
2. Pick a bug and read **“Test it yourself.”** The steps describe the technique; they don't
   hand you the exact payload, so you still get to work it out.
3. Open the bug's page and exploit it (it starts in **vulnerable** mode).
4. Flip **Safe mode** (top bar), or add `?safe=1` to the URL, and run the same attack again —
   now the fixed code blocks it. That side-by-side is the whole point.
5. Read **The fix** on the lab page, and [SECURE_VERSION.md](SECURE_VERSION.md) for the full
   code.

Several labs end in a `FLAG{...}` so you know when you've succeeded.

## What's inside

16 labs, grouped by type (full details and test steps live at **/learn**):

- **SQL injection** — auth bypass, UNION extraction, error/blind
- **XSS** — reflected and stored
- **Broken access control** — IDOR, editable role cookie
- **Command injection**, **path traversal**, **SSTI** *(these run code / read files on the host)*
- **Authentication** — weak password hashing, no rate limiting, username enumeration
- **CSRF**
- **Unrestricted file upload**
- **Security misconfiguration** — debug mode, weak secret, missing headers

## Test accounts

| username | password | role |
|---|---|---|
| alice | `alice123` | user |
| bob | `hunter2` | user |
| admin | *(recover it in the labs, don't just read it)* | admin |

<details><summary>admin password (spoiler)</summary>

`iloveyou` — intentionally weak so it's crackable in the auth labs.
</details>

## Why run-locally instead of a hosted demo?

Hosting this publicly would put a remote-code-execution box on the internet — unsafe, and
against every host's terms. That's why the serious tools in this space (DVWA, OWASP Juice
Shop, WebGoat) all ship as “run it yourself.” VoltVault does the same: everyone clones it and
gets their own isolated instance to attack.

## Project layout

```
app.py              the Flask app; every endpoint has a vulnerable + a fixed path
labs.py             single source of truth for the bug catalog (powers /learn)
seed.py             creates and seeds lab.db on startup
templates/          the storefront + lab pages + /learn pages
static/style.css    styling
files/              sample documents (path-traversal lab target area)
uploads/            where the file-upload lab stores files
SECURE_VERSION.md   full fix code for every bug
run.sh / run.bat    one-command setup + run
```

## Contributing

New labs and improvements are welcome!

- 💡 **Propose a new lab** — [open an issue](../../issues/new/choose) with the *New lab
  proposal* template.
- 🐞 **Report a problem** — open a *Bug report* issue.
- 🔧 **Submit a change** — fork, branch, make your change (each lab must toggle between a
  vulnerable and a fixed path), and open a pull request.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow. Merged PRs keep your name as
the author, so you get credit in the project history.

## Learning more

- OWASP Top 10 — https://owasp.org/Top10/
- OWASP Cheat Sheet Series — https://cheatsheetseries.owasp.org/
- PortSwigger Web Security Academy (free labs) — https://portswigger.net/web-security

## License

MIT — see [LICENSE](LICENSE). For education and authorized testing only.
