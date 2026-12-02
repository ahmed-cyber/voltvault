# Contributing to VoltVault

Thanks for helping grow this learning lab! Contributions of new vulnerability labs,
fixes, and documentation improvements are very welcome.

> **Scope reminder:** VoltVault is an *intentionally vulnerable, run-locally* teaching tool.
> Contributions must keep that framing — educational and defensive. Don't add anything that
> targets real systems, phones home, or is designed to run anywhere but `localhost`.

## Ways to contribute

### 💡 Propose a new lab (open an issue)
Have an idea for a vulnerability to add (e.g. XXE, SSRF, open redirect, JWT flaws)?
[Open an issue](../../issues/new/choose) using the **New lab proposal** template. Describe
the bug, how a learner would test it, and the fix. Discussing it as an issue first means we
agree on the approach before anyone writes code.

### 🐞 Report a problem (open an issue)
Found a lab that doesn't work, a broken page, or a typo? Open a **Bug report** issue with
steps to reproduce.

### 🔧 Submit a change (open a pull request)
Fixes, new labs, and doc improvements all go through pull requests. See the workflow below.

## Pull request workflow

1. **Fork** the repo and **clone** your fork.
2. Create a branch: `git checkout -b lab/<short-name>` (or `fix/<short-name>`).
3. Make your change (see "Adding a new lab" below).
4. **Test both modes** — your lab must be exploitable in vulnerable mode and blocked in
   safe mode (see "Testing").
5. Commit with a clear message and **push to your fork**.
6. Open a pull request against `main`. Fill in the PR template.

A maintainer will review your PR and, once it looks good, **merge it**. Your commits keep
your name and GitHub profile as the author — merging does not change authorship, so you get
full credit for your contribution in the project history and the contributors list.

By contributing, you agree your contribution is licensed under the project's
[MIT License](LICENSE).

## Adding a new lab

The catalog is data-driven, so most of a new lab is one entry plus one endpoint.

1. **Add an entry to `labs.py`** (the `BUGS` list). Fill every field: `id`, `title`,
   `category`, `severity`, `difficulty`, `routes`, `server_side`, `summary`, `idea`,
   `test_steps`, `examples`, `bad`, `good`, `fix`. The `/learn` index and the per-bug page
   render from this automatically.
   - `test_steps` teach the *technique*, not the exact payload — don't spoil the answer.
   - `examples` are copy-pasteable starter commands. Use `YOUR_..._HERE` placeholders where
     the learner should supply their own payload. Keep the server at `127.0.0.1:5000`.
2. **Add the endpoint(s) in `app.py`.** Give it **both** a vulnerable and a fixed path,
   branching on `is_safe()`, so the Safe-mode toggle works. Keep the vulnerable code obvious
   and commented.
3. **Add a template** that extends `base.html` and shows the lab banner:
   ```jinja
   {% from "_macros.html" import lab_banner %}
   {{ lab_banner("<your-id>", "<Your Title>") }}
   ```
   Pass the safe flag through forms with a hidden `safe` input.
4. **Add the fix write-up** to `SECURE_VERSION.md`.
5. **Add a flag** (a `FLAG{...}` value) where it makes sense, so learners know when they
   succeed.

## Principles

- **Every bug must toggle.** Vulnerable by default; the fixed code runs in safe mode.
- **Teach the technique, not the answer.** Guide; don't spoil.
- **Localhost only.** Nothing that binds to a public interface or reaches external systems.
- **Readable over clever.** People read this code to learn.

## Testing

No test framework beyond Flask. Smoke-test with the test client — confirm each lab (a) is
exploitable with `?safe=0` and (b) is blocked with `?safe=1`, and that every route returns
200:

```python
from app import app
c = app.test_client()
# e.g. your lab exploits in vuln mode:
assert "FLAG{" in c.get("/your-route?safe=0").get_data(as_text=True)
# and is blocked in safe mode:
assert "FLAG{" not in c.get("/your-route?safe=1").get_data(as_text=True)
```

Run the app end-to-end with `./run.sh` (or `run.bat`) and click through your lab and its
`/learn/<id>` page before opening the PR.

## Questions?

Open an issue — happy to help you shape a lab idea before you build it.
