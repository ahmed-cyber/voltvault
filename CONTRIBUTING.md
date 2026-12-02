# Contributing to VoltVault

Thanks for helping improve this learning lab!

## Adding a new vulnerability lab

The catalog is driven by one file, so adding a lab is mostly data:

1. **Add an entry to `labs.py`** — the `BUGS` list. Fill in every field (id, title, category,
   severity, difficulty, routes, idea, test_steps, bad, good, fix). The `/learn` index and the
   per-bug page render from this automatically.
2. **Add the endpoint(s) in `app.py`.** Give it both a vulnerable and a fixed path, branching
   on `is_safe()`, so the Safe-mode toggle works. Keep the vulnerable code obvious and
   commented.
3. **Add a template** that extends `base.html` and includes the lab banner:
   `{% from "_macros.html" import lab_banner %}` then `{{ lab_banner("<id>", "<title>") }}`.
   Pass the safe flag through forms with a hidden `safe` input.
4. **Add the fix write-up** to `SECURE_VERSION.md`.
5. **Test both modes** (see below).

## Principles

- **Every bug must toggle.** Vulnerable by default; the fixed code runs in safe mode.
- **Teach the technique, not the answer.** `test_steps` should guide, not spoil.
- **Keep it localhost-only.** Never add anything that phones home or binds to a public
  interface.
- **Readable over clever.** People read this code to learn.

## Testing

There's no framework dependency beyond Flask. Smoke-test with the test client, e.g.:

```python
from app import app
c = app.test_client()
# vulnerable mode exploits; safe mode blocks
```

Check that each lab (a) is exploitable with `?safe=0` and (b) is blocked with `?safe=1`,
and that every route returns 200.

## Safety

This project is intentionally vulnerable. Do not add instructions for attacking systems you
don't own, and keep the framing educational and defensive.
