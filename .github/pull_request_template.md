## What this PR does

<!-- Briefly describe the change. If it adds a lab, name the vulnerability and link the issue. -->

Closes #

## Type
- [ ] New lab
- [ ] Fix / improvement to an existing lab
- [ ] Docs only

## New-lab checklist (delete if not a lab)
- [ ] Added an entry to `labs.py` with all fields (incl. `examples` and a `FLAG{...}`)
- [ ] Endpoint in `app.py` has **both** a vulnerable and a fixed path, branching on `is_safe()`
- [ ] Template extends `base.html` and shows the `lab_banner`
- [ ] Fix written up in `SECURE_VERSION.md`
- [ ] `test_steps` teach the technique without spoiling the exact payload

## Testing
- [ ] Exploitable in vulnerable mode (`?safe=0`)
- [ ] Blocked in safe mode (`?safe=1`)
- [ ] All pages still return 200; I clicked through the lab and its `/learn/<id>` page

## Confirmation
- [ ] This stays educational and localhost-only (no external targets, nothing that phones home)
- [ ] I agree my contribution is licensed under the project's MIT License
