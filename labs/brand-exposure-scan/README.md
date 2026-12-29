# Lab: Brand-Exposure Scan

Backs **[Brand_Protection_Enterprise.md](../../Brand_Protection_Enterprise.md)**. A runnable, offline
drill that scores an organisation's external brand exposure — look-alike domains, impersonation handles,
leaked-asset mentions — from synthetic observations, and prioritises them.

> ⚠️ **Defensive lab, synthetic data only.** Pure Python 3 stdlib, offline. Brand, domains, handles, and
> mentions are **fabricated** (`CANARY-`, `*.example`). **No live WHOIS/DNS, takedown, or network
> access** — this is the scoring/triage logic only.

---

## Theory — brand protection is attack-surface triage

An organisation's brand is attacked from the outside with assets that mimic it. The analyst's job is to
separate **weaponisable look-alikes** from noise and rank them by how directly they enable harm:

- **Typosquats / combosquats / homoglyphs.** `targetc0rp` (o→0 homoglyph), `targetcorp-support`
  (combosquat), `target-corp` (separator). Edit-distance and homoglyph normalization catch these; the
  **severity driver is capability**, not mere similarity — a **mail-capable** look-alike (MX records) can
  send phishing *as the brand*, and a **login-clone** is active phishing. Those outrank a parked domain.
- **Impersonation handles.** Social accounts posing as the brand that DM customers are live social-
  engineering infrastructure.
- **Leaked assets.** A brand-tagged secret (API key, credential) in a public paste/gist is a direct
  technical exposure, not just reputational — it rotates to the top.

The output is a **prioritised takedown/response queue**, not a flat list of "similar domains".

## Method (what `run.py` implements)

`observations → homoglyph-normalize + edit-distance match → drop unrelated noise → severity by
capability (mail-capable / login-clone / impersonation / leaked-secret) → prioritised exposure report`.

```bash
python3 run.py
```

## Reading the output

- Findings are severity-ordered; the driver (homoglyph / combosquat / typosquat / impersonation /
  leaked-secret) and context are shown.
- The summary gives the recommended response per class (takedown, secret rotation, platform report) and
  what to do **first** (mail-capable + login-clone domains, leaked secrets).

## Analyst caveats (required detail)

- **Similarity ≠ malice:** a look-alike may be a legitimate partner, regional site, or unrelated
  business — verify ownership (WHOIS/history) before a takedown; false takedowns have legal/reputational
  cost.
- **Capability-first prioritisation:** rank by whether the asset can actually phish/collect (MX, live
  clone, active handle), not by string distance alone.
- **Leaked secrets are incidents:** a brand-tagged key in public is a rotate-now technical exposure —
  hand it to the credential/secret-rotation workflow, don't just log it as "brand mention".
