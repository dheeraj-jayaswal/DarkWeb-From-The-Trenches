# Lab: Credential-Leak Triage

Backs **[Credential_Leak_Monitoring.md](../../Credential_Leak_Monitoring.md)**. A runnable, offline
analyst drill on a **synthetic** leak corpus — the defensive tradecraft of turning a raw dump into a
prioritised remediation plan.

> ⚠️ **Defensive lab, synthetic data only.** Pure Python 3 stdlib, offline. The corpus is fabricated
> (fictional `targetcorp.example`, dummy `CANARY-` secrets). It touches **no real dark-web source and no
> real credentials** — it teaches the *analysis and reporting* skill, not how to obtain leaked data.

---

## Theory — why this is the skill that matters

When a credential dump surfaces, the raw data is almost never the hard part; the **triage** is. A dump of
tens of thousands of rows is noise until you answer four questions, in order:

1. **Scope** — which records actually belong to the organisation's monitored domains? Everything else is
   someone else's problem and must not drive your actions (or your report).
2. **Fidelity** — is the secret *plaintext*, a *fast hash* (MD5/SHA1 — effectively plaintext for common
   passwords), or a *slow hash* (bcrypt/argon2)? This determines whether to assume the password is
   already known.
3. **Blast radius** — *whose* account is it? An exposed executive or domain-admin credential is a
   different incident from a standard user. Risk is `account value × exposure fidelity`.
4. **Reuse** — does the same credential appear across multiple breaches or for both corporate and
   personal accounts? Reuse means "compromised everywhere", and it is the single most actionable signal
   for prioritising forced resets.

The output a defender needs is not a list of emails — it's a **prioritised action plan**: who to force-
reset and session-revoke now, who to rotate at next login, and where MFA closes the gap regardless of
password state.

## Method (what `run.py` implements)

`scope → dedupe → classify hash strength → detect cross-breach reuse → risk-stratify by account type →
severity score → prioritised triage report`.

```bash
python3 run.py
```

## Reading the output

- **SEVERITY** combines account weight, hash weakness, and a reuse bonus (CRITICAL/HIGH/MEDIUM/LOW).
- **REUSED=True** means the same secret was seen in more than one synthetic breach → treat as compromised
  across every service, not just the one that leaked.
- The **triage** block is the deliverable: ordered actions, with plaintext and reuse called out explicitly.

## Analyst caveats (required detail)

- **False positives:** dumps are frequently recycled, combined, or fabricated by sellers. Treat an
  unverified dump as *a lead*, not proof — corroborate (known breach, internal signals) before forcing
  mass resets. Grade confidence; don't let a stale combo-list trigger an org-wide reset storm.
- **Legality/ethics:** work only with data your engagement authorises you to hold; handle it as sensitive
  (the dump itself is now PII you're responsible for). Don't re-distribute. Prefer breach-notification
  services (e.g. HIBP-style) over handling raw dumps where possible.
- **MFA is the backstop:** for strong-hash or unverified exposures, enforcing MFA + session revocation
  often beats chasing every password.

Maps to defensive TI practice; no MITRE technique ID is asserted here (name-level only — verify per
engagement).
