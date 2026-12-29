#!/usr/bin/env python3
"""
🧪 Credential-Leak Triage — DEFENSIVE LAB, synthetic data only. Pure Python 3 stdlib, offline.

Backs ../../Credential_Leak_Monitoring.md.

What a defender actually does with leak data: take a dump (here a SYNTHETIC one with CANARY markers),
scope it to the organisation's monitored domains, dedupe, assess hash strength, detect cross-breach
password reuse, risk-stratify by account type, and produce a prioritised triage report.

SAFETY: this touches NO real dark-web source and NO real credentials. The corpus below is fabricated
(fictional company `targetcorp.example`, dummy `CANARY-` secrets). It teaches the *analysis & reporting*
tradecraft — not how to obtain leaked data.

Run:  python3 run.py
"""
import hashlib
from collections import defaultdict

MONITORED_DOMAINS = {"targetcorp.example"}

# --- SYNTHETIC leak corpus: (source_breach, email, secret_repr) — all fabricated ---
LEAK_CORPUS = [
    ("BreachA-2023", "ceo@targetcorp.example", "plaintext:CANARY-7F3A-Summer2023"),
    ("BreachA-2023", "admin@targetcorp.example", "md5:" + hashlib.md5(b"CANARY-pw1").hexdigest()),
    ("BreachA-2023", "svc-backup@targetcorp.example", "plaintext:CANARY-svcpass"),
    ("BreachB-2024", "ceo@targetcorp.example", "plaintext:CANARY-7F3A-Summer2023"),   # reuse across breaches
    ("BreachB-2024", "jsmith@targetcorp.example", "bcrypt:$2b$10$CANARYhashsalt"),
    ("BreachB-2024", "jsmith@personalmail.example", "md5:" + hashlib.md5(b"CANARY-pw1").hexdigest()),
    ("BreachC-2024", "helpdesk@targetcorp.example", "sha1:" + hashlib.sha1(b"CANARY-pw2").hexdigest()),
    ("BreachC-2024", "ceo@targetcorp.example", "plaintext:CANARY-7F3A-Summer2023"),   # duplicate record
    ("BreachC-2024", "marketing@othercorp.example", "plaintext:CANARY-irrelevant"),   # out of scope
]

HASH_STRENGTH = {"plaintext": 100, "md5": 80, "sha1": 70, "sha256": 40, "bcrypt": 10, "argon2": 5}

# crude account-type heuristic from the local part (analyst tunes this per engagement)
def account_type(email):
    lp = email.split("@", 1)[0].lower()
    if any(k in lp for k in ("ceo", "cfo", "exec", "president")): return ("executive", 100)
    if any(k in lp for k in ("admin", "root", "domainadmin")):    return ("admin", 95)
    if lp.startswith("svc") or "service" in lp:                   return ("service", 85)
    if any(k in lp for k in ("helpdesk", "support", "it")):       return ("privileged-support", 75)
    return ("standard", 40)


def scope(corpus):
    return [r for r in corpus if r[1].split("@", 1)[1] in MONITORED_DOMAINS]


def dedupe(records):
    seen, out = set(), []
    for src, email, secret in records:
        key = (src, email, secret)
        if key not in seen:
            seen.add(key); out.append((src, email, secret))
    return out


def hash_kind(secret):
    return secret.split(":", 1)[0]


def reuse_clusters(records):
    by_secret = defaultdict(set)
    for src, email, secret in records:
        # cluster by the credential value seen across different breaches
        by_secret[(email, secret)].add(src)
    return {k: v for k, v in by_secret.items() if len(v) > 1}


def severity(acct_weight, hash_weight, reused):
    score = 0.5 * acct_weight + 0.4 * hash_weight + (10 if reused else 0)
    if score >= 85: return "CRITICAL"
    if score >= 65: return "HIGH"
    if score >= 45: return "MEDIUM"
    return "LOW"


def main():
    scoped = dedupe(scope(LEAK_CORPUS))
    reuse = reuse_clusters(scope(LEAK_CORPUS))
    print(f"[*] Corpus: {len(LEAK_CORPUS)} raw records | in-scope ({MONITORED_DOMAINS}): "
          f"{len(scope(LEAK_CORPUS))} | after dedupe: {len(scoped)}")
    print(f"[*] Cross-breach reuse clusters: {len(reuse)}\n")
    print("EMAIL                           ACCT-TYPE            HASH       REUSED  SEVERITY")
    print("-" * 82)
    findings = []
    for src, email, secret in sorted(scoped, key=lambda r: r[1]):
        atype, aw = account_type(email)
        hk = hash_kind(secret); hw = HASH_STRENGTH.get(hk, 50)
        reused = any(email == e and secret == s for (e, s) in reuse)
        sev = severity(aw, hw, reused)
        findings.append((sev, email, atype, hk, reused))
        print(f"{email:<31} {atype:<20} {hk:<10} {str(reused):<7} {sev}")
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    print("\n[=] Prioritised actions (triage):")
    for sev, email, atype, hk, reused in sorted(findings, key=lambda f: order[f[0]]):
        action = "FORCE RESET + revoke sessions + MFA" if sev in ("CRITICAL", "HIGH") else "rotate at next login + monitor"
        extra = " | password reused across breaches — treat as compromised everywhere" if reused else ""
        if hk == "plaintext": extra += " | plaintext exposure — assume known"
        print(f"    [{sev}] {email} ({atype}): {action}{extra}")
    print("\n[safety] Synthetic corpus only (CANARY markers). No real source/credentials touched.")


if __name__ == "__main__":
    main()
