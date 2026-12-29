#!/usr/bin/env python3
"""
🧪 Brand-Exposure Scan — DEFENSIVE LAB, synthetic data only. Pure Python 3 stdlib, offline.

Backs ../../Brand_Protection_Enterprise.md.

Scores an organisation's external brand exposure from a SYNTHETIC set of observations: look-alike /
typosquat domains (with an edit-distance + homoglyph check), impersonation handles, and leaked-asset
mentions. Produces a prioritised exposure report — the brand-protection analyst's triage, offline.

SAFETY: brand, domains, handles, and mentions are FABRICATED (CANARY, *.example). No live WHOIS/DNS,
takedown, or network access — this is the scoring/triage logic only.

Run:  python3 run.py
"""

BRAND = "targetcorp"
OFFICIAL_DOMAINS = {"targetcorp.example", "targetcorp.io"}

# SYNTHETIC observations: (kind, value, context)
OBSERVATIONS = [
    ("domain", "targetc0rp.example", "MX configured, mail-capable"),      # homoglyph o->0
    ("domain", "target-corp.example", "parked"),                          # hyphen insert
    ("domain", "targetcorp-support.example", "login page clone reported"),# combosquat + phishing
    ("domain", "targetcorp.example", "official"),                         # legit (ignore)
    ("domain", "totallyunrelated.example", "no relation"),                # noise
    ("handle", "@targetcorp_support", "social impersonation, DMs users"), # impersonation
    ("handle", "@targetcorp", "verified official"),                       # legit
    ("mention", "CANARY-7F3A targetcorp API key in public gist", "exposed secret"),
    ("mention", "targetcorp mentioned in unrelated news", "benign"),
]

HOMOGLYPHS = {"0": "o", "1": "l", "3": "e", "5": "s", "rn": "m"}


def _norm_homoglyph(s):
    for bad, good in HOMOGLYPHS.items():
        s = s.replace(bad, good)
    return s


def _edit_distance(a, b):
    dp = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        prev, dp[0] = dp[0], i
        for j, cb in enumerate(b, 1):
            prev, dp[j] = dp[j], min(dp[j] + 1, dp[j - 1] + 1, prev + (ca != cb))
    return dp[-1]


def classify_domain(value, context):
    label = value.split(".")[0]
    if value in OFFICIAL_DOMAINS or context == "official":
        return None
    nhost = _norm_homoglyph(label)
    dist = _edit_distance(label, BRAND)
    homoglyph = nhost != label and _edit_distance(nhost, BRAND) < dist
    contains = BRAND in label or BRAND in nhost
    if not (contains or dist <= 2 or homoglyph):
        return None  # unrelated noise
    sev = "LOW"
    if "login" in context or "clone" in context or "phishing" in context:
        sev = "CRITICAL"
    elif "mail-capable" in context or "MX" in context:
        sev = "HIGH"      # can send phishing as the brand
    elif homoglyph or "support" in label:
        sev = "HIGH"
    else:
        sev = "MEDIUM"
    reason = "homoglyph" if homoglyph else ("combosquat" if BRAND in label and label != BRAND else "typosquat")
    return sev, reason


def main():
    print(f"[*] Brand-exposure scan for '{BRAND}' (synthetic observations)\n")
    findings = []
    for kind, value, context in OBSERVATIONS:
        if kind == "domain":
            r = classify_domain(value, context)
            if r:
                findings.append((r[0], f"domain  {value}  ({r[1]}; {context})"))
        elif kind == "handle" and context != "verified official":
            findings.append(("HIGH", f"handle  {value}  (impersonation; {context})"))
        elif kind == "mention" and context not in ("benign",):
            sev = "CRITICAL" if "key" in context or "secret" in context else "MEDIUM"
            findings.append((sev, f"mention {value}  ({context})"))
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    for sev, desc in sorted(findings, key=lambda f: order[f[0]]):
        print(f"    [{sev}] {desc}")
    crit = sum(1 for s, _ in findings if s == "CRITICAL")
    print(f"\n[=] {len(findings)} exposure findings ({crit} CRITICAL). Recommended: takedown requests for")
    print("    phishing clones + mail-capable look-alikes, secret rotation for the leaked key, platform")
    print("    impersonation reports. Prioritise mail-capable + login-clone domains first.")
    print("[safety] Fabricated brand/domains/handles. No live WHOIS/DNS/takedown; no network access.")


if __name__ == "__main__":
    main()
