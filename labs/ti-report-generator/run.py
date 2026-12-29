#!/usr/bin/env python3
"""
🧪 Pre-Engagement TI Report Generator — DEFENSIVE LAB, synthetic data only. Pure Python 3 stdlib, offline.

Backs ../../Pre_Engagement_TI_Report.md.

Takes structured findings (here SYNTHETIC — the kind produced by the other drills: leaked creds, brand
look-alikes, ransomware/DLS exposure, actor context) and renders a consistent, client-ready
pre-engagement threat-intelligence report in Markdown, with an exec summary, a confidence/severity
legend, a prioritised findings table, and explicit intelligence gaps + handling caveats.

SAFETY: all findings are FABRICATED (CANARY, *.example). No real data, source, or network access. This
is the report-assembly tradecraft — turning graded findings into a deliverable.

Run:  python3 run.py            # prints the report to stdout
"""
from datetime import date

CLIENT = "TargetCorp (SYNTHETIC)"
MONITORED = "targetcorp.example"

# SYNTHETIC findings: (category, severity, confidence, summary, recommendation)
FINDINGS = [
    ("Credential Exposure", "CRITICAL", "HIGH",
     "Executive + admin credentials exposed in plaintext across 2 breaches; password reused (CANARY-7F3A).",
     "Force reset + session revoke + enforce MFA for exec/admin/service accounts immediately."),
    ("Ransomware / DLS", "CRITICAL", "HIGH",
     "Organisation listed on a ransomware leak site; data categories include source-code + employee-PII.",
     "Invoke IR; assume publication; legal/comms + breach-notification; root-cause the intrusion."),
    ("Brand Exposure", "HIGH", "MODERATE",
     "Mail-capable homoglyph domain (targetc0rp.example) + a login-clone combosquat observed.",
     "Takedown requests; add to mail/anti-phishing blocklists; monitor DNS for siblings."),
    ("Leaked Asset", "HIGH", "HIGH",
     "Brand-tagged API key found in a public gist (CANARY-7F3A).",
     "Rotate the key now; audit for misuse; add secret-scanning to CI."),
    ("Actor Context", "INFO", "LOW",
     "Forum chatter claims nation-state links; alias overlap unresolved.",
     "Track only; report as 'claimed, unverified' — do not action on attribution."),
]

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def render():
    L = []
    L.append(f"# Pre-Engagement Threat Intelligence Report — {CLIENT}")
    L.append(f"\n**Date:** {date.today().isoformat()}  |  **Monitored entity:** `{MONITORED}`  "
             f"|  **Classification:** CONFIDENTIAL (synthetic sample)\n")
    crit = sum(1 for f in FINDINGS if f[1] == "CRITICAL")
    high = sum(1 for f in FINDINGS if f[1] == "HIGH")
    L.append("## Executive Summary\n")
    L.append(f"This pre-engagement assessment surfaced **{len(FINDINGS)} findings** "
             f"(**{crit} CRITICAL**, **{high} HIGH**). The dominant risks are credential exposure of "
             "privileged accounts and confirmed leak-site exposure, both requiring immediate incident "
             "response ahead of the engagement. Brand look-alike infrastructure and a leaked API key "
             "represent active, exploitable exposure. Actor attribution remains low-confidence and is "
             "reported for context only.\n")
    L.append("## Legend\n")
    L.append("- **Severity:** CRITICAL > HIGH > MEDIUM > LOW > INFO (business impact + exploitability).")
    L.append("- **Confidence:** HIGH / MODERATE / LOW — source reliability × credibility × corroboration.")
    L.append("- Findings are **leads graded by confidence**, not verdicts; verify before irreversible action.\n")
    L.append("## Findings (prioritised)\n")
    L.append("| # | Category | Severity | Confidence | Summary | Recommended Action |")
    L.append("|---|---|---|---|---|---|")
    for i, (cat, sev, conf, summ, rec) in enumerate(sorted(FINDINGS, key=lambda f: SEV_ORDER[f[1]]), 1):
        L.append(f"| {i} | {cat} | {sev} | {conf} | {summ} | {rec} |")
    L.append("\n## Intelligence Gaps & Handling\n")
    L.append("- Attribution is **claimed/unverified** (low-grade forum source) — excluded from actioning.")
    L.append("- Credential dumps unverified against internal signals — corroborate before org-wide resets.")
    L.append("- All indicators perishable; revalidate at engagement start.")
    L.append("- **Handling:** this report and any underlying data are sensitive; store/transmit per the "
             "engagement's data-handling agreement; do not redistribute.\n")
    L.append("_Synthetic sample — all entities fabricated (CANARY / *.example). No real data or sources._")
    return "\n".join(L)


if __name__ == "__main__":
    print(render())
