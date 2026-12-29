#!/usr/bin/env python3
"""
🧪 IOC Extraction → ATT&CK Mapping — DEFENSIVE LAB, synthetic data only. Pure Python 3 stdlib, offline.

Backs ../../MITRE_ATT_CK_Field_Usage.md.

Turns an unstructured intel report (here a SYNTHETIC one) into structured, defanged, deduplicated IOCs,
and maps described behaviours to MITRE ATT&CK technique NAMES. Technique IDs (Txxxx) are deliberately
NOT asserted — they are flagged for verification, per the "named not asserted" discipline.

SAFETY: the report, IOCs, and infrastructure below are fabricated (CANARY / RFC-5737 / example.test).
Nothing resolves to or contacts a real host.

Run:  python3 run.py
"""
import re
from collections import defaultdict

# --- SYNTHETIC raw intel narrative (fabricated) ---
REPORT = """
Intrusion summary (SYNTHETIC — training data).
Initial access came via a spearphishing email with a malicious attachment sent to finance staff.
The loader beaconed to hxxp://cdn.example.test/gate.php and 203.0.113.45 over HTTPS, then established
persistence through a scheduled task. Operators dumped credentials from LSASS and moved laterally using
SMB. Data was staged and exfiltrated to attacker-controlled cloud storage. Ransom note referenced
payment to bitcoin address CANARY-7F3A-1A1zP1eP5QGefi2DMPTfTL and a leak-site countdown.
Observed hashes: d41d8cd98f00b204e9800998ecf8427e and
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.
Secondary C2: evil-domain.example (defanged: evil-domain[.]example). CVE-2024-99999 was referenced.
"""

IOC_PATTERNS = {
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "domain": re.compile(r"\b(?:[a-z0-9-]+\.)+(?:test|example|local)\b", re.I),
    "md5": re.compile(r"\b[a-f0-9]{32}\b", re.I),
    "sha256": re.compile(r"\b[a-f0-9]{64}\b", re.I),
    "btc": re.compile(r"CANARY-[0-9A-Fa-f]{4}-[13][a-km-zA-HJ-NP-Z1-9]{10,}"),
    "cve": re.compile(r"CVE-\d{4}-\d{4,7}"),
    "url": re.compile(r"h(?:tt|xx)ps?://[^\s]+", re.I),
}

# behaviour phrase -> ATT&CK (tactic, technique NAME). IDs intentionally omitted — verify per engagement.
ATTACK_MAP = [
    ("spearphishing email with a malicious attachment", "Initial Access", "Phishing: Spearphishing Attachment"),
    ("beaconed to", "Command and Control", "Application Layer Protocol: Web Protocols"),
    ("persistence through a scheduled task", "Persistence", "Scheduled Task/Job"),
    ("dumped credentials from LSASS", "Credential Access", "OS Credential Dumping: LSASS Memory"),
    ("moved laterally using SMB", "Lateral Movement", "Remote Services: SMB/Windows Admin Shares"),
    ("data was staged", "Collection", "Data Staged"),
    ("exfiltrated to attacker-controlled cloud storage", "Exfiltration", "Exfiltration Over Web Service"),
    ("ransom note", "Impact", "Data Encrypted for Impact"),
]


def defang(s):
    return s.replace("hxxp", "http").replace("[.]", ".")


def extract(report):
    found = defaultdict(set)
    for kind, pat in IOC_PATTERNS.items():
        for m in pat.findall(report):
            found[kind].add(defang(m).rstrip(".,);"))
    # IPv4 regex can catch version-like noise; keep only plausible octets
    found["ipv4"] = {ip for ip in found["ipv4"] if all(0 <= int(o) <= 255 for o in ip.split("."))}
    return found


def map_attack(report):
    hits = []
    low = report.lower()
    for phrase, tactic, technique in ATTACK_MAP:
        if phrase.lower() in low:
            hits.append((tactic, technique))
    return hits


def main():
    iocs = extract(REPORT)
    print("[*] Extracted IOCs (defanged, deduped) — synthetic:")
    for kind in ("url", "domain", "ipv4", "md5", "sha256", "btc", "cve"):
        vals = sorted(iocs.get(kind, []))
        if vals:
            print(f"    {kind:<7}: {vals}")
    print(f"\n[*] ATT&CK mapping (tactic → technique NAME; IDs = Unverified, confirm on attack.mitre.org):")
    for tactic, technique in map_attack(REPORT):
        print(f"    {tactic:<18} → {technique}   [Txxxx: Unverified]")
    print("\n[=] Analyst note: IOCs are LEADS, not verdicts — age them, check prevalence, and avoid")
    print("    blocking shared infrastructure blindly. Technique IDs must be confirmed before a report.")
    print("[safety] Synthetic report; no IOC resolves to or contacts a real host.")


if __name__ == "__main__":
    main()
