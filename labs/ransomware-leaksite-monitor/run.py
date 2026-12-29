#!/usr/bin/env python3
"""
🧪 Ransomware Leak-Site Monitor — DEFENSIVE LAB, synthetic data only. Pure Python 3 stdlib, offline.

Backs ../../Ransomware_Intelligence.md.

Models the DEFENSIVE monitoring logic a TI analyst runs over ransomware-group "leak site" (DLS) postings:
diff a new snapshot against a baseline to surface NEW victims, raise an alert if a monitored organisation
or its third parties appear, and summarise activity by group/sector. It is the diff-and-alert logic only.

SAFETY: every group name, victim, and datum below is FABRICATED (FakeLockerGrp, dummy orgs, CANARY). This
lab contains NO real leak-site names, URLs, onion addresses, or victim data, and performs no network
access. It teaches the monitoring/triage workflow, not how to reach any such site.

Run:  python3 run.py
"""
from collections import defaultdict

MONITORED = {"targetcorp.example"}                 # the client org we watch for
MONITORED_THIRD_PARTIES = {"supplier-x.example"}   # key vendors (supply-chain exposure)

# baseline = victims already seen in prior snapshots (fabricated)
BASELINE_SEEN = {
    ("FakeLockerGrp", "oldvictim-a.example"),
    ("SynthRansom", "oldvictim-b.example"),
}

# new snapshot of DLS postings (fabricated): (group, victim_org, sector, country, data_categories)
NEW_SNAPSHOT = [
    ("FakeLockerGrp", "oldvictim-a.example", "retail", "US", "customer-PII"),      # already seen
    ("FakeLockerGrp", "targetcorp.example", "finance", "IE", "employee-PII,source-code,CANARY-7F3A"),  # OUR org
    ("FakeLockerGrp", "supplier-x.example", "manufacturing", "DE", "contracts"),   # our vendor
    ("SynthRansom", "newvictim-c.example", "healthcare", "UK", "PHI"),
    ("SynthRansom", "newvictim-d.example", "finance", "IE", "financials"),
    ("ByteCryptCrew", "newvictim-e.example", "logistics", "FR", "ops-data"),
]


def new_victims(snapshot, baseline):
    return [row for row in snapshot if (row[0], row[1]) not in baseline]


def alerts(snapshot):
    out = []
    for group, victim, sector, country, data in snapshot:
        if victim in MONITORED:
            out.append(("CRITICAL", f"MONITORED ORG LISTED: {victim} by {group} (data: {data})"))
        elif victim in MONITORED_THIRD_PARTIES:
            out.append(("HIGH", f"THIRD-PARTY/VENDOR LISTED: {victim} by {group} — supply-chain exposure"))
    return out


def summarise(snapshot):
    by_group = defaultdict(int); by_sector = defaultdict(int)
    for group, victim, sector, country, data in snapshot:
        by_group[group] += 1; by_sector[sector] += 1
    return by_group, by_sector


def main():
    newv = new_victims(NEW_SNAPSHOT, BASELINE_SEEN)
    print(f"[*] Snapshot postings: {len(NEW_SNAPSHOT)} | already-seen baseline: {len(BASELINE_SEEN)} "
          f"| NEW this cycle: {len(newv)}\n")
    print("NEW victims this cycle (synthetic):")
    for group, victim, sector, country, data in newv:
        print(f"    - {victim:<24} group={group:<16} sector={sector:<12} {country}  data=[{data}]")

    print("\n[!] ALERTS:")
    for sev, msg in sorted(alerts(NEW_SNAPSHOT), key=lambda a: 0 if a[0] == "CRITICAL" else 1):
        print(f"    [{sev}] {msg}")
    if not alerts(NEW_SNAPSHOT):
        print("    (none for monitored entities)")

    bg, bs = summarise(NEW_SNAPSHOT)
    print("\n[*] Activity by group:", dict(bg))
    print("[*] Activity by sector:", dict(bs))
    print("\n[=] Defender actions: if our org/vendor is listed → invoke IR, assume data published, notify")
    print("    legal/comms + affected parties, hunt for the intrusion root cause; update the watchlist baseline.")
    print("[safety] Fabricated groups/victims/data. No real leak-site names, URLs, onion addresses, or access.")


if __name__ == "__main__":
    main()
