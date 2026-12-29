#!/usr/bin/env python3
"""
🧪 OSINT → Threat-Intel Pipeline — DEFENSIVE LAB, synthetic data only. Pure Python 3 stdlib, offline.

Backs ../../OSINT_To_ThreatIntel_Pipeline.md.

Chains the discrete drills into one end-to-end pipeline over a single SYNTHETIC collection, showing the
stage separation the page describes:

    ingest → normalize → dedupe → correlate/enrich → score (severity + confidence) → prioritise → report

It demonstrates how raw, mixed OSINT observations become a ranked intel product — the processing
architecture, not the collection.

SAFETY: the whole collection is FABRICATED (CANARY, *.example, FakeLockerGrp). No real source, data, or
network access. This is the pipeline/processing tradecraft only.

Run:  python3 run.py
"""
from collections import defaultdict

# --- STAGE 0: raw synthetic collection (mixed OSINT observations) ---
# (kind, raw_value, source, source_reliability A-F, info_credibility 1-6)
RAW = [
    ("credential", "ceo@targetcorp.example:plaintext:CANARY-7F3A", "breachfeed", "B", 2),
    ("credential", "ceo@targetcorp.example:plaintext:CANARY-7F3A", "breachfeed", "B", 2),  # dupe
    ("ioc",        "203.0.113.45", "ir-team", "A", 1),
    ("ioc",        "cdn.example.test", "ir-team", "A", 2),
    ("dls",        "FakeLockerGrp:targetcorp.example:source-code,employee-PII", "ti-vendor", "B", 2),
    ("brand",      "targetc0rp.example:MX-mail-capable", "brand-monitor", "C", 3),
    ("chatter",    "nation-state-link-claim:targetcorp", "forum", "E", 6),
]

REL = {"A": 1.0, "B": 0.85, "C": 0.65, "D": 0.45, "E": 0.25, "F": 0.1}
CRED = {1: 1.0, 2: 0.85, 3: 0.65, 4: 0.45, 5: 0.25, 6: 0.1}
SEV_BASE = {"credential": "HIGH", "dls": "CRITICAL", "brand": "MEDIUM", "ioc": "LOW", "chatter": "INFO"}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def normalize(raw):
    out = []
    for kind, val, src, rel, cred in raw:
        out.append({"kind": kind, "value": val.strip().lower() if kind == "ioc" else val.strip(),
                    "source": src, "rel": rel, "cred": cred})
    return out


def dedupe(items):
    seen, out = set(), []
    for it in items:
        key = (it["kind"], it["value"])
        if key not in seen:
            seen.add(key); out.append(it)
    return out


def confidence(it):
    return round(REL[it["rel"]] * CRED[it["cred"]], 2)


def correlate(items):
    # enrich: mark items that reference the monitored org, and escalate credential if also in a DLS posting
    org = "targetcorp.example"
    dls_hit = any(it["kind"] == "dls" and org in it["value"] for it in items)
    for it in items:
        it["about_monitored_org"] = org in it["value"].lower()
        it["confidence"] = confidence(it)
        it["severity"] = SEV_BASE[it["kind"]]
        if it["kind"] == "credential" and dls_hit and it["about_monitored_org"]:
            it["severity"] = "CRITICAL"            # creds + active leak-site exposure = escalate
            it["note"] = "escalated: credential exposure coincides with active DLS listing"
    return items


def score_and_rank(items):
    # chatter/attribution stays INFO regardless of severity base; never actioned on low confidence
    return sorted(items, key=lambda it: (SEV_ORDER[it["severity"]], -it["confidence"]))


def main():
    print("[stage] ingest      :", f"{len(RAW)} raw observations")
    items = normalize(RAW)
    print("[stage] normalize   :", f"{len(items)} normalized")
    items = dedupe(items)
    print("[stage] dedupe      :", f"{len(items)} unique")
    items = correlate(items)
    print("[stage] correlate   : marked monitored-org refs; escalated creds coinciding with DLS")
    ranked = score_and_rank(items)
    print("[stage] score+rank  : severity × confidence\n")

    print("PRIORITISED INTEL PRODUCT (synthetic):")
    print("SEV       CONF  KIND        VALUE")
    print("-" * 78)
    for it in ranked:
        flag = " *ORG*" if it["about_monitored_org"] else ""
        print(f"{it['severity']:<9} {it['confidence']:<5} {it['kind']:<11} {it['value']}{flag}")
        if it.get("note"):
            print(f"              ↳ {it['note']}")
    crit = sum(1 for it in ranked if it["severity"] == "CRITICAL")
    print(f"\n[=] {len(ranked)} intel items ({crit} CRITICAL). Hand off to the TI report generator "
          "(labs/ti-report-generator). Low-confidence attribution (forum/E6) stays INFO — not actioned.")
    print("[safety] Fabricated collection (CANARY/*.example). No real source/data; no network access.")


if __name__ == "__main__":
    main()
