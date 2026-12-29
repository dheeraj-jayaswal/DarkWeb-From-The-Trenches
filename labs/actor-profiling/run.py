#!/usr/bin/env python3
"""
🧪 Threat-Actor Profiling — DEFENSIVE LAB, synthetic data only. Pure Python 3 stdlib, offline.

Backs ../../Threat_Actor_Profiling.md.

Aggregates scattered, multi-source observations (here SYNTHETIC) into a single actor profile: merges
aliases, consolidates TTPs/infrastructure/targeting, scores source reliability + information credibility
(Admiralty-style), computes an overall confidence, and flags intelligence gaps — the analyst's job of
turning fragments into an assessment, not raw data collection.

SAFETY: the actor, aliases, indicators, and sources below are FABRICATED (CANARY, FakeBearGrp,
*.example). No real actor, infrastructure, or person is profiled; no network access.

Run:  python3 run.py
"""
from collections import defaultdict

# --- SYNTHETIC observations: (source_id, source_reliability A-F, info_credibility 1-6, field, value) ---
# Admiralty: reliability A(best)->F(unknown), credibility 1(confirmed)->6(cannot judge)
OBSERVATIONS = [
    ("vendor-feed",  "B", 2, "alias", "FakeBearGrp"),
    ("osint-blog",   "C", 3, "alias", "SynthPanda"),            # possible overlap/rebrand claim
    ("internal-ir",  "A", 1, "ttp", "spearphishing-attachment"),
    ("vendor-feed",  "B", 2, "ttp", "scheduled-task-persistence"),
    ("osint-blog",   "C", 4, "ttp", "lsass-dumping"),
    ("internal-ir",  "A", 2, "infra", "cdn.example.test"),
    ("vendor-feed",  "B", 3, "infra", "203.0.113.45"),
    ("forum-chatter","E", 5, "targeting", "finance-sector-EU"),
    ("internal-ir",  "A", 1, "targeting", "finance-sector-EU"), # corroborates forum chatter
    ("vendor-feed",  "B", 2, "motivation", "financial"),
    ("forum-chatter","E", 6, "attribution", "CANARY-7F3A-nationstate-claim"),  # low-grade claim
]

REL = {"A": 1.0, "B": 0.85, "C": 0.65, "D": 0.45, "E": 0.25, "F": 0.1}
CRED = {1: 1.0, 2: 0.85, 3: 0.65, 4: 0.45, 5: 0.25, 6: 0.1}


def consolidate(obs):
    fields = defaultdict(list)
    for src, rel, cred, field, value in obs:
        fields[field].append((value, src, rel, cred))
    return fields


def value_confidence(entries_for_value):
    # confidence rises with best single source AND corroboration count
    best = max(REL[r] * CRED[c] for _, _, r, c in entries_for_value)
    corroboration = 1 + 0.15 * (len(entries_for_value) - 1)
    return min(1.0, best * corroboration)


def grade(score):
    if score >= 0.8: return "HIGH"
    if score >= 0.55: return "MODERATE"
    if score >= 0.3: return "LOW"
    return "NEGLIGIBLE"


def main():
    fields = consolidate(OBSERVATIONS)
    print("[*] Consolidated actor profile (synthetic) — by field, with confidence:\n")
    all_scores = []
    for field in ("alias", "ttp", "infra", "targeting", "motivation", "attribution"):
        entries = fields.get(field, [])
        if not entries:
            continue
        by_value = defaultdict(list)
        for value, src, rel, cred in entries:
            by_value[value].append((value, src, rel, cred))
        print(f"  {field.upper()}:")
        for value, grp in by_value.items():
            sc = value_confidence(grp)
            all_scores.append(sc)
            srcs = ",".join(sorted({g[1] for g in grp}))
            print(f"     - {value:<34} confidence={grade(sc)} ({sc:.2f})  sources=[{srcs}]")
    overall = sum(all_scores) / len(all_scores)
    print(f"\n[*] Overall assessment confidence: {grade(overall)} ({overall:.2f})")

    # intelligence gaps
    gaps = [f for f in ("ttp", "infra", "targeting", "motivation", "attribution") if f not in fields]
    print("\n[!] Intelligence gaps / cautions:")
    if gaps:
        print(f"     - missing fields: {gaps}")
    print("     - attribution rests on an E6 forum claim (CANARY) — DO NOT report as fact; label 'claimed, unverified'")
    print("     - alias overlap (FakeBearGrp / SynthPanda) may be rebrand OR distinct actors — flag, don't merge blindly")
    print("\n[=] Analyst note: confidence is driven by source reliability × credibility × corroboration.")
    print("    Report the assessment WITH its confidence and gaps — never launder a low-grade claim into a finding.")
    print("[safety] Fabricated actor/aliases/infra/sources. No real actor profiled; no network access.")


if __name__ == "__main__":
    main()
