# Lab: Threat-Actor Profiling

Backs **[Threat_Actor_Profiling.md](../../Threat_Actor_Profiling.md)**. A runnable, offline drill that
aggregates scattered multi-source observations (synthetic) into a single actor profile with explicit
**confidence** and **gaps**.

> ⚠️ **Defensive lab, synthetic data only.** Pure Python 3 stdlib, offline. The actor, aliases, infra,
> and sources are **fabricated** (`FakeBearGrp`, `CANARY-`, `*.example`). **No real actor, infrastructure,
> or person is profiled; no network access.**

---

## Theory — profiling is assessment, not collection

A threat-actor profile is an **analytic product**, not a pile of indicators. The hard part is combining
fragments of varying trustworthiness into a defensible assessment. Two disciplines govern it:

1. **Source grading (Admiralty / NATO system).** Rate each observation on two independent axes —
   **source reliability** (A reliable → F unknown) and **information credibility** (1 confirmed → 6
   cannot be judged). A claim from an anonymous forum (E/F, 5/6) is not evidence; a corroborated
   internal-IR observation (A, 1) is. Confidence rises with the *best* source **and** with
   **corroboration** across independent sources.
2. **Separating fact from claim.** The most common profiling failure is **attribution laundering** —
   repeating a low-grade claim ("nation-state linked", per one forum post) until it reads as fact.
   Attribution, alias-overlap, and motivation are where this happens; each must carry its confidence and
   be labelled "claimed / unverified" when that's what it is.

The deliverable is the assessment **with its confidence and its gaps stated** — so the reader knows what
is load-bearing and what is speculation.

## Method (what `run.py` implements)

`ingest graded observations → consolidate by field (alias/TTP/infra/targeting/motivation/attribution) →
score each value (reliability × credibility × corroboration) → overall confidence → gaps & cautions`.

```bash
python3 run.py
```

## Reading the output

- Each field value gets a **confidence grade** (HIGH/MODERATE/LOW/NEGLIGIBLE) and its contributing sources.
- **Overall assessment confidence** summarises the profile's load-bearing strength.
- The **gaps/cautions** block is the integrity layer: it refuses to merge ambiguous alias overlap and
  explicitly flags the attribution claim as unverified.

## Analyst caveats (required detail)

- **Don't merge actors on alias overlap alone** — groups rebrand, share tooling, and are mislabelled;
  overlap is a hypothesis to test, not a merge to perform.
- **Attribution is political and high-stakes** — report it only at the confidence your sources support,
  and keep "claimed" distinct from "assessed".
- **Perishable infra, durable behaviour** — weight TTPs over IPs/domains when the profile must last.
- MITRE ATT&CK technique references stay **name-level**; confirm IDs per engagement.
