# Lab: OSINT → Threat-Intel Pipeline (shared)

Backs **[OSINT_To_ThreatIntel_Pipeline.md](../../OSINT_To_ThreatIntel_Pipeline.md)**. The capstone drill:
it chains the individual drills' logic into one end-to-end pipeline over a single **synthetic**
collection, so you can see the *processing architecture* that turns raw OSINT into a ranked intel product.

> ⚠️ **Defensive lab, synthetic data only.** Pure Python 3 stdlib, offline. The whole collection is
> **fabricated** (`CANARY-`, `*.example`, `FakeLockerGrp`). **No real source, data, or network access** —
> this is the pipeline/processing tradecraft only.

---

## Theory — intelligence is a process, not a search

The value of a TI capability is the **pipeline**, not any single lookup. Raw OSINT is high-volume,
mixed-quality, and redundant; a disciplined process converts it into decisions:

```
ingest → normalize → dedupe → correlate/enrich → score (severity + confidence) → prioritise → report
```

Two ideas make the pipeline trustworthy:

1. **Stage separation.** Each stage does one job and hands a cleaner artifact to the next. Normalization
   and dedupe come *before* scoring, so you don't rank the same thing twice; correlation comes *before*
   prioritisation, so related signals reinforce each other.
2. **Correlation is where intel is created.** Isolated observations are weak; *combined* ones are strong.
   This drill escalates a credential exposure to CRITICAL **only when it coincides with an active
   data-leak-site listing for the same org** — two medium signals that together mean "assume active
   compromise". That cross-signal reasoning is the product.

And the same integrity rule the other drills enforce carries through: **low-confidence attribution
(forum/E6 chatter) stays INFO and is never actioned**, no matter how dramatic — the pipeline grades, it
doesn't launder.

## Method (what `run.py` implements)

Each pipeline stage prints what it did, then a **prioritised intel product** (severity × confidence),
with monitored-org items flagged and cross-signal escalations annotated — ready to hand to the
[`ti-report-generator`](../ti-report-generator/).

```bash
python3 run.py
```

## Reading the output

- The `[stage]` lines trace the data through the pipeline (counts shrinking as dedupe runs, enrichment
  applied).
- The ranked table is the output: severity-ordered, confidence-tiebroken, `*ORG*`-flagged, with any
  cross-signal escalation (creds + DLS) called out.

## Analyst caveats (required detail)

- **Garbage in, garbage out:** the pipeline only grades what it ingests — source quality and collection
  scope decide the ceiling; a clean pipeline over a bad feed is still bad intel.
- **Correlation ≠ causation:** co-occurrence (creds + DLS) is a strong prompt to investigate, not proof;
  confirm before declaring compromise.
- **Confidence travels end-to-end:** every item keeps its confidence to the report so nothing is actioned
  above the strength of its sources.
