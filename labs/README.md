# 🧪 Labs — Dark Web / Threat Intelligence (defensive drills)

Runnable, offline **analyst drills** that pair with the methodology write-ups — the *practical* side of
the knowledge base. Each drill runs the **defensive data-handling tradecraft** (parse, triage, score,
map, report) over **synthetic** inputs and prints the analyst output a defender actually produces.

> ⚠️ **Defensive, synthetic, non-operational.** Every drill is **pure Python 3 stdlib**, **offline**, and
> runs only on **fabricated data** (dummy `CANARY-` markers, fictional orgs/groups). Nothing here
> accesses a real dark-web source, marketplace, leak site, onion address, or any real person's data, and
> nothing performs network access. The drills teach **analysis and reporting** — the actual tradecraft —
> **not** how to obtain the underlying data. Use only for authorised, lawful defensive work.

## Index

| Drill | Backs page | What you practise |
|---|---|---|
| [`credential-leak-triage/`](credential-leak-triage/) | [Credential_Leak_Monitoring.md](../Credential_Leak_Monitoring.md) | Scope → dedupe → hash-strength → reuse detection → risk-stratify → prioritised triage report |
| [`ioc-to-attack/`](ioc-to-attack/) | [MITRE_ATT_CK_Field_Usage.md](../MITRE_ATT_CK_Field_Usage.md) | Extract/defang/dedupe IOCs → map behaviours to ATT&CK technique *names* (IDs flagged Unverified) |
| [`ransomware-leaksite-monitor/`](ransomware-leaksite-monitor/) | [Ransomware_Intelligence.md](../Ransomware_Intelligence.md) | Snapshot-diff vs baseline → new-victim detection → monitored-org/vendor alerts → trend summary |
| [`actor-profiling/`](actor-profiling/) | [Threat_Actor_Profiling.md](../Threat_Actor_Profiling.md) | Consolidate graded observations → Admiralty-style confidence + gaps (attribution kept "claimed, unverified") |
| [`brand-exposure-scan/`](brand-exposure-scan/) | [Brand_Protection_Enterprise.md](../Brand_Protection_Enterprise.md) | Homoglyph/typosquat + impersonation + leaked-asset scoring → capability-first exposure report |
| [`ti-report-generator/`](ti-report-generator/) | [Pre_Engagement_TI_Report.md](../Pre_Engagement_TI_Report.md) | Graded findings → BLUF exec summary + severity/confidence legend + prioritised table + gaps → Markdown report |

| [`osint-pipeline/`](osint-pipeline/) | [OSINT_To_ThreatIntel_Pipeline.md](../OSINT_To_ThreatIntel_Pipeline.md) | **Capstone:** ingest → normalize → dedupe → correlate → score → prioritise → report over one synthetic corpus |

**✅ All 7 drills in — the repo's core TI/OSINT workflows + the end-to-end pipeline that chains them.**

## Run every drill at once

```bash
bash labs/run_all.sh      # runs all 7 drills (PASS/FAIL), non-zero exit on any error
```

A GitHub Actions workflow ([`.github/workflows/labs.yml`](../.github/workflows/labs.yml)) runs the same
harness on every push/PR touching `labs/`, so the drills never bit-rot. Pure Python 3 stdlib — no deps,
no network, synthetic data only. A lab dir with a `.skip_run_all` marker is skipped.

## Conventions

- Each drill is a self-contained `run.py` — reads its own embedded **synthetic** corpus, prints the
  analyst output, exits 0. No arguments, no network, no deps.
- Dummy `CANARY-` markers throughout; fictional orgs/groups (`*.example`, `FakeLockerGrp`, …).
- Intelligence is graded as **leads, not verdicts**: drills emphasise verification, false-positive
  handling, and confidence. MITRE ATT&CK technique IDs are **named, not asserted** — confirm per
  engagement and ATT&CK version.
