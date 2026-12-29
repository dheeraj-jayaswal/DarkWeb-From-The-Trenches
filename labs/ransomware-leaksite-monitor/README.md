# Lab: Ransomware Leak-Site Monitor

Backs **[Ransomware_Intelligence.md](../../Ransomware_Intelligence.md)**. A runnable, offline drill that
models the **defensive monitoring logic** a TI analyst runs over ransomware-group data-leak-site (DLS)
postings: diff a new snapshot against a baseline, surface new victims, and alert when a monitored org or
vendor appears.

> ⚠️ **Defensive lab, synthetic data only.** Pure Python 3 stdlib, offline. Every group, victim, and
> datum is **fabricated** (`FakeLockerGrp`, dummy orgs, `CANARY-`). This lab contains **no real
> leak-site names, URLs, onion addresses, or victim data**, and performs **no network access**. It
> teaches the monitoring/triage *workflow* — not how to reach any such site.

---

## Theory — why DLS monitoring is a defensive control

Modern ransomware is **double-extortion**: encrypt *and* steal, then publish on a data-leak site to
pressure payment. For a defender, those postings are an intelligence source with two defensive uses:

1. **Early/own-exposure warning.** If your organisation — or a key **third party/vendor** — appears on a
   leak site, that is often how you learn data is already published. It triggers incident response,
   breach-notification obligations, and customer/vendor comms. Supply-chain listings matter as much as
   your own: a listed vendor can mean your data is in that dump.
2. **Strategic trend intelligence.** Tracking which groups are active, which sectors and geographies they
   hit, and at what cadence informs risk prioritisation, tabletop scenarios, and board reporting —
   independent of whether you're a victim.

The core mechanic is boring and that's the point: a **snapshot-diff with a persisted baseline**, so each
cycle surfaces only what's *new*, plus targeted alerts for your watchlist. The analyst value is in the
watchlist (your org + vendors + brands) and the response playbook, not in the scraping.

## Method (what `run.py` implements)

`new snapshot → diff against seen-baseline → extract NEW victims → alert on monitored org / vendor →
summarise by group & sector → recommend defender actions → update baseline`.

```bash
python3 run.py
```

## Reading the output

- **NEW victims** are postings absent from the baseline — the only rows worth analyst attention this cycle.
- **ALERTS** fire for your monitored org (CRITICAL) and vendors (HIGH, supply-chain exposure).
- The **by-group / by-sector** summary is the trend layer for strategic reporting.

## Analyst caveats (required detail)

- **Legality & access:** accessing actual leak sites can carry legal, operational-security, and even
  victim-harm implications; most enterprises consume this via a **reputable TI vendor/feed**, not direct
  access. This lab deliberately contains no access mechanism — the defensible skill is the diff/alert/
  response workflow over data you lawfully receive.
- **Victim data is sensitive.** If a listing is real, treat any obtained data as sensitive and handle it
  under legal guidance — do not redistribute. Verify a listing before acting (groups post fake or
  recycled claims to inflate reputation).
- **Attribution is provisional:** group names/brands rebrand and overlap; treat group attribution as a
  label, not ground truth.
