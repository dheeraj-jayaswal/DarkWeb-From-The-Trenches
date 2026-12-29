# Lab: IOC Extraction → ATT&CK Mapping

Backs **[MITRE_ATT_CK_Field_Usage.md](../../MITRE_ATT_CK_Field_Usage.md)**. A runnable, offline drill that
turns an unstructured intel report (synthetic) into structured, defanged, deduplicated IOCs and maps the
described behaviours to MITRE ATT&CK **technique names**.

> ⚠️ **Defensive lab, synthetic data only.** Pure Python 3 stdlib, offline. The report, IOCs, and infra
> are fabricated (CANARY, RFC-5737 `203.0.113.0/24`, `.test`/`.example`). **Nothing resolves to or
> contacts a real host.**

---

## Theory — the two jobs of structured threat intel

A raw report is prose; a detection engine needs **structure**. Two transformations make intel usable:

1. **IOC extraction & normalization.** Pull the atomic indicators (IPs, domains, URLs, file hashes,
   crypto addresses, CVEs), **defang/refang** consistently (`hxxp`→`http`, `[.]`→`.`), and **dedupe**.
   Indicators are *atomic facts* — but they are also the **weakest, most perishable** layer of the
   Pyramid of Pain: trivial for an adversary to change, and dangerous to block blindly (shared CDNs,
   sinkholes, sandbox noise). They are leads to be aged and corroborated, not verdicts.
2. **Behavioural mapping to ATT&CK.** Map *what the adversary did* (scheduled-task persistence, LSASS
   dumping, SMB lateral movement) to ATT&CK tactics/techniques. Behaviour sits far higher on the Pyramid
   of Pain than any IOC — it's what you build durable detections and hunts around.

The discipline that matters for reporting: **name the technique, don't assert the ID from memory.** A
`Txxxx` number written from recall is exactly the kind of unverified fact that undermines a deliverable
— the drill prints technique *names* and flags every ID `Unverified`, to be confirmed on
`attack.mitre.org` for the ATT&CK version the engagement uses.

## Method (what `run.py` implements)

`regex extraction → defang/normalize → dedupe → plausibility filter → behaviour→ATT&CK name mapping →
analyst note`.

```bash
python3 run.py
```

## Reading the output

- The IOC block is your structured, defanged indicator set, grouped by type.
- The ATT&CK block maps observed behaviours to `tactic → technique name`, each tagged `[Txxxx:
  Unverified]` — a deliberate prompt to verify the number before it enters a report.

## Analyst caveats (required detail)

- **Perishability & prevalence:** IOCs age fast; check prevalence before blocking (an IP may be a shared
  host). Prefer behaviour-based detections for durability.
- **Defanging both ways:** ingest defanged indicators safely, and defang again on output so a report
  can't be click-to-detonate.
- **Version-pin ATT&CK:** technique names and IDs change across ATT&CK versions — pin the version and
  confirm each ID. FACT-grade mappings as Verified only after that check.
