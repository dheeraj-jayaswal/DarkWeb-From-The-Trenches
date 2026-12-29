# Lab: Pre-Engagement TI Report Generator

Backs **[Pre_Engagement_TI_Report.md](../../Pre_Engagement_TI_Report.md)**. A runnable, offline drill that
assembles graded findings (synthetic — the kind the other drills produce) into a consistent, client-ready
pre-engagement threat-intelligence report in Markdown.

> ⚠️ **Defensive lab, synthetic data only.** Pure Python 3 stdlib, offline. All findings are **fabricated**
> (`CANARY-`, `*.example`). No real data, source, or network access — this is the **report-assembly**
> tradecraft.

---

## Theory — the report is the product

Intelligence that isn't communicated in a decision-useful form has no defensive value. A pre-engagement
TI report exists to let a client **act before testing begins** — so its structure is the skill:

1. **Exec summary first, BLUF.** Decision-makers read the top: how many findings, how severe, and the
   one or two things to do now. Bottom-Line-Up-Front, not a slow build-up.
2. **Consistent severity _and_ confidence, side by side.** Severity = business impact × exploitability;
   confidence = how much you trust the finding (source reliability × credibility × corroboration). The
   two are independent — a CRITICAL-impact finding can be LOW-confidence, and the reader must see both so
   they don't over- or under-react.
3. **Prioritised, actionable findings.** Each row pairs the finding with a specific recommended action,
   ordered by severity — not a data dump.
4. **Explicit gaps & handling.** State what you *couldn't* determine and what is *claimed vs assessed*,
   and set the data-handling expectations (the report itself is sensitive). This is what separates an
   intelligence product from a rumour mill — and it's where attribution claims are quarantined.

## Method (what `run.py` implements)

`graded findings → exec summary (BLUF, counts) → severity/confidence legend → prioritised findings table
→ intelligence gaps + handling caveats → Markdown report`.

```bash
python3 run.py            # prints the report to stdout
python3 run.py > report.md   # capture it
```

## Reading the output

It's a complete Markdown report: exec summary, legend, a severity-ordered findings table (each with
confidence + recommended action), and an explicit gaps/handling section. Redirect to a file to review it
rendered.

## Analyst caveats (required detail)

- **Never launder confidence:** a LOW-confidence/attribution item is reported *as such* and kept out of
  the action list — the generator enforces this by labelling it INFO / "claimed, unverified".
- **Severity ≠ confidence:** keep the two columns distinct; a reader acting on a high-impact,
  low-confidence item without verification is the failure mode this structure prevents.
- **The deliverable is sensitive:** it aggregates exposure about the client — handle, store, and transmit
  it under the engagement's data-handling agreement; don't redistribute.
