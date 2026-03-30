---
name: SKILL-usecase-checklist
description: Generate per-endpoint security test checklists and business context questionnaires for any API
---

# Use Case Checklist & Business Context Analysis

## Purpose

This skill does two things a senior pentester always does before diving into findings:

1. **Generates a security test checklist** — a per-endpoint `[ ]` TODO list of every
   test that should be performed, so nothing gets missed.

2. **Elicits business context** — asks targeted questions about the application to
   understand *what matters most*, which makes findings more accurate and impactful.

> A tester who understands the business context finds better bugs and writes better reports.
> A tester who doesn't will miss the payment logic flaw and over-report the missing cookie flag.

---

## When to Use

- **After `triage`** (before deep analysis) — use to plan test coverage
- **When starting a new engagement** — use to gather business context from the client
- **Before writing the report** — use the analyst sanity check to verify completeness

---

## Workflow

### Step 1 — Load Endpoints from Triage

Triage must be complete before generating checklists. The checklist is tailored to
the actual endpoints found, not a generic template.

```python
from lib.endpoint_filter import EndpointFilter
from lib.usecase_generator import UsecaseGenerator
from pathlib import Path

# Triage must be done first
ef = EndpointFilter(scope_config)
for entry in burp_entries:
    ef.add_entry(entry)
endpoints = ef.prioritize()

gen = UsecaseGenerator()
gen.load_endpoints(endpoints)
```

### Step 2 — Generate Business Context Questions

Generate and save the questionnaire BEFORE starting deep analysis.
Fill it in yourself (if you know the app) or use it for the kick-off call with the client.

```python
questions = gen.generate_business_questions()
Path("output/business-context-questions.md").write_text(questions, encoding="utf-8")
```

**Then read `output/business-context-questions.md` and fill in the answers.**

### Step 3 — Apply Context (Optional but Highly Recommended)

After filling in business context answers, pass them back to the generator.
This generates context-aware checklist items.

```python
gen.apply_context({
    "financial_operations": "Yes — checkout uses Stripe. Prices are server-side only.",
    "multi_tenancy": "Yes — each company is an isolated workspace.",
    "user_types": "End users + org admins. Admins manage all users in their org.",
    "pii_data": "Name, email, address, payment method last 4 digits.",
    "rate_limiting_policy": "Unknown — not documented. Needs testing.",
})
```

### Step 4 — Generate the Test Checklist

```python
checklist = gen.generate_checklist()
Path("output/test-checklist.md").write_text(checklist, encoding="utf-8")
```

The checklist is organized as:
```
### GET /api/users/{id}
Category: user | Indicators: idor, bola
Progress: 0/12 — ░░░░░░░░░░░░░░░░░░░░ 0%

#### Universal Security Checks (0/6 done)
- [ ] Verify authentication is required
- [ ] Verify authorization is enforced
...

#### [IDOR] IDOR Verification (0/6 done)
- [ ] Replace numeric ID with IDs from other user accounts
- [ ] Test with ID=0, ID=-1, ID=null
...
```

### Step 5 — Run Analyst Sanity Check Before Reporting

```python
hints = gen.generate_analyst_hints()
Path("output/analyst-sanity-check.md").write_text(hints, encoding="utf-8")
```

This generates a final checklist of "have you really done this?" questions that
senior pentesters ask themselves before writing up — evidence quality, severity
calibration, coverage gaps, and report quality.

---

## Business Context Questions Reference

The following topics are covered. Questions are filtered to only those
relevant to the discovered endpoint categories and indicators:

| Topic | Why It Matters |
|-------|----------------|
| User Model | Understand roles for privilege escalation testing |
| Data Isolation | Multi-tenancy → BOLA risk |
| Financial Transactions | Pricing logic, idempotency, refund abuse |
| Sensitive Data | Rate severity of data exposure based on data type |
| External Integrations | SSRF attack surface |
| API Versioning | Version downgrade candidates |
| Abuse Prevention | Rate limiting, lockout policy |
| Account Recovery | Password reset flow flaws |
| File Handling | Upload security testing scope |
| Authorization Model | Ownership model for IDOR/BOLA |
| Business Priorities | Where to spend testing effort |
| API Exposure | Internal vs external trust boundaries |

---

## Asking the Client — Tips for Kick-Off Calls

When using the questionnaire in a client meeting:

1. **Start with the most critical feature question** — it sets the tone and tells you where to focus.
2. **Never ask yes/no questions** — use the follow-up questions to get specifics.
3. **Listen for "I'm not sure"** — unknown = needs testing, mark as a gap.
4. **Ask about past incidents** — "Has this ever been abused or reported?" reveals what the client already knows.
5. **Ask about upcoming changes** — upcoming API changes affect scope and risk.

---

## Output Files

| File | Purpose |
|------|---------|
| `output/test-checklist.md` | Per-endpoint test checklist with `[ ]` boxes |
| `output/business-context-questions.md` | Questionnaire for client/analyst |
| `output/analyst-sanity-check.md` | Pre-report senior-pentester sanity check |

---

## Checklist Completion = Definition of Done

A penetration test is only complete when:
- [ ] All high-priority endpoints have a test-checklist with > 80% completion
- [ ] Business context questionnaire is fully answered
- [ ] All indicators have been analyzed (`analyze all`)
- [ ] Attack chains have been built (`chain`)
- [ ] Analyst sanity check is fully ticked
- [ ] Final report has been generated (`report`)
