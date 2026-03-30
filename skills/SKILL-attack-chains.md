---
name: SKILL-attack-chains
description: Link individual findings into multi-step attack narratives using AttackChainBuilder
---

# Attack Chain Analysis

## Why Chains Matter

Individual findings are ranked by their own severity. But a **Medium IDOR** + a **Medium auth bypass** together can produce a **Critical account takeover**. Attack chains capture this compounding risk and give clients a realistic view of what an actual attacker would do.

## When to Run

Run this skill **after `analyze all`** has completed and `output/findings/` is populated.

---

## Workflow

### Step 1 — Load All Findings

```python
from lib.report_generator import ReportGenerator

gen = ReportGenerator("./output")
findings = gen.load_findings()
gen.deduplicate()
findings = gen.findings
```

### Step 2 — Build Chains

```python
from lib.attack_chain_builder import AttackChainBuilder

builder = AttackChainBuilder()
chains = builder.build(findings)
```

The builder matches findings against these chain patterns:

| Chain Pattern | Required Indicators |
|--------------|---------------------|
| Account Takeover | `idor` + `auth_bypass` |
| Privilege Escalation | `idor/bola` + `bola/idor` |
| SSRF → Internal Access | `ssrf` + `idor/bola` |
| Mass PII Exfiltration | `idor` + `idor` (multiple endpoints) |
| Injection → Persistence | `injection` + `auth_bypass` |
| Rate Limit → Brute Force | `rate_limit/auth_bypass` + `auth_bypass` |

### Step 3 — Save Report

```python
report = builder.generate_report(chains)
from pathlib import Path
Path("output/attack_chains.md").write_text(report, encoding="utf-8")
```

---

## Interpreting Results

Each chain shows:
- **Entry point** — the first vulnerability to exploit (fix this to break the chain)
- **Pivot/Escalation** — intermediate steps
- **Impact** — what the attacker ultimately achieves
- **Likelihood** — based on how reliably each step can be exploited

## Chain Severity Escalation

Chains are **escalated by one severity level** above the individual findings because chaining increases real-world exploitability:

```
Medium IDOR + Medium auth_bypass → High chain (potentially Critical if PII or finance involved)
```

## Output Format

`output/attack_chains.md` contains:
1. Summary table of all chains
2. Step-by-step narrative for each chain
3. Remediation priority list (entry-point findings listed first)

---

## Critical Rule

> **Never report a chain if you can't prove each step.** If a step's finding has Confidence: Low, note explicitly that the chain requires unconfirmed assumptions.
