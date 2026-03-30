---
name: SKILL-response-diffing
description: Confirm IDOR/BOLA by comparing responses across two auth contexts using ResponseDiffer
---

# Response Diffing — Confirming IDOR/BOLA with Evidence

## Purpose

Response diffing turns a **suspected IDOR** into a **confirmed IDOR with field-level evidence**.
Instead of flagging "this endpoint has an ID parameter", we compare what User A and User B actually receive and document the difference.

## When to Use

Load this skill **after** IDOR or BOLA indicators are identified in Phase 3.
Run response diffing for every endpoint tagged `idor` or `bola` in `output/endpoints.json`.

## Prerequisites

- `auth.contexts` in `scope.yaml` must have at least **two** entries with valid tokens
- Burp history must contain requests to the same endpoint from both contexts

---

## Workflow

### Step 1 — Register Auth Contexts

```python
from lib.response_differ import ResponseDiffer
differ = ResponseDiffer()
differ.register_contexts(scope_config.auth_contexts)
```

This maps the JWT/token strings from `scope.yaml` to human-readable names (`user_a`, `user_b`).

### Step 2 — Analyze Burp History

```python
entries = burp.get_proxy_history()   # MCP call
findings = differ.generate_findings(entries)
```

The differ:
1. Groups entries by normalized path + method
2. For each group with 2+ distinct auth tokens, diffs the response bodies
3. Flags differences in sensitive fields (email, phone, user_id, balance, etc.)

### Step 3 — Interpret Results

| Scenario | Verdict |
|----------|---------|
| User B gets HTTP 200, User A gets HTTP 403 | **Confirmed IDOR** (status mismatch) |
| Both get 200, response has different PII fields | **Confirmed IDOR** (data leak) |
| Both get 200, differences in non-sensitive fields | **Possible IDOR** (review manually) |
| No differences | Not confirmed via passive analysis |

### Step 4 — Save Findings

```python
from lib.finding_formatter import FindingFormatter
formatter = FindingFormatter(redact_sensitive=True)
output = formatter.format_multiple(findings)
Path("output/findings/idor_confirmed.md").write_text(output, encoding="utf-8")
```

---

## What Makes a Confirmed Finding

A finding is **confirmed** (confidence: High) when:
- HTTP status codes differ between contexts (one is 200, the other is not)
- JSON field-level diff shows sensitive fields (`email`, `phone`, `ssn`, `balance`, `user_id`) have **different values** in each context

A finding is **medium confidence** when:
- Both get 200 but non-sensitive fields differ

---

## Evidence to Include

Every confirmed finding MUST include:

1. **The Burp request ID** of the cross-user request (User B accessing User A's resource)
2. **The field-level diff table** showing which fields had different values
3. **The HTTP status codes** for both contexts

---

## Remediation Guidance

> Always include this in IDOR findings:
> "Implement server-side ownership checks on every object access — verify that `request.user.id == resource.owner_id` before returning any data. Do not rely solely on the resource ID being 'hard to guess'."
