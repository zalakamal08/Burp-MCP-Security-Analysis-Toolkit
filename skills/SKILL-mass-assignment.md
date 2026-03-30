---
name: SKILL-mass-assignment
description: Detect mass assignment vulnerabilities by cross-referencing request and response field vocabularies
---

# Mass Assignment Testing

## What is Mass Assignment?

Mass assignment happens when a framework automatically binds HTTP request parameters to model attributes **without filtering**. If the server exposes a field like `"is_admin": false` in a response, an attacker can try sending `"is_admin": true` in a request body and the server may blindly accept it.

Classic targets: `role`, `is_admin`, `subscription_plan`, `price`, `verified`, `balance`.

## When to Use

Run this skill **during Phase 3** or immediately after `triage`. It works best when there is rich JSON API traffic in Burp history (POST/PUT/PATCH endpoints with request bodies).

---

## Workflow

### Step 1 — Build the Parameter Vocabulary

```python
from lib.parameter_intelligence import ParameterIntelligence

pi = ParameterIntelligence()
pi.analyze(burp_entries)
```

This scans every entry and records:
- All fields sent in **request bodies** → `_req_fields`
- All fields appearing in **response bodies** → `_res_fields`

### Step 2 — Find Mass Assignment Candidates

```python
candidates = pi.get_mass_assignment_candidates()
```

Candidates = fields seen **only in responses** (never in requests) that match sensitive patterns.

### Step 3 — Save Parameter Map

```python
import json
from pathlib import Path
param_map = pi.get_parameter_map()
Path("output/parameter_map.json").write_text(json.dumps(param_map, indent=2), encoding="utf-8")
```

### Step 4 — Test Each Candidate Manually

For each candidate, use Burp Repeater to inject the field into the relevant endpoint's request body:

```http
POST /api/users/profile HTTP/1.1
Content-Type: application/json
Authorization: Bearer <user_a_token>

{
  "name": "Test User",
  "is_admin": true
}
```

**Compare the response** — does the server:
- Echo back `"is_admin": true`? → **Confirmed** mass assignment
- Return 400 Bad Request? → Protected (good)
- Silently ignore it? → May still be stored; check a subsequent GET

### Step 5 — Save Findings

```python
report = pi.generate_report()
Path("output/findings/mass_assignment.md").write_text(report, encoding="utf-8")
```

---

## Severity Mapping

| Field Category | Examples | Risk |
|---------------|----------|------|
| Role / Privilege | `is_admin`, `role`, `permission` | Critical |
| Financial | `price`, `discount`, `balance` | High |
| Account State | `verified`, `active`, `locked` | High |
| Identity | `user_id`, `owner_id` | High |
| Metadata | `email`, `username`, `plan` | Medium |

---

## Remediation

> "Use explicit allow-lists for mass assignment. In frameworks like Rails, use `permit()`. In Django REST Framework, explicitly define `fields` in the serializer. Never use `**request.data` directly on model `update()` calls."
