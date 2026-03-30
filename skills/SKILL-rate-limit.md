---
name: SKILL-rate-limit
description: Detect missing rate limiting on authentication and sensitive endpoints
---

# Rate Limit Analysis

## What We're Testing

Authentication endpoints without rate limiting are open to unlimited brute-force attacks. This skill flags endpoints where:
1. No `X-RateLimit-*` / `RateLimit-*` / `Retry-After` response headers are present
2. No `429 Too Many Requests` response was observed despite multiple requests

## Why It Matters

An endpoint like `/api/auth/login` with no rate limiting means an attacker can try:
- Every password from the `rockyou` wordlist
- All 10,000 4-digit OTP combinations in seconds
- Username enumeration via response timing or error messages

## When to Use

Load during **Phase 3**, specifically for endpoints categorized as `auth`.
Also applicable to bulk export, admin, and OTP endpoints.

---

## Workflow

> **IMPORTANT:** Always run `triage` before rate limit analysis.
> The primary analysis method uses EndpointFilter's category output — no hardcoded path patterns.

### Step 1 — Run Triage First

```python
from lib.endpoint_filter import EndpointFilter
from lib.rate_limit_analyzer import RateLimitAnalyzer

ef = EndpointFilter(scope_config)
for entry in burp_entries:
    ef.add_entry(entry)
endpoints = ef.prioritize()

# PRIMARY: uses endpoint categories from triage (auth, admin, payment)
rla = RateLimitAnalyzer.from_scope(scope_config)
results = rla.analyze_from_endpoints(endpoints, burp_entries)
report  = rla.generate_report(results)
```

**Fallback** (no triage data — uses only scope.yaml patterns):

```python
results = rla.analyze(burp_entries)
```

### Step 2 — Add Target-Specific Patterns in scope.yaml (Optional)

For endpoints that don't fit standard categories, add them to scope.yaml:

```yaml
rate_limit:
  sensitive_categories: [auth, admin, payment]
  patterns:
    - pattern: "/api/sms/send"     # actual path from Burp history
      label: "SMS OTP Send"
      risk: Critical
    - pattern: "/identity/verify"
      label: "Identity Verification"
      risk: High
```

### Step 3 — What to Look For in Response Headers

**Protected (good):**
```
HTTP/1.1 429 Too Many Requests
X-RateLimit-Limit: 10
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 1711714800
Retry-After: 60
```

**Unprotected (flag this):**
```
HTTP/1.1 200 OK
Content-Type: application/json
# No rate limit headers at all
```

### Step 3 — Manual Verification

Send 10+ rapid requests to the endpoint in Burp Repeater:
1. Use Burp Intruder with a null payload (empty, repeated)
2. Check if any 429 is returned
3. Check if the `Remaining` counter decreases in headers
4. Check if the account gets locked (different behaviour — lockout != rate limit)

### Step 4 — Save Report

```python
from pathlib import Path
Path("output/findings/rate_limit.md").write_text(report, encoding="utf-8")
```

---

## Severity Mapping

| Scenario | Severity |
|----------|----------|
| OTP/MFA verify — no rate limit (can enumerate all codes) | Critical |
| Login — no rate limit + no lockout | High |
| Password reset — no rate limit | High |
| Token endpoint — no rate limit | High |
| Registration — no rate limit (account spamming) | Medium |

---

## Remediation

> "Implement per-IP and per-account rate limiting on all authentication endpoints.
> Return 429 with `Retry-After` headers.
> Use exponential back-off: 1s, 2s, 4s, 8s after each failure.
> Implement soft lockout (e.g., CAPTCHA after 5 failures) and hard lockout after N attempts."
