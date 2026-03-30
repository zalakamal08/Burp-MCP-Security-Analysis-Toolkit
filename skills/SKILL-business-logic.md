---
name: SKILL-business-logic
description: Detect multi-step workflow vulnerabilities and skippable steps using scope-defined flows (no hardcoded paths)
---

> **CRITICAL:** Before running this analysis, define the target's actual multi-step
> workflows in `scope.yaml` under `flows:`. The analyzer does NOT guess paths.
> You must observe the real paths in Burp history and write them into scope.yaml first.

# Business Logic Analysis

## What We're Testing

Business logic bugs occur when an application enforces a multi-step process (e.g., "add to cart → checkout → pay → confirm") **client-side** but not server-side. An attacker who skips step N-1 and jumps directly to step N bypasses the intended control.

Classic examples:
- Completing an order without paying (skip payment step)
- Resetting a password without providing the OTP (skip verification step)
- Enrolling MFA without verifying the authenticator (skip verify step)

## When to Use

Load this skill during **Phase 3** or as a standalone pass if the target handles e-commerce, authentication flows, or account lifecycle management.

---

## Workflow

### Step 0 — Define Flows in scope.yaml FIRST

Open `scope.yaml` and add the target's actual flows under `flows:`. Look at Burp history to find the real paths:

```yaml
flows:
  - name: "Purchase Flow"
    risk: Critical
    skip_description: "Skipping payment could allow free checkout."
    steps:
      - pattern: "/api/orders/create"    # exact substring from Burp traffic
        label: "Create Order"
      - pattern: "/api/payments/process"
        label: "Process Payment"
      - pattern: "/api/orders/confirm"
        label: "Confirm Order"

  - name: "Password Reset"
    risk: High
    skip_description: "Skipping OTP could allow account takeover."
    steps:
      - pattern: "/api/auth/forgot-password"
        label: "Request Reset"
      - pattern: "/api/auth/verify-otp"
        label: "Verify OTP"
      - pattern: "/api/auth/reset-password"
        label: "Set New Password"
```

### Step 1 — Create Analyzer from Scope

```python
from lib.business_logic_analyzer import BusinessLogicAnalyzer

# PREFERRED: load flows from scope.yaml (no hardcoded paths)
bla = BusinessLogicAnalyzer.from_scope(scope_config)

# FALLBACK: no flows in scope.yaml → generic sequential analysis (low accuracy)
# bla = BusinessLogicAnalyzer()
```

### Step 2 — Review Detected Flows

```python
report = bla.generate_report(flows)
```

For each flow with `skip_possible: True`, note which step is missing — that's the test case.

### Step 3 — Manual Verification in Burp Repeater

For each flagged skip:

1. Log in as a fresh user
2. Start the flow (call step 1 endpoint)
3. **Skip the middle step** and call the final step directly
4. Check if:
   - The server returns 200 (skip accepted — **confirmed vulnerability**)
   - The server returns 403/400 (server-side state enforced — not vulnerable)
   - The server redirects to the missing step (client-side only enforcement — investigate further)

### Step 4 — Save Findings

```python
from pathlib import Path
findings = bla.get_findings()   # Finding objects for confirmed skips
Path("output/findings/business_logic.md").write_text(report, encoding="utf-8")
```

---

## What Makes It Confirmed vs Suspected

| Evidence Level | What You Have |
|----------------|---------------|
| **Confirmed** | Sent final step request directly → received 200 with business outcome |
| **Suspected** | Saw step N in traffic without step N-1, but haven't replayed |
| **Not applicable** | All steps were observed in proper order |

---

## Severity Mapping

| Flow | Vulnerability | Severity |
|------|--------------|----------|
| Checkout — payment skip | Free product/service acquisition | Critical |
| Password reset — OTP skip | Account takeover without OTP | High |
| MFA — verification skip | Enroll 2FA without authenticator | High |
| Email verify skip | Access features with unverified account | Medium |
| Account delete skip | CSRF-triggered deletion | Medium |

---

## Remediation

> "Enforce workflow state server-side using a session-bound state machine. Each step should verify the server knows the previous step was completed. Never trust the client to maintain step order. Use signed step tokens that chain cryptographically."
