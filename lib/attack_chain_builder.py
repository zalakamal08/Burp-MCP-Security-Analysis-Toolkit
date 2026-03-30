#!/usr/bin/env python3
"""
Attack Chain Builder - Link individual findings into multi-step attack narratives.

Reads all Finding objects produced by previous analysis phases and links them
into exploitable attack sequences using predefined chain patterns.

Usage:
    from lib.attack_chain_builder import AttackChainBuilder

    builder = AttackChainBuilder()
    chains = builder.build(findings)
    report = builder.generate_report(chains)
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from collections import defaultdict

try:
    from finding_formatter import Finding, Severity
except ImportError:
    from lib.finding_formatter import Finding, Severity


@dataclass
class AttackStep:
    number: int
    finding: Finding
    role: str           # entry_point | pivot | escalation | impact
    description: str


@dataclass
class AttackChain:
    name: str
    narrative: str
    steps: List[AttackStep]
    overall_severity: str
    impact: str
    likelihood: str

    @property
    def score(self) -> int:
        sev = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
        base = sum(sev.get(s.finding.severity.value, 0) for s in self.steps)
        return base + 10 * (len(self.steps) - 1)  # chain bonus

    def to_markdown(self) -> str:
        icons = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}
        icon = icons.get(self.overall_severity, "⚪")
        lines = [
            f"## {icon} {self.name}",
            "",
            f"**Severity:** {self.overall_severity} | **Likelihood:** {self.likelihood} | "
            f"**Steps:** {len(self.steps)}",
            "",
            "### Narrative",
            "",
            self.narrative,
            "",
            "### Attack Steps",
            "",
        ]
        role_intros = {
            "entry_point": "The attacker starts by exploiting",
            "pivot": "Using that access, the attacker pivots through",
            "escalation": "The attacker escalates privileges via",
            "impact": "Finally, the attacker achieves impact via",
        }
        for step in self.steps:
            intro = role_intros.get(step.role, "The attacker exploits")
            ep = f"`{step.finding.method} {step.finding.endpoint}`"
            lines += [
                f"**Step {step.number} — {step.role.replace('_',' ').title()}**",
                "",
                f"{intro} **{step.finding.title}** at {ep}.",
                "",
                f"- Finding ID: {step.finding.finding_id}  ",
                f"- Severity: {step.finding.severity.value}  ",
            ]
            if step.finding.burp_request_ids:
                lines.append(f"- Burp IDs: {', '.join(step.finding.burp_request_ids)}  ")
            lines.append("")

        lines += ["### Business Impact", "", self.impact, "", "---", ""]
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Chain pattern library
# ---------------------------------------------------------------------------

CHAIN_PATTERNS = [
    {
        "name": "Account Takeover: IDOR → Auth Bypass",
        "slots": [["idor"], ["auth_bypass"]],
        "likelihood": "High",
        "severity": "Critical",
        "roles": ["entry_point", "impact"],
        "narrative": (
            "The attacker uses the IDOR vulnerability to harvest another user's identifiers "
            "(email, username, phone). They then exploit the authentication weakness to "
            "reset or bypass that user's credentials, achieving full account takeover."
        ),
        "impact": (
            "Complete takeover of any user account. Full access to the victim's data, "
            "financial records, and account actions. GDPR/regulatory breach if PII accessed."
        ),
    },
    {
        "name": "Privilege Escalation: IDOR + BOLA → Admin Access",
        "slots": [["idor", "bola"], ["bola", "idor"]],
        "likelihood": "High",
        "severity": "Critical",
        "roles": ["entry_point", "escalation"],
        "narrative": (
            "Multiple IDOR/BOLA vulnerabilities allow the attacker to access admin-owned "
            "resources and then reuse those resources or credentials to act as an administrator."
        ),
        "impact": (
            "Horizontal escalation to vertical privilege. Admin functionality (user management, "
            "configuration, billing) exposed to any authenticated user."
        ),
    },
    {
        "name": "SSRF → Internal Credential Theft → Data Breach",
        "slots": [["ssrf"], ["idor", "bola"]],
        "likelihood": "Medium",
        "severity": "Critical",
        "roles": ["entry_point", "pivot"],
        "narrative": (
            "The SSRF vulnerability is used to reach internal metadata services (AWS IMDS, "
            "GCP metadata) and steal cloud credentials. Those credentials are then used "
            "directly against the internal API to bypass authentication entirely."
        ),
        "impact": (
            "Cloud credential exposure, internal network access, lateral movement. "
            "Combined with authorization bypass: full application and infrastructure breach."
        ),
    },
    {
        "name": "Mass IDOR Enumeration → PII Exfiltration",
        "slots": [["idor"], ["idor"]],
        "likelihood": "High",
        "severity": "High",
        "roles": ["entry_point", "impact"],
        "narrative": (
            "Multiple IDOR endpoints allow systematic enumeration of all user accounts. "
            "An attacker iterates user IDs across each vulnerable endpoint to extract "
            "a complete picture of every user's personal data."
        ),
        "impact": (
            "Mass PII exfiltration across all users. GDPR breach, regulatory fines, "
            "reputational damage. Data can be used for phishing or sold on dark markets."
        ),
    },
    {
        "name": "Injection → Auth Bypass → Persistence",
        "slots": [["injection"], ["auth_bypass"]],
        "likelihood": "Medium",
        "severity": "Critical",
        "roles": ["entry_point", "impact"],
        "narrative": (
            "An injection vulnerability (SQL, command, or stored XSS) is exploited first "
            "to bypass authentication or extract credentials, then to establish persistent "
            "access (backdoor account, stored XSS payload, cron-based shell)."
        ),
        "impact": (
            "Persistent attacker access surviving password resets. Potential for stored XSS "
            "affecting all users, complete database compromise, or remote code execution."
        ),
    },
    {
        "name": "Rate Limit Bypass → Credential Brute Force",
        "slots": [["rate_limit", "auth_bypass"], ["auth_bypass", "rate_limit"]],
        "likelihood": "High",
        "severity": "High",
        "roles": ["entry_point", "impact"],
        "narrative": (
            "The lack of rate limiting on authentication endpoints allows unlimited "
            "brute-force attempts. Combined with known usernames from an IDOR or "
            "info-disclosure finding, this enables targeted password attacks."
        ),
        "impact": (
            "Automated credential brute force against any account. "
            "Weak or commonly used passwords will be compromised."
        ),
    },
]


# ---------------------------------------------------------------------------
# Builder class
# ---------------------------------------------------------------------------

class AttackChainBuilder:
    """Link findings into multi-step attack chains."""

    def build(self, findings: List[Finding]) -> List[AttackChain]:
        if not findings:
            return []

        by_ind: Dict[str, List[Finding]] = defaultdict(list)
        for f in findings:
            by_ind[f.indicator].append(f)

        chains: List[AttackChain] = []
        for pattern in CHAIN_PATTERNS:
            chain = self._apply(pattern, findings, by_ind)
            if chain:
                chains.append(chain)

        # Deduplicate by frozenset of finding IDs
        seen = set()
        unique = []
        for c in chains:
            key = frozenset(s.finding.finding_id for s in c.steps)
            if key not in seen:
                seen.add(key)
                unique.append(c)

        unique.sort(key=lambda c: c.score, reverse=True)
        return unique

    def generate_report(self, chains: List[AttackChain]) -> str:
        lines = [
            "# Attack Chain Analysis",
            "",
            "*Generated by Burp MCP Security Analysis Toolkit*",
            "",
        ]

        if not chains:
            lines += [
                "No multi-step attack chains identified.",
                "",
                "Run all indicators first (`analyze all`) before generating chains.",
                "",
            ]
            return "\n".join(lines)

        icons = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}
        lines += [
            f"**{len(chains)} attack chain(s) identified.**",
            "",
            "| Chain | Severity | Steps | Likelihood |",
            "|-------|----------|-------|------------|",
        ]
        for c in chains:
            icon = icons.get(c.overall_severity, "⚪")
            lines.append(f"| {c.name} | {icon} {c.overall_severity} | "
                         f"{len(c.steps)} | {c.likelihood} |")

        lines += ["", "---", ""]
        for c in chains:
            lines.append(c.to_markdown())

        # Remediation priority: fix the entry-point findings first
        lines += ["## Remediation Priority (Fix entry-point findings to break chains)", ""]
        seen_ids = set()
        for c in chains:
            if c.steps:
                ep = c.steps[0].finding
                if ep.finding_id not in seen_ids:
                    seen_ids.add(ep.finding_id)
                    lines.append(f"- **{ep.finding_id}** ({ep.severity.value}): "
                                 f"{ep.title}")

        lines.append("")
        return "\n".join(lines)

    # ------------------------------------------------------------------
    def _apply(self, pattern: Dict, findings: List[Finding],
               by_ind: Dict[str, List[Finding]]) -> Optional[AttackChain]:
        slots = pattern["slots"]
        selected: List[Finding] = []

        for slot in slots:
            # Pick the first finding matching any indicator in this slot
            candidate = None
            for ind in slot:
                available = [f for f in by_ind.get(ind, [])
                             if f not in selected]
                if available:
                    candidate = available[0]
                    break
            if candidate is None:
                return None
            selected.append(candidate)

        roles = pattern.get("roles", ["entry_point"] * len(selected))
        steps = []
        for i, (f, role) in enumerate(zip(selected, roles)):
            steps.append(AttackStep(number=i + 1, finding=f, role=role,
                                    description=f.description[:200]))

        # Compute actual severity: escalate chains by one level if <Critical
        sev_scores = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
        score_to_sev = {4: "Critical", 3: "High", 2: "Medium", 1: "Low"}
        pattern_sev = pattern["severity"]
        if pattern_sev == "Critical":
            final_sev = "Critical"
        else:
            max_s = max(sev_scores.get(f.severity.value, 1) for f in selected)
            final_sev = score_to_sev.get(min(max_s + 1, 4), pattern_sev)

        return AttackChain(
            name=pattern["name"],
            narrative=pattern["narrative"],
            steps=steps,
            overall_severity=final_sev,
            impact=pattern["impact"],
            likelihood=pattern["likelihood"],
        )
