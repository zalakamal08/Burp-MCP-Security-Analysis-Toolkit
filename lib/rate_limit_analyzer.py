#!/usr/bin/env python3
"""
Rate Limit Analyzer - Detect missing rate limiting on sensitive endpoints.

DESIGN: This module NEVER hardcodes API paths. It identifies rate-limit-critical
endpoints in three ways, in order of priority:

  1. PRIMARY  - Consume endpoint categories from EndpointFilter triage output.
                Any endpoint classified as "auth", "admin", "payment", or a
                user-defined sensitive category is flagged.

  2. SECONDARY - Custom path patterns supplied via scope.yaml → rate_limit.patterns
                 (the analyst knows the target's actual paths).

  3. FALLBACK  - Generic HTTP behaviour analysis: any endpoint in Burp history
                 that received 10+ requests and returned nothing but 200/400 (no 429,
                 no rate-limit headers) from a sensitive category is flagged even if
                 no category data is available.

Usage:

    # PREFERRED: feed triage output so no path guessing is needed
    from lib.endpoint_filter import EndpointFilter
    from lib.rate_limit_analyzer import RateLimitAnalyzer

    ef = EndpointFilter(scope_config)
    ef.add_entry(...)
    endpoints = ef.prioritize()

    rla = RateLimitAnalyzer.from_scope(scope_config)
    results = rla.analyze_from_endpoints(endpoints, burp_entries)
    report  = rla.generate_report(results)

    # FALLBACK: no triage data
    results = rla.analyze(burp_entries)
"""

import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any, Tuple, TYPE_CHECKING
from collections import defaultdict
from urllib.parse import urlparse

try:
    from finding_formatter import Finding, Evidence, Severity
except ImportError:
    from lib.finding_formatter import Finding, Evidence, Severity

if TYPE_CHECKING:
    from endpoint_filter import Endpoint
    from scope_validator import ScopeConfig


# ---------------------------------------------------------------------------
# Standard rate-limit response headers (RFC 6585 + de-facto)
# ---------------------------------------------------------------------------

RATE_LIMIT_HEADERS = {
    "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset",
    "ratelimit-limit", "ratelimit-remaining", "ratelimit-reset",
    "retry-after", "x-retry-after",
}

# Endpoint categories (from EndpointFilter) that are always rate-limit critical
DEFAULT_SENSITIVE_CATEGORIES = {"auth", "admin", "payment"}

# Category → default risk level
CATEGORY_RISK = {
    "auth":    "High",
    "admin":   "High",
    "payment": "Critical",
    "data":    "Medium",
    "upload":  "Medium",
}


# ---------------------------------------------------------------------------
# Data class
# ---------------------------------------------------------------------------

@dataclass
class RateLimitFinding:
    endpoint: str
    method: str
    endpoint_type: str    # human label from category or custom pattern
    risk: str
    request_count: int
    has_rate_limit_headers: bool
    has_429_response: bool
    request_ids: List[str]
    evidence_description: str
    detection_method: str  # "triage_category" | "scope_pattern" | "generic_fallback"

    def to_finding(self) -> Finding:
        if self.has_rate_limit_headers and self.has_429_response:
            sev   = Severity.INFO
            title = f"Rate Limiting Present: {self.method} {self.endpoint}"
            desc  = "Rate limiting headers and 429 responses observed. Controls appear active."
        elif self.has_429_response and not self.has_rate_limit_headers:
            sev   = Severity.LOW
            title = f"Rate Limiting Without Headers: {self.method} {self.endpoint}"
            desc  = ("429 response observed but no standard rate-limit headers returned. "
                     "Rate limiting exists but is not transparently communicated to clients.")
        else:
            sev_map = {"Critical": Severity.CRITICAL, "High": Severity.HIGH,
                       "Medium": Severity.MEDIUM, "Low": Severity.LOW}
            sev   = sev_map.get(self.risk, Severity.MEDIUM)
            title = f"Missing Rate Limiting: {self.endpoint_type} ({self.method} {self.endpoint})"
            desc  = (
                f"The {self.endpoint_type.lower()} endpoint `{self.method} {self.endpoint}` "
                f"received {self.request_count} request(s) in Burp history with no observed "
                f"rate limit enforcement (no X-RateLimit-* headers, no 429 responses). "
                f"This endpoint is a prime brute-force or enumeration target. "
                f"*(Detected via: {self.detection_method})*"
            )

        evidence = [Evidence(
            type="request",
            description=self.evidence_description,
            content=(
                f"Endpoint: {self.method} {self.endpoint}\n"
                f"Requests observed: {self.request_count}\n"
                f"Rate-limit headers present: {'Yes' if self.has_rate_limit_headers else 'No'}\n"
                f"429 responses observed: {'Yes' if self.has_429_response else 'No'}\n"
                f"Detection method: {self.detection_method}\n"
                f"Burp IDs: {', '.join(self.request_ids[:10])}"
            ),
            burp_request_id=self.request_ids[0] if self.request_ids else "",
        )]

        return Finding(
            title=title,
            indicator="rate_limit",
            severity=sev,
            endpoint=self.endpoint,
            method=self.method,
            description=desc,
            evidence=evidence,
            impact=(
                f"Unlimited automated requests to the {self.endpoint_type.lower()} endpoint. "
                "Enables credential brute-force, OTP enumeration, or account lockout DoS."
            ),
            remediation=(
                "Implement rate limiting (e.g., 5 attempts per minute per IP/account). "
                "Return 429 Too Many Requests with Retry-After header. "
                "Add exponential back-off and account lockout after N failures. "
                "Consider CAPTCHA for login/registration endpoints."
            ),
            confidence="High" if self.request_count >= 5 else "Medium",
        )


# ---------------------------------------------------------------------------
# Main class
# ---------------------------------------------------------------------------

class RateLimitAnalyzer:
    """
    Detect missing rate limiting on sensitive endpoints.

    IMPORTANT: Call from_scope() or supply sensitive_categories explicitly.
    Never rely on path-regex guessing in production — use triage output.
    """

    def __init__(
        self,
        repeat_threshold: int = 5,
        sensitive_categories: Optional[set] = None,
        custom_patterns: Optional[List[Tuple[str, str, str]]] = None,
    ):
        """
        Args:
            repeat_threshold:     Minimum requests to the same endpoint to flag it.
            sensitive_categories: Set of EndpointFilter category names to treat as
                                  rate-limit critical (default: auth, admin, payment).
            custom_patterns:      List of (regex, label, risk) tuples from scope.yaml.
                                  These supplement category-based detection.
        """
        self.repeat_threshold     = repeat_threshold
        self.sensitive_categories = sensitive_categories or DEFAULT_SENSITIVE_CATEGORIES
        self.custom_patterns      = custom_patterns or []

    @classmethod
    def from_scope(cls, scope_config: "ScopeConfig",
                   repeat_threshold: int = 5) -> "RateLimitAnalyzer":
        """
        Create from a parsed scope.yaml config.

        Reads scope_config.raw["rate_limit"] for:
          - sensitive_categories: override which categories to flag
          - patterns: list of {pattern, label, risk} for target-specific paths
        """
        raw_rl    = (scope_config.raw or {}).get("rate_limit", {})
        cats_raw  = raw_rl.get("sensitive_categories", None)
        cats      = set(cats_raw) if cats_raw else DEFAULT_SENSITIVE_CATEGORIES

        patterns_raw = raw_rl.get("patterns", [])
        patterns: List[Tuple[str, str, str]] = []
        for p in patterns_raw:
            regex = p.get("pattern", "")
            label = p.get("label", "Custom Endpoint")
            risk  = p.get("risk", "High")
            if regex:
                patterns.append((regex, label, risk))

        return cls(
            repeat_threshold=repeat_threshold,
            sensitive_categories=cats,
            custom_patterns=patterns,
        )

    # ------------------------------------------------------------------
    # PRIMARY: consume triage output
    # ------------------------------------------------------------------

    def analyze_from_endpoints(
        self,
        endpoints: List[Any],   # List[Endpoint] from EndpointFilter
        burp_entries: List[Dict[str, Any]],
    ) -> List[RateLimitFinding]:
        """
        PRIMARY analysis path.

        Uses pre-classified Endpoint objects from the triage phase.
        No path regex guessing — the category label is the truth.

        Args:
            endpoints:    Output of EndpointFilter.prioritize() after triage.
            burp_entries: Raw Burp proxy history entries for header/status lookups.
        """
        # Build a lookup: normalized key → Endpoint
        ep_by_key: Dict[str, Any] = {}
        for ep in endpoints:
            key = f"{ep.method}:{ep.host}:{ep.path}"
            ep_by_key[key] = ep

        # Group burp entries by the same key
        entry_groups: Dict[str, List[Dict]] = defaultdict(list)
        for e in burp_entries:
            k = self._entry_key(e)
            if k and k in ep_by_key:
                entry_groups[k].append(e)

        results: List[RateLimitFinding] = []

        for ep in endpoints:
            key = f"{ep.method}:{ep.host}:{ep.path}"

            # Determine if this endpoint is rate-limit critical
            if ep.category not in self.sensitive_categories:
                # Also check custom scope patterns as supplement
                label, risk = self._match_custom_pattern(ep.path)
                if not label:
                    continue
                detection = "scope_pattern"
            else:
                label     = ep.category.title()
                risk      = CATEGORY_RISK.get(ep.category, "High")
                detection = "triage_category"

            group = entry_groups.get(key, [])
            if not group:
                # Endpoint was triaged but not in Burp history seen — still flag
                results.append(RateLimitFinding(
                    endpoint=ep.path, method=ep.method,
                    endpoint_type=label, risk=risk,
                    request_count=0,
                    has_rate_limit_headers=False,
                    has_429_response=False,
                    request_ids=ep.request_ids[:20],
                    evidence_description=(
                        f"Endpoint classified as '{ep.category}' during triage. "
                        "Rate limiting not observable from Burp history (no repeated requests captured). "
                        "Manual verification recommended."
                    ),
                    detection_method=detection,
                ))
                continue

            rl, t429, req_ids = self._check_entries(group)
            if rl and t429 and len(group) < self.repeat_threshold:
                continue  # well-protected, not enough traffic to flag

            desc = (
                f"Observed {len(group)} request(s) to this {label.lower()} endpoint "
                f"(category: {ep.category}). "
                + ("Rate-limit headers present. " if rl else "No rate-limit headers. ")
                + ("429 response observed." if t429 else "No 429 response observed.")
            )
            results.append(RateLimitFinding(
                endpoint=ep.path, method=ep.method,
                endpoint_type=label, risk=risk,
                request_count=len(group),
                has_rate_limit_headers=rl,
                has_429_response=t429,
                request_ids=req_ids,
                evidence_description=desc,
                detection_method=detection,
            ))

        results.sort(key=lambda r: {"Critical": 0, "High": 1, "Medium": 2}.get(r.risk, 3))
        return results

    # ------------------------------------------------------------------
    # FALLBACK: no triage data — use custom patterns + generic heuristics
    # ------------------------------------------------------------------

    def analyze(self, entries: List[Dict[str, Any]]) -> List[RateLimitFinding]:
        """
        FALLBACK analysis path when triage output is not available.

        Uses only scope-defined custom patterns (no hardcoded paths).
        If no custom patterns are defined, applies a generic heuristic:
        any endpoint with 10+ requests and no 429/rate-limit headers is flagged.

        When possible, always prefer analyze_from_endpoints() instead.
        """
        groups: Dict[str, List[Dict]] = defaultdict(list)
        for e in entries:
            k = self._entry_key(e)
            if k:
                groups[k].append(e)

        results: List[RateLimitFinding] = []
        seen: set = set()

        for key, group in groups.items():
            if key in seen:
                continue
            seen.add(key)
            method, host, path = key.split(":", 2)

            # Try custom scope patterns first
            label, risk = self._match_custom_pattern(path)
            detection   = "scope_pattern"

            # Generic fallback: flag any endpoint with many requests and no RL controls
            if not label:
                if self.custom_patterns:
                    continue  # patterns defined but this one didn't match — skip
                if len(group) < self.repeat_threshold:
                    continue  # not enough traffic to be interesting
                label     = "Unknown (generic fallback)"
                risk      = "Medium"
                detection = "generic_fallback"

            rl, t429, req_ids = self._check_entries(group)
            if rl and t429 and len(group) < self.repeat_threshold:
                continue

            desc = (
                f"Observed {len(group)} request(s). "
                + ("Rate-limit headers present. " if rl else "No rate-limit headers. ")
                + ("429 response observed." if t429 else "No 429 response observed.")
                + (f" ⚠️ Using {detection} — run `triage` first for better accuracy." if detection == "generic_fallback" else "")
            )
            results.append(RateLimitFinding(
                endpoint=path, method=method,
                endpoint_type=label, risk=risk,
                request_count=len(group),
                has_rate_limit_headers=rl,
                has_429_response=t429,
                request_ids=req_ids,
                evidence_description=desc,
                detection_method=detection,
            ))

        results.sort(key=lambda r: {"Critical": 0, "High": 1, "Medium": 2}.get(r.risk, 3))
        return results

    def get_findings(self, entries: List[Dict[str, Any]]) -> List[Finding]:
        return [r.to_finding() for r in self.analyze(entries)]

    def generate_report(self, results: List[RateLimitFinding]) -> str:
        lines = [
            "# Rate Limiting Analysis",
            "",
            f"**Endpoints analyzed:** {len(results)}",
            "",
        ]

        unprotected = [r for r in results
                       if not (r.has_rate_limit_headers and r.has_429_response)]
        if not unprotected:
            lines.append("All observed sensitive endpoints appear to have rate limiting controls.")
            return "\n".join(lines)

        generic_fallbacks = [r for r in unprotected if r.detection_method == "generic_fallback"]
        if generic_fallbacks:
            lines += [
                "> ⚠️ **Note:** Some endpoints were flagged using the generic fallback (no triage data). "
                "Run `triage` first and call `analyze_from_endpoints()` for accurate results.",
                "",
            ]

        lines += [
            f"**Endpoints without adequate rate limiting:** {len(unprotected)}",
            "",
            "| Endpoint | Type | Risk | Requests | RL Headers | 429 | Detection |",
            "|----------|------|------|----------|------------|-----|-----------|",
        ]

        for r in unprotected:
            rl  = "✅" if r.has_rate_limit_headers else "❌"
            t4  = "✅" if r.has_429_response else "❌"
            lines.append(
                f"| `{r.method} {r.endpoint}` | {r.endpoint_type} | {r.risk} | "
                f"{r.request_count} | {rl} | {t4} | {r.detection_method} |"
            )

        lines += ["", "## Findings", ""]
        for r in unprotected:
            f = r.to_finding()
            lines += [f"### {f.title}", "", f.description, "", "---", ""]

        return "\n".join(lines)

    # ------------------------------------------------------------------
    def _entry_key(self, entry: Dict) -> Optional[str]:
        path = entry.get("path", "") or urlparse(entry.get("url", "")).path
        host = entry.get("host", "") or urlparse(entry.get("url", "")).netloc
        if not path:
            return None
        return f"{entry.get('method','GET').upper()}:{host}:{self._norm(path)}"

    def _norm(self, path: str) -> str:
        path = path.split("?")[0]
        path = re.sub(
            r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
            '{uuid}', path, flags=re.IGNORECASE)
        path = re.sub(r'/(\d+)(/|$)', r'/{id}\2', path)
        return path

    def _check_entries(self, group: List[Dict]) -> Tuple[bool, bool, List[str]]:
        """Return (has_rl_headers, has_429, request_ids)."""
        statuses = [e.get("status", 0) for e in group]
        resp_hdrs: List[str] = []
        for e in group:
            rh = e.get("response_headers") or {}
            resp_hdrs.extend(k.lower() for k in rh.keys())
        has_rl  = bool(RATE_LIMIT_HEADERS & set(resp_hdrs))
        has_429 = 429 in statuses
        ids     = [e.get("id", "") for e in group if e.get("id")]
        return has_rl, has_429, ids[:20]

    def _match_custom_pattern(self, path: str) -> Tuple[Optional[str], str]:
        """Match against scope-supplied custom patterns only."""
        pl = path.lower()
        for pattern, label, risk in self.custom_patterns:
            try:
                if re.search(pattern, pl):
                    return label, risk
            except re.error:
                pass
        return None, "Low"
