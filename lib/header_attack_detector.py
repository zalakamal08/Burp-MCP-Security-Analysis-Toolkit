#!/usr/bin/env python3
"""
Header Attack Detector - Detect IP-based controls and suggest bypass headers.

Analyzes Burp response headers to detect:
  1. CDN / reverse-proxy signals (CF-Ray, X-Cache, Via) — these hide real IPs
  2. IP-allowlist controls (403 responses with CDN headers = possible bypass)
  3. Endpoints served via CDN that might trust X-Forwarded-For blindly
  4. Paths returning 403/401 that respond differently to header injection

Generates a list of suggested bypass headers for each flagged endpoint.

Usage:
    from lib.header_attack_detector import HeaderAttackDetector

    had = HeaderAttackDetector()
    findings = had.analyze(burp_entries)
    report = had.generate_report(findings)
"""

import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any, Set
from collections import defaultdict
from urllib.parse import urlparse

try:
    from finding_formatter import Finding, Evidence, Severity
except ImportError:
    from lib.finding_formatter import Finding, Evidence, Severity


# ---------------------------------------------------------------------------
# Header intelligence tables
# ---------------------------------------------------------------------------

CDN_HEADER_SIGNALS = {
    # Header name → CDN/proxy it indicates
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "x-amz-cf-id": "Amazon CloudFront",
    "x-amz-request-id": "AWS",
    "x-cache": "CDN Cache (generic)",
    "x-served-by": "Fastly",
    "x-timer": "Fastly",
    "via": "Reverse Proxy / CDN",
    "x-varnish": "Varnish Cache",
    "x-akamai-transformed": "Akamai",
    "x-cdn": "CDN (generic)",
    "x-edge-location": "CDN Edge",
    "x-azure-ref": "Azure CDN",
    "server: cloudflare": "Cloudflare",
}

# Security-relevant response headers and what their absence/presence means
SECURITY_HEADER_CHECKS = {
    "x-frame-options": "Clickjacking protection",
    "x-content-type-options": "MIME sniffing protection",
    "content-security-policy": "XSS / injection protection",
    "strict-transport-security": "HSTS",
    "permissions-policy": "Feature policy",
}

# Headers that suggest direct-IP or internal routing
IP_BYPASS_HEADERS = [
    ("X-Forwarded-For", "127.0.0.1"),
    ("X-Forwarded-For", "::1"),
    ("X-Real-IP", "127.0.0.1"),
    ("X-Remote-IP", "127.0.0.1"),
    ("X-Remote-Addr", "127.0.0.1"),
    ("X-Originating-IP", "127.0.0.1"),
    ("X-Client-IP", "127.0.0.1"),
    ("True-Client-IP", "127.0.0.1"),
    ("Forwarded", "for=127.0.0.1"),
    ("CF-Connecting-IP", "127.0.0.1"),
]

# Headers that can bypass path-based authorization
PATH_BYPASS_HEADERS = [
    ("X-Original-URL", "{forbidden_path}"),
    ("X-Rewrite-URL", "{forbidden_path}"),
    ("X-Override-URL", "{forbidden_path}"),
    ("X-HTTP-Method-Override", "GET"),
    ("X-Method-Override", "GET"),
    ("_method", "GET"),
]


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class HeaderFinding:
    endpoint: str
    method: str
    finding_type: str          # ip_bypass | path_bypass | cdn_detected | missing_security
    cdn_detected: Optional[str]
    status: int
    suggested_bypasses: List[Dict[str, str]]   # list of {header: value}
    request_id: str
    risk: str

    def to_finding(self) -> Finding:
        sev_map = {"Critical": Severity.CRITICAL, "High": Severity.HIGH,
                   "Medium": Severity.MEDIUM, "Low": Severity.LOW,
                   "Info": Severity.INFO}

        bypass_block = "\n".join(
            f"  {h}: {v}" for item in self.suggested_bypasses
            for h, v in item.items()
        )

        evidence = [Evidence(
            type="request",
            description=(f"Endpoint returns HTTP {self.status}. "
                         f"{'CDN: ' + self.cdn_detected if self.cdn_detected else ''} "
                         "Suggested bypass headers to test:"),
            content=f"GET {self.endpoint} HTTP/1.1\n{bypass_block}",
            burp_request_id=self.request_id,
        )]

        if self.finding_type == "ip_bypass":
            title = f"Potential IP Restriction Bypass: {self.method} {self.endpoint}"
            desc = (
                f"The endpoint `{self.method} {self.endpoint}` returned HTTP {self.status}, "
                f"suggesting IP-based access control. "
                f"{'The response also contained CDN headers (' + self.cdn_detected + '), ' if self.cdn_detected else ''}"
                "which may accept spoofed IP headers originating from 127.0.0.1 (localhost). "
                "Test whether X-Forwarded-For or similar headers bypass this restriction."
            )
        elif self.finding_type == "path_bypass":
            title = f"Potential Path Bypass via Header Rewrite: {self.method} {self.endpoint}"
            desc = (
                f"The endpoint `{self.method} {self.endpoint}` returned HTTP {self.status}. "
                "Some reverse proxies/load balancers honour X-Original-URL or X-Rewrite-URL headers "
                "to override the requested path, potentially bypassing path-based access controls."
            )
        else:
            title = f"CDN / Proxy Detected: {self.method} {self.endpoint}"
            desc = (f"Response headers indicate this endpoint is served via {self.cdn_detected}. "
                    "CDN-fronted endpoints may forward attacker-controlled headers to the origin, "
                    "enabling IP spoofing or cache poisoning attacks.")

        return Finding(
            title=title,
            indicator="header_attack",
            severity=sev_map.get(self.risk, Severity.MEDIUM),
            endpoint=self.endpoint,
            method=self.method,
            description=desc,
            evidence=evidence,
            impact="Authentication or authorization bypass via header injection.",
            remediation=(
                "Strip or validate X-Forwarded-For and similar headers at the perimeter. "
                "Do not make access control decisions based on headers that can be forged by clients. "
                "Use X-Real-IP only from trusted upstream proxies. "
                "Disable X-Original-URL / X-Rewrite-URL processing if not required."
            ),
            confidence="Medium",
        )


# ---------------------------------------------------------------------------
# Main class
# ---------------------------------------------------------------------------

class HeaderAttackDetector:
    """Detect IP-based controls and generate header bypass suggestions."""

    def analyze(self, entries: List[Dict[str, Any]]) -> List[HeaderFinding]:
        results: List[HeaderFinding] = []
        seen: Set[str] = set()

        for entry in entries:
            path = entry.get("path", "") or urlparse(entry.get("url", "")).path
            host = entry.get("host", "") or urlparse(entry.get("url", "")).netloc
            method = entry.get("method", "GET").upper()
            status = entry.get("status", 0)
            req_id = entry.get("id", "")

            if not path:
                continue

            norm_key = f"{method}:{host}:{path}"
            if norm_key in seen:
                continue
            seen.add(norm_key)

            resp_headers_raw = entry.get("response_headers") or {}
            resp_headers: Dict[str, str] = {
                k.lower(): str(v) for k, v in resp_headers_raw.items()
            }

            # Also parse headers from raw response if needed
            if not resp_headers:
                raw = entry.get("response", "")
                if raw and "\r\n\r\n" in raw:
                    header_block = raw.split("\r\n\r\n")[0]
                    for line in header_block.split("\r\n")[1:]:
                        if ":" in line:
                            k2, _, v2 = line.partition(":")
                            resp_headers[k2.strip().lower()] = v2.strip()

            # Detect CDN
            cdn = self._detect_cdn(resp_headers)

            # 1. IP bypass candidates: forbidden endpoints behind a CDN
            if status in (401, 403) and cdn:
                bypasses = [dict([h]) for h in IP_BYPASS_HEADERS]
                results.append(HeaderFinding(
                    endpoint=path, method=method, finding_type="ip_bypass",
                    cdn_detected=cdn, status=status,
                    suggested_bypasses=bypasses,
                    request_id=req_id, risk="High",
                ))

            # 2. Path bypass candidates: any 403/401 endpoint
            elif status in (401, 403):
                bypasses = [
                    {h: v.replace("{forbidden_path}", path)}
                    for h, v in PATH_BYPASS_HEADERS
                ]
                results.append(HeaderFinding(
                    endpoint=path, method=method, finding_type="path_bypass",
                    cdn_detected=None, status=status,
                    suggested_bypasses=bypasses,
                    request_id=req_id, risk="Medium",
                ))

            # 3. CDN-fronted 200 endpoints — flag for cache poisoning / header forwarding
            elif cdn and status == 200:
                bypasses = [dict([h]) for h in IP_BYPASS_HEADERS[:4]]
                results.append(HeaderFinding(
                    endpoint=path, method=method, finding_type="cdn_detected",
                    cdn_detected=cdn, status=status,
                    suggested_bypasses=bypasses,
                    request_id=req_id, risk="Low",
                ))

        # Sort: ip_bypass > path_bypass > cdn_detected
        type_order = {"ip_bypass": 0, "path_bypass": 1, "cdn_detected": 2}
        results.sort(key=lambda r: type_order.get(r.finding_type, 3))
        return results

    def get_findings(self, entries: List[Dict[str, Any]]) -> List[Finding]:
        return [r.to_finding() for r in self.analyze(entries)]

    def generate_report(self, results: List[HeaderFinding]) -> str:
        lines = ["# Header Attack Analysis", "",
                 f"**Endpoints flagged:** {len(results)}", ""]

        if not results:
            lines.append("No header attack surfaces identified.")
            return "\n".join(lines)

        bypasses = [r for r in results if r.finding_type in ("ip_bypass", "path_bypass")]
        cdn_only = [r for r in results if r.finding_type == "cdn_detected"]

        lines += [f"**High-priority bypass candidates:** {len(bypasses)}  ",
                  f"**CDN-fronted 200 endpoints:** {len(cdn_only)}", "",
                  "| Endpoint | Status | Type | CDN | Risk |",
                  "|----------|--------|------|-----|------|"]

        for r in results:
            cdn_str = r.cdn_detected or "—"
            lines.append(f"| `{r.method} {r.endpoint}` | {r.status} | "
                         f"{r.finding_type.replace('_', ' ').title()} | {cdn_str} | {r.risk} |")

        lines += ["", "## Detailed Findings", ""]
        for r in bypasses:
            f = r.to_finding()
            lines += [f"### {f.title}", "", f.description, "",
                      "**Headers to test in Burp Repeater:**", "", "```"]
            for item in r.suggested_bypasses[:8]:
                for h, v in item.items():
                    lines.append(f"{h}: {v}")
            lines += ["```", "", "---", ""]

        return "\n".join(lines)

    # ------------------------------------------------------------------
    def _detect_cdn(self, headers: Dict[str, str]) -> Optional[str]:
        for header_key, cdn_name in CDN_HEADER_SIGNALS.items():
            if ":" in header_key:
                # "server: cloudflare" style check
                h, _, v = header_key.partition(": ")
                if headers.get(h, "").lower() == v:
                    return cdn_name
            elif header_key in headers:
                return cdn_name
        return None
