#!/usr/bin/env python3
"""
Parameter Intelligence - Build an API field vocabulary and detect mass assignment.

Scans all captured Burp traffic to:
  1. Build a complete field vocabulary from request/response bodies
  2. Cross-reference: fields seen ONLY in responses are mass assignment candidates
  3. Flag sensitive field names (role, is_admin, price, plan, etc.)
  4. Generate suggested injection payloads for Burp Repeater

Usage:
    from lib.parameter_intelligence import ParameterIntelligence

    pi = ParameterIntelligence()
    pi.analyze(burp_entries)
    report = pi.generate_report()
    param_map = pi.get_parameter_map()   # for output/parameter_map.json
"""

import re
import json
from dataclasses import dataclass, field
from typing import List, Dict, Set, Optional, Any
from collections import defaultdict
from urllib.parse import urlparse, parse_qs


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class MassAssignmentCandidate:
    field_name: str
    risk: str               # Critical | High | Medium
    sensitivity: str
    endpoints: List[str]    # endpoints where field appears in responses
    suggested_payload: str

    def to_markdown(self) -> str:
        ep_list = ", ".join(f"`{e}`" for e in self.endpoints[:5])
        return (
            f"### `{self.field_name}` [{self.risk}]\n\n"
            f"- **Endpoints (in response):** {ep_list}\n\n"
            f"**Suggested injection:**\n```\n{self.suggested_payload}\n```\n"
        )


# ---------------------------------------------------------------------------
# Main class
# ---------------------------------------------------------------------------

class ParameterIntelligence:
    """Vocabulary-based mass assignment and parameter analysis."""

    SENSITIVE = {
        "critical": [
            r"admin", r"is_admin", r"superuser", r"role", r"roles",
            r"permission", r"privilege", r"verified", r"subscription",
            r"plan", r"tier",
        ],
        "high": [
            r"user_id", r"account_id", r"owner_id", r"price", r"amount",
            r"discount", r"balance", r"quota", r"limit", r"status",
            r"active", r"enabled", r"locked", r"banned", r"token",
        ],
        "medium": [
            r"email", r"phone", r"name", r"username", r"created_at",
            r"expires_at", r"count", r"score",
        ],
    }

    TEST_VALUES = {
        "is_admin": "true", "admin": "true", "role": '"admin"',
        "roles": '["admin"]', "permission": '"write"', "verified": "true",
        "subscription": '"enterprise"', "plan": '"premium"',
        "price": "0.01", "amount": "0.01", "discount": "100",
        "balance": "99999", "enabled": "true", "active": "true",
    }

    def __init__(self):
        # field_name -> set of normalized endpoints
        self._req_fields: Dict[str, Set[str]] = defaultdict(set)
        self._res_fields: Dict[str, Set[str]] = defaultdict(set)
        self._entries_analyzed = 0

    # ------------------------------------------------------------------
    def analyze(self, entries: List[Dict[str, Any]]):
        for entry in entries:
            self._process(entry)
            self._entries_analyzed += 1

    def get_mass_assignment_candidates(self) -> List[MassAssignmentCandidate]:
        """Fields in responses but never in requests = mass assignment candidates."""
        only_in_response = set(self._res_fields.keys()) - set(self._req_fields.keys())
        candidates = []

        for fname in only_in_response:
            sens = self._sensitivity(fname)
            if sens == "low":
                continue
            risk = {"critical": "Critical", "high": "High", "medium": "Medium"}[sens]
            endpoints = sorted(self._res_fields[fname])[:10]
            payload = self._payload(fname, endpoints)
            candidates.append(MassAssignmentCandidate(
                field_name=fname, risk=risk, sensitivity=sens,
                endpoints=endpoints, suggested_payload=payload,
            ))

        candidates.sort(key=lambda c: {"Critical": 0, "High": 1, "Medium": 2}.get(c.risk, 3))
        return candidates

    def get_parameter_map(self) -> Dict[str, Any]:
        candidates = self.get_mass_assignment_candidates()
        return {
            "summary": {
                "entries_analyzed": self._entries_analyzed,
                "unique_request_params": len(self._req_fields),
                "unique_response_fields": len(self._res_fields),
                "mass_assignment_candidates": len(candidates),
            },
            "mass_assignment_candidates": [
                {"field": c.field_name, "risk": c.risk, "endpoints": c.endpoints}
                for c in candidates
            ],
            "high_value_request_params": [
                n for n in self._req_fields
                if self._sensitivity(n) in ("critical", "high")
            ],
        }

    def generate_report(self) -> str:
        candidates = self.get_mass_assignment_candidates()
        lines = [
            "# Parameter Intelligence Report",
            "",
            f"**Entries analyzed:** {self._entries_analyzed}  ",
            f"**Unique request params:** {len(self._req_fields)}  ",
            f"**Unique response fields:** {len(self._res_fields)}  ",
            f"**Mass assignment candidates:** {len(candidates)}",
            "",
        ]

        if not candidates:
            lines.append("No mass assignment candidates identified.")
            return "\n".join(lines)

        lines += ["## Mass Assignment Candidates", "",
                  "Fields found in API responses but never sent in requests.",
                  "Try injecting them into request bodies to test server acceptance.", ""]

        by_risk: Dict[str, List[MassAssignmentCandidate]] = defaultdict(list)
        for c in candidates:
            by_risk[c.risk].append(c)

        for risk in ("Critical", "High", "Medium"):
            if risk not in by_risk:
                continue
            lines.append(f"## {risk} Risk Fields")
            lines.append("")
            for c in by_risk[risk]:
                lines.append(c.to_markdown())

        # High-value request params
        hv = [(n, sorted(self._req_fields[n])[:3])
              for n in self._req_fields if self._sensitivity(n) in ("critical", "high")]
        if hv:
            lines += ["## High-Value Request Parameters", "",
                      "These are worth fuzzing in Burp Intruder:", ""]
            for name, eps in hv[:20]:
                lines.append(f"- **`{name}`** — `{', '.join(eps)}`")

        return "\n".join(lines)

    # ------------------------------------------------------------------
    def _process(self, entry: Dict[str, Any]):
        path = entry.get("path", "") or urlparse(entry.get("url", "")).path
        host = entry.get("host", "") or urlparse(entry.get("url", "")).netloc
        if not path:
            return
        ep = self._norm_ep(entry.get("method", "GET").upper(), host, path)
        ct = entry.get("content_type", "")

        # Request query params
        url = entry.get("url", "")
        if url:
            for k in parse_qs(urlparse(url).query):
                self._req_fields[k].add(ep)

        # Request body
        req_body = entry.get("request_body", "")
        if req_body:
            for k in self._extract_keys(req_body, ct):
                self._req_fields[k].add(ep)

        # Response body
        res = entry.get("response_body") or entry.get("response") or ""
        if "\r\n\r\n" in res:
            res = res.split("\r\n\r\n", 1)[1]
        res_ct = entry.get("response_content_type", ct)
        if res and "json" in res_ct.lower():
            try:
                for k in self._json_keys(json.loads(res[:10000])):
                    self._res_fields[k].add(ep)
            except (json.JSONDecodeError, ValueError):
                pass

    def _extract_keys(self, body: str, ct: str) -> Set[str]:
        if "json" in ct.lower():
            try:
                return self._json_keys(json.loads(body))
            except (json.JSONDecodeError, ValueError):
                return set()
        if "form" in ct.lower():
            return {p.split("=")[0] for p in body.split("&") if "=" in p}
        return set()

    def _json_keys(self, data: Any, depth: int = 0) -> Set[str]:
        keys: Set[str] = set()
        if depth > 4:
            return keys
        if isinstance(data, dict):
            for k, v in data.items():
                keys.add(k)
                if isinstance(v, (dict, list)):
                    keys.update(self._json_keys(v, depth + 1))
        elif isinstance(data, list) and data and isinstance(data[0], dict):
            keys.update(self._json_keys(data[0], depth + 1))
        return keys

    def _sensitivity(self, name: str) -> str:
        nl = name.lower()
        for level, patterns in self.SENSITIVE.items():
            if any(re.search(p, nl) for p in patterns):
                return level
        return "low"

    def _payload(self, fname: str, endpoints: List[str]) -> str:
        ep = endpoints[0] if endpoints else "/api/resource"
        val = self.TEST_VALUES.get(fname.lower(), '"test_injection"')
        return (f"POST {ep}\nContent-Type: application/json\n\n"
                f'{{\n  "[...normal fields...]": "...",\n'
                f'  "{fname}": {val}\n}}')

    def _norm_ep(self, method: str, host: str, path: str) -> str:
        path = path.split("?")[0]
        path = re.sub(
            r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
            '{uuid}', path, flags=re.IGNORECASE)
        path = re.sub(r'/(\d+)(/|$)', r'/{id}\2', path)
        return f"{method} {host}{path}"
