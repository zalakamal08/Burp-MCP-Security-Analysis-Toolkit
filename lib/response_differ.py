#!/usr/bin/env python3
"""
Response Differ - Passive cross-context response comparison to confirm IDOR/BOLA.

Reads Burp proxy history and, for each normalized endpoint that was requested
with two or more distinct Authorization tokens, diffs the response bodies.
Field-level differences in JSON responses directly become Finding evidence.

Usage:
    from lib.response_differ import ResponseDiffer

    differ = ResponseDiffer()
    differ.register_contexts(scope_config.auth_contexts)
    findings = differ.generate_findings(burp_entries)
"""

import re
import json
import difflib
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any, Tuple
from collections import defaultdict
from urllib.parse import urlparse

try:
    from finding_formatter import Finding, Evidence, Severity
except ImportError:
    from lib.finding_formatter import Finding, Evidence, Severity


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class FieldDiff:
    field_path: str
    value_a: Any
    value_b: Any
    sensitivity: str = "low"   # low | medium | high | critical


@dataclass
class DiffResult:
    endpoint: str
    method: str
    host: str
    context_a: str
    context_b: str
    status_a: int = 0
    status_b: int = 0
    body_a: str = ""
    body_b: str = ""
    field_diffs: List[FieldDiff] = field(default_factory=list)
    text_diff: str = ""
    request_id_a: str = ""
    request_id_b: str = ""
    confirmed: bool = False
    confidence: str = "Low"
    severity: str = "Medium"

    @property
    def sensitive_fields(self) -> List[FieldDiff]:
        return [f for f in self.field_diffs if f.sensitivity in ("high", "critical")]

    @property
    def status_mismatch(self) -> bool:
        return (self.status_a != self.status_b and
                200 in (self.status_a, self.status_b))

    def to_finding(self) -> Optional[Finding]:
        if not self.confirmed:
            return None

        evidence = []
        if self.request_id_a:
            evidence.append(Evidence(
                type="request",
                description=f"Request as {self.context_a} (owner)",
                content=f"{self.method} {self.endpoint}",
                burp_request_id=self.request_id_a,
            ))
        if self.request_id_b:
            evidence.append(Evidence(
                type="request",
                description=f"Request as {self.context_b} (cross-user)",
                content=f"{self.method} {self.endpoint}",
                burp_request_id=self.request_id_b,
            ))

        if self.field_diffs:
            rows = ["Field-level diff:\n",
                    f"{'Field':<40} {'Context A':<25} {'Context B':<25} Risk"]
            rows.append("-" * 100)
            for fd in self.field_diffs[:20]:
                a = str(fd.value_a)[:23] if fd.value_a is not None else "N/A"
                b = str(fd.value_b)[:23] if fd.value_b is not None else "N/A"
                rows.append(f"{fd.field_path:<40} {a:<25} {b:<25} {fd.sensitivity.upper()}")
            evidence.append(Evidence(
                type="comparison",
                description="Response diff between auth contexts",
                content="\n".join(rows),
            ))

        if self.status_mismatch:
            desc = (f"Context '{self.context_b}' received HTTP {self.status_b} while "
                    f"context '{self.context_a}' received HTTP {self.status_a} "
                    f"for `{self.method} {self.endpoint}`. Authorization gap confirmed.")
        elif self.sensitive_fields:
            names = [f.field_path for f in self.sensitive_fields[:5]]
            desc = (f"Context '{self.context_b}' received data belonging to "
                    f"'{self.context_a}' at `{self.method} {self.endpoint}`. "
                    f"Sensitive fields leaked: {', '.join(names)}.")
        else:
            desc = (f"{len(self.field_diffs)} field(s) differ between contexts "
                    f"at `{self.method} {self.endpoint}`.")

        sev_map = {"Critical": Severity.CRITICAL, "High": Severity.HIGH,
                   "Medium": Severity.MEDIUM, "Low": Severity.LOW}

        return Finding(
            title=f"Confirmed IDOR: {self.method} {self.endpoint}",
            indicator="idor",
            severity=sev_map.get(self.severity, Severity.HIGH),
            endpoint=self.endpoint,
            method=self.method,
            description=desc,
            evidence=evidence,
            affected_parameter="Resource ID (path)",
            auth_context=f"{self.context_a} vs {self.context_b}",
            impact="Attacker can read another user's data by changing the resource ID.",
            burp_request_ids=[self.request_id_a, self.request_id_b],
            confidence=self.confidence,
        )


# ---------------------------------------------------------------------------
# Main class
# ---------------------------------------------------------------------------

class ResponseDiffer:
    """Passive cross-context response differ."""

    SENSITIVE = {
        "critical": {"ssn", "social_security", "passport", "credit_card",
                     "card_number", "cvv", "pin", "private_key", "bank_account"},
        "high": {"email", "phone", "password", "token", "api_key", "secret_key",
                 "salary", "balance", "medical", "user_id", "account_id"},
        "medium": {"name", "username", "role", "is_admin", "subscription",
                   "plan", "address", "city", "zip"},
    }

    def __init__(self):
        self._token_to_context: Dict[str, str] = {}

    def register_contexts(self, contexts: Dict[str, Dict]):
        """Map token strings → context names from scope.yaml auth.contexts."""
        for name, ctx in contexts.items():
            token = ctx.get("token", "")
            if token:
                self._token_to_context[token] = name

    # ------------------------------------------------------------------
    def analyze(self, entries: List[Dict[str, Any]]) -> List[DiffResult]:
        groups: Dict[str, List[Dict]] = defaultdict(list)
        for e in entries:
            k = self._entry_key(e)
            if k:
                groups[k].append(e)

        results = []
        for group in groups.values():
            if len(group) < 2:
                continue
            by_ctx = self._group_by_context(group)
            if len(by_ctx) < 2:
                continue
            ctxs = list(by_ctx.keys())
            for i in range(len(ctxs)):
                for j in range(i + 1, len(ctxs)):
                    r = self._compare(by_ctx[ctxs[i]][0], ctxs[i],
                                      by_ctx[ctxs[j]][0], ctxs[j])
                    if r:
                        results.append(r)
        return results

    def generate_findings(self, entries: List[Dict[str, Any]]) -> List[Finding]:
        return [r.to_finding() for r in self.analyze(entries)
                if r.to_finding() is not None]

    # ------------------------------------------------------------------
    def _entry_key(self, e: Dict) -> Optional[str]:
        path = e.get("path", "")
        host = e.get("host", "")
        if not path and e.get("url"):
            p = urlparse(e["url"])
            path, host = p.path, host or p.netloc
        if not path:
            return None
        return f"{e.get('method','GET').upper()}:{host}:{self._norm(path)}"

    def _norm(self, path: str) -> str:
        path = path.split("?")[0]
        path = re.sub(
            r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
            '{uuid}', path, flags=re.IGNORECASE)
        path = re.sub(r'/(\d+)(/|$)', r'/{id}\2', path)
        return path

    def _token(self, e: Dict) -> str:
        for k, v in (e.get("headers") or {}).items():
            if k.lower() in ("authorization", "cookie", "x-api-key"):
                return v
        return ""

    def _ctx_name(self, token: str) -> str:
        for registered, name in self._token_to_context.items():
            if registered and registered in token:
                return name
        return f"ctx_{abs(hash(token)) % 9999:04d}"

    def _group_by_context(self, entries: List[Dict]) -> Dict[str, List[Dict]]:
        out: Dict[str, List[Dict]] = defaultdict(list)
        for e in entries:
            out[self._ctx_name(self._token(e))].append(e)
        return dict(out)

    def _body(self, e: Dict) -> str:
        raw = e.get("response_body") or e.get("response") or ""
        if "\r\n\r\n" in raw:
            raw = raw.split("\r\n\r\n", 1)[1]
        return raw[:8000]

    def _compare(self, ea: Dict, ca: str, eb: Dict, cb: str) -> Optional[DiffResult]:
        path = ea.get("path", "") or urlparse(ea.get("url", "")).path
        host = ea.get("host", "") or urlparse(ea.get("url", "")).netloc
        method = ea.get("method", "GET").upper()

        r = DiffResult(
            endpoint=self._norm(path), method=method, host=host,
            context_a=ca, context_b=cb,
            status_a=ea.get("status", 0), status_b=eb.get("status", 0),
            body_a=self._body(ea), body_b=self._body(eb),
            request_id_a=ea.get("id", ""), request_id_b=eb.get("id", ""),
        )

        if r.status_mismatch:
            r.confirmed, r.confidence, r.severity = True, "High", "High"
            return r

        if r.status_a == 200 == r.status_b and r.body_a and r.body_b:
            ct = ea.get("content_type", "")
            if "json" in ct.lower():
                r.field_diffs = self._diff_json(r.body_a, r.body_b)
                if r.sensitive_fields:
                    r.confirmed, r.confidence = True, "High"
                    r.severity = self._severity(r.sensitive_fields)
                elif r.field_diffs:
                    r.confirmed, r.confidence, r.severity = True, "Medium", "Medium"
            else:
                diff = list(difflib.unified_diff(
                    r.body_a.splitlines(), r.body_b.splitlines(), lineterm=""))
                if diff:
                    r.text_diff = "\n".join(diff[:40])
                    r.confirmed, r.confidence, r.severity = True, "Low", "Low"

        return r if r.confirmed else None

    def _diff_json(self, a: str, b: str) -> List[FieldDiff]:
        try:
            da, db = json.loads(a), json.loads(b)
        except (json.JSONDecodeError, ValueError):
            return []
        diffs: List[FieldDiff] = []
        self._rdiff(da, db, "", diffs)
        return diffs

    def _rdiff(self, a: Any, b: Any, path: str, out: List[FieldDiff]):
        if isinstance(a, dict) and isinstance(b, dict):
            for k in set(a) | set(b):
                cp = f"{path}.{k}" if path else k
                va, vb = a.get(k), b.get(k)
                if isinstance(va, (dict, list)) or isinstance(vb, (dict, list)):
                    self._rdiff(va or {}, vb or {}, cp, out)
                elif va != vb:
                    out.append(FieldDiff(cp, va, vb, self._sens(k)))
        elif isinstance(a, list) and isinstance(b, list) and a and b:
            self._rdiff(a[0], b[0], f"{path}[]", out)

    def _sens(self, name: str) -> str:
        nl = name.lower()
        for level, words in self.SENSITIVE.items():
            if any(w in nl for w in words):
                return level
        return "low"

    def _severity(self, fields: List[FieldDiff]) -> str:
        levels = {f.sensitivity for f in fields}
        if "critical" in levels:
            return "Critical"
        if "high" in levels:
            return "High"
        if "medium" in levels:
            return "Medium"
        return "Low"
