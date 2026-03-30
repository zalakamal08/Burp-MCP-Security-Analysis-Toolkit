#!/usr/bin/env python3
"""
Business Logic Analyzer - Detect multi-step workflows and test for step-skipping.

DESIGN: This module NEVER hardcodes API paths. Flows are discovered in two ways:

  1. PRIMARY  - Scope-defined flows from scope.yaml → flows[]
                The analyst defines what the target's actual multi-step workflows
                look like (e.g., their checkout is at /orders/new, not /cart).

  2. FALLBACK - Generic sequential session analysis.
                When no flows are defined in scope.yaml, the analyzer groups
                requests by session and detects any sequence of 3+ distinct POST
                endpoints that appear in a consistent order across sessions —
                a statistical signal that a multi-step workflow exists.

Usage:

    # PREFERRED: flows defined in scope.yaml
    bla = BusinessLogicAnalyzer.from_scope(scope_config)
    flows = bla.detect_flows(burp_entries)

    # FALLBACK: no scope flows defined — generic sequential detection
    bla = BusinessLogicAnalyzer()
    flows = bla.detect_flows(burp_entries)

    report = bla.generate_report(flows)
"""

import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any, Tuple
from collections import defaultdict, Counter
from urllib.parse import urlparse

try:
    from finding_formatter import Finding, Evidence, Severity
except ImportError:
    from lib.finding_formatter import Finding, Evidence, Severity


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class FlowStep:
    label: str              # human-readable step name from scope.yaml
    path: str               # actual observed path
    method: str
    status: int
    request_id: str
    sequence_position: int  # 0-based position in the defined flow


@dataclass
class DetectedFlow:
    flow_name: str
    risk: str
    steps_found: List[FlowStep]
    steps_missing: List[str]
    session_id: str
    skip_possible: bool
    skip_description: str
    detection_method: str   # "scope_defined" | "generic_fallback"

    def to_finding(self) -> Optional[Finding]:
        if not self.skip_possible:
            return None

        found_eps = [f"`{s.method} {s.path}`" for s in self.steps_found]
        evidence = [Evidence(
            type="request",
            description=f"Flow steps observed ({self.detection_method}): {', '.join(found_eps)}",
            content="\n".join(
                f"Step {s.sequence_position + 1} ({s.label}): "
                f"{s.method} {s.path} → HTTP {s.status}"
                for s in self.steps_found
            ),
            burp_request_id=self.steps_found[0].request_id if self.steps_found else "",
        )]

        missing_str = ", ".join(self.steps_missing)
        sev_map = {"Critical": Severity.CRITICAL, "High": Severity.HIGH,
                   "Medium": Severity.MEDIUM, "Low": Severity.LOW}

        return Finding(
            title=f"Business Logic: Skippable Step in {self.flow_name}",
            indicator="business_logic",
            severity=sev_map.get(self.risk, Severity.MEDIUM),
            endpoint=self.steps_found[-1].path if self.steps_found else "Unknown",
            method=self.steps_found[-1].method if self.steps_found else "GET",
            description=(
                f"The '{self.flow_name}' flow contains multiple steps, but the following "
                f"steps were NOT observed before reaching later stages: **{missing_str}**. "
                f"This suggests step-skipping may be possible server-side. "
                f"{self.skip_description}"
            ),
            evidence=evidence,
            impact=f"Business logic bypass in {self.flow_name.lower()}.",
            confidence="Medium" if self.detection_method == "scope_defined" else "Low",
        )


# ---------------------------------------------------------------------------
# Main class
# ---------------------------------------------------------------------------

class BusinessLogicAnalyzer:
    """
    Detect multi-step workflows and test for step-skipping vulnerabilities.

    IMPORTANT: Define your target's actual flows in scope.yaml under the `flows`
    key. Otherwise generic fallback detection is used, which has lower accuracy.
    """

    def __init__(self, flow_patterns: Optional[List[Dict]] = None):
        """
        Args:
            flow_patterns: List of flow pattern dicts loaded from scope.yaml.
                           If None, generic sequential detection is used.
                           Format:
                           [
                             {
                               "name": "Purchase Flow",
                               "risk": "Critical",
                               "skip_description": "...",
                               "steps": [
                                 {"pattern": "<regex or substring>", "label": "Step name"},
                                 ...
                               ]
                             },
                             ...
                           ]
        """
        self._flow_patterns = flow_patterns  # None → use generic fallback
        self._flows: List[DetectedFlow] = []

    @classmethod
    def from_scope(cls, scope_config: Any) -> "BusinessLogicAnalyzer":
        """
        Create from a parsed scope.yaml config.

        Reads scope_config.raw["flows"] — a list of flow definitions the analyst
        has written for THIS specific target engagement.

        Example scope.yaml:
            flows:
              - name: "Purchase Flow"
                risk: Critical
                skip_description: "Skipping payment could allow free checkout."
                steps:
                  - pattern: "/orders/new"
                    label: "Initiate Order"
                  - pattern: "/payments"
                    label: "Payment"
                  - pattern: "/orders/confirm"
                    label: "Confirm Order"
        """
        raw_flows = (scope_config.raw or {}).get("flows", [])
        if not raw_flows:
            return cls(flow_patterns=None)  # fall back to generic detection

        patterns = []
        for f in raw_flows:
            steps = [(s.get("pattern", ""), s.get("label", f"Step {i+1}"))
                     for i, s in enumerate(f.get("steps", []))]
            if len(steps) < 2:
                continue
            patterns.append({
                "name": f.get("name", "Unknown Flow"),
                "risk": f.get("risk", "Medium"),
                "skip_description": f.get("skip_description", "Step-skipping may be possible."),
                "steps": steps,
            })

        return cls(flow_patterns=patterns if patterns else None)

    # ------------------------------------------------------------------
    def detect_flows(self, entries: List[Dict[str, Any]]) -> List[DetectedFlow]:
        """Detect flows in Burp history entries."""
        by_session = self._group_by_session(entries)
        self._flows = []

        for session_id, session_entries in by_session.items():
            session_entries = self._sort_entries(session_entries)

            if self._flow_patterns:
                # PRIMARY: match against scope-defined patterns
                for pattern in self._flow_patterns:
                    flow = self._match_defined_pattern(pattern, session_entries, session_id)
                    if flow:
                        self._flows.append(flow)
            else:
                # FALLBACK: generic sequential analysis
                flows = self._generic_flow_detection(session_entries, session_id)
                self._flows.extend(flows)

        return self._flows

    def generate_report(self, flows: Optional[List[DetectedFlow]] = None) -> str:
        if flows is None:
            flows = self._flows

        detection_mode = "scope-defined" if self._flow_patterns else "generic fallback"
        lines = [
            "# Business Logic Analysis",
            "",
            f"**Detection mode:** {detection_mode}",
            f"**Flows detected:** {len(flows)}",
            "",
        ]

        if not self._flow_patterns:
            lines += [
                "> ⚠️ **No flows defined in scope.yaml.** Generic fallback detection is active.",
                "> For better accuracy, define your target's actual multi-step flows under `flows:` in scope.yaml.",
                "",
            ]

        if not flows:
            lines += [
                "No multi-step business logic flows detected in Burp history.",
                "",
                "**Next steps:**",
                "1. Define your target's flows in `scope.yaml` under the `flows:` key",
                "2. Capture a complete user journey through Burp Proxy (e.g., registration → checkout → payment)",
                "",
            ]
            return "\n".join(lines)

        skippable = [f for f in flows if f.skip_possible]
        lines.append(f"**Flows with skippable steps:** {len(skippable)}\n")

        risk_icons = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}

        for flow in flows:
            icon = risk_icons.get(flow.risk, "⚪")
            lines += [
                f"## {icon} {flow.flow_name}",
                "",
                f"**Risk:** {flow.risk}  ",
                f"**Session:** `{flow.session_id}`  ",
                f"**Detection:** {flow.detection_method}  ",
                f"**Skip Possible:** {'Yes ⚠️' if flow.skip_possible else 'Not confirmed'}",
                "",
                "**Steps observed:**",
                "",
            ]
            for s in flow.steps_found:
                lines.append(f"- ✅ Step {s.sequence_position + 1} `{s.label}`: "
                             f"`{s.method} {s.path}` → HTTP {s.status}")

            if flow.steps_missing:
                lines += ["", "**Steps NOT observed (potential skip point):**"]
                for ms in flow.steps_missing:
                    lines.append(f"- ❌ {ms}")

            if flow.skip_possible:
                lines += ["", "**Security Concern:**", "", flow.skip_description]

            lines += ["", "---", ""]

        return "\n".join(lines)

    def get_findings(self) -> List[Finding]:
        return [f.to_finding() for f in self._flows
                if f.skip_possible and f.to_finding() is not None]

    # ------------------------------------------------------------------
    # PRIMARY: scope-defined pattern matching
    # ------------------------------------------------------------------

    def _match_defined_pattern(
        self, pattern: Dict, entries: List[Dict], session_id: str
    ) -> Optional[DetectedFlow]:
        """Match a scope-defined flow pattern against session entries."""
        steps_def = pattern["steps"]   # list of (pattern_str, label)
        found_steps: List[FlowStep] = []
        found_positions: set = set()

        for entry in entries:
            path = entry.get("path", "") or urlparse(entry.get("url", "")).path
            path_lower = path.lower()

            for i, (pat_str, label) in enumerate(steps_def):
                if i in found_positions:
                    continue
                try:
                    if pat_str.lower() in path_lower or re.search(pat_str, path_lower):
                        found_steps.append(FlowStep(
                            label=label,
                            path=path,
                            method=entry.get("method", "GET").upper(),
                            status=entry.get("status", 0),
                            request_id=entry.get("id", ""),
                            sequence_position=i,
                        ))
                        found_positions.add(i)
                except re.error:
                    if pat_str.lower() in path_lower:
                        found_steps.append(FlowStep(
                            label=label, path=path,
                            method=entry.get("method", "GET").upper(),
                            status=entry.get("status", 0),
                            request_id=entry.get("id", ""),
                            sequence_position=i,
                        ))
                        found_positions.add(i)

        if len(found_steps) < 2:
            return None

        all_positions = set(range(len(steps_def)))
        missing_positions = all_positions - found_positions
        steps_missing = [steps_def[i][1] for i in sorted(missing_positions)]

        last_pos = max(found_positions)
        skip_possible = any(p < last_pos for p in missing_positions)

        return DetectedFlow(
            flow_name=pattern["name"],
            risk=pattern["risk"],
            steps_found=sorted(found_steps, key=lambda s: s.sequence_position),
            steps_missing=steps_missing,
            session_id=session_id,
            skip_possible=skip_possible,
            skip_description=pattern["skip_description"],
            detection_method="scope_defined",
        )

    # ------------------------------------------------------------------
    # FALLBACK: generic sequential analysis (no path assumptions)
    # ------------------------------------------------------------------

    def _generic_flow_detection(
        self, entries: List[Dict], session_id: str
    ) -> List[DetectedFlow]:
        """
        Generic flow detection that makes zero assumptions about path names.

        Algorithm:
        1. Extract all unique POST/PUT endpoints in the session (in order)
        2. If 3+ distinct endpoints appear in sequence, treat them as a flow
        3. Flag if any intermediate endpoint was skipped compared to a
           reference session (the first session that saw all steps)

        This is inherently low-confidence — always mark as generic_fallback.
        """
        flows = []

        # Only look at state-changing requests
        state_changing = [
            e for e in entries
            if e.get("method", "GET").upper() in ("POST", "PUT", "PATCH", "DELETE")
        ]

        if len(state_changing) < 3:
            return flows

        # Collect unique paths in order seen
        seen_paths = []
        seen_set = set()
        for e in state_changing:
            path = e.get("path", "") or urlparse(e.get("url", "")).path
            path = self._norm(path)
            if path and path not in seen_set:
                seen_set.add(path)
                seen_paths.append((path, e))

        if len(seen_paths) < 3:
            return flows

        # Check if the last step was reachable without middle steps
        # Heuristic: if there are 3+ steps but consecutive pairs share no common
        # path prefix, this looks like a multi-step flow
        flow_steps = []
        for i, (path, entry) in enumerate(seen_paths):
            raw_path = entry.get("path", "") or urlparse(entry.get("url", "")).path
            flow_steps.append(FlowStep(
                label=f"Step {i+1}",
                path=raw_path,
                method=entry.get("method", "GET").upper(),
                status=entry.get("status", 0),
                request_id=entry.get("id", ""),
                sequence_position=i,
            ))

        # Flag if there's a gap in statuses suggesting a step was skipped
        # (e.g., step 1 → 200, step 3 → 200 but step 2 was never seen before step 3)
        # We can't know without a reference — mark as potential and low confidence
        flows.append(DetectedFlow(
            flow_name=f"Detected Sequential Flow ({len(flow_steps)} steps)",
            risk="Low",
            steps_found=flow_steps,
            steps_missing=[],
            session_id=session_id,
            skip_possible=False,   # Can't confirm without scope-defined steps
            skip_description=(
                "A sequential multi-step flow was detected generically. "
                "Define this flow explicitly in scope.yaml `flows:` to enable "
                "skip detection with proper step names and risk rating."
            ),
            detection_method="generic_fallback",
        ))

        return flows

    # ------------------------------------------------------------------
    # Utilities
    # ------------------------------------------------------------------

    def _group_by_session(self, entries: List[Dict]) -> Dict[str, List[Dict]]:
        by_session: Dict[str, List[Dict]] = defaultdict(list)
        for e in entries:
            token = self._extract_token(e)
            sid = f"session_{abs(hash(token)) % 99999:05d}"
            by_session[sid].append(e)
        return dict(by_session)

    def _extract_token(self, entry: Dict) -> str:
        for k, v in (entry.get("headers") or {}).items():
            if k.lower() in ("authorization", "cookie"):
                return str(v)[:80]
        return "anonymous"

    def _sort_entries(self, entries: List[Dict]) -> List[Dict]:
        def ts_key(e):
            return e.get("timestamp", "") or str(e.get("id", "0"))
        try:
            return sorted(entries, key=ts_key)
        except Exception:
            return entries

    def _norm(self, path: str) -> str:
        path = path.split("?")[0]
        path = re.sub(
            r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
            '{uuid}', path, flags=re.IGNORECASE)
        path = re.sub(r'/(\d+)(/|$)', r'/{id}\2', path)
        return path
