#!/usr/bin/env python3
"""
Observation Tracker - Persistent note-taking for all analysis phases.

Every module in the toolkit can drop observations into this tracker.
Observations are saved to output/observations.md and survive between analysis phases.
This is the "analyst's notebook" — everything worth noting goes here.

Real pentesters keep notes of:
  - Interesting parameters they spotted but didn't test yet
  - Unusual error messages
  - Timing anomalies
  - Things that look wrong but are not yet proven vulnerable
  - Follow-up ideas for later phases
  - Auth tokens and session identifiers discovered
  - Version strings and technology fingerprints

Usage:
    from lib.observation_tracker import ObservationTracker, ObsPriority

    obs = ObservationTracker()
    obs.note(
        category="idor",
        endpoint="/api/users/123",
        note="Response contains 'owner_id' field that doesn't match the path ID — investigate.",
        priority=ObsPriority.HIGH,
        request_id="burp-1234",
    )
    obs.save("output/observations.md")

    # Later, load saved observations
    obs2 = ObservationTracker.load("output/observations.md")
    idor_notes = obs2.by_category("idor")
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Dict, Any
from collections import defaultdict


class ObsPriority:
    HIGH   = "HIGH"
    MEDIUM = "MEDIUM"
    LOW    = "LOW"
    INFO   = "INFO"

    _ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

    @classmethod
    def sort_key(cls, p: str) -> int:
        return cls._ORDER.get(p, 4)


# Priority icons for markdown output
_ICONS = {
    ObsPriority.HIGH:   "🔴",
    ObsPriority.MEDIUM: "🟠",
    ObsPriority.LOW:    "🟡",
    ObsPriority.INFO:   "⚪",
}

# Category labels → human name
_CAT_LABELS = {
    "idor":           "IDOR / Object Access",
    "bola":           "BOLA / Tenant Isolation",
    "auth":           "Authentication / Authorization",
    "ssrf":           "SSRF",
    "injection":      "Injection (SQL/CMD/XSS)",
    "business_logic": "Business Logic",
    "rate_limit":     "Rate Limiting",
    "header_attack":  "Header Attacks",
    "mass_assignment": "Mass Assignment",
    "recon":          "Reconnaissance & Fingerprinting",
    "follow_up":      "Follow-Up Items",
    "config":         "Configuration / Disclosure",
    "token":          "Tokens & Credentials",
    "interesting":    "Interesting (Unclassified)",
}


@dataclass
class Observation:
    """A single analyst observation."""
    category: str          # Must be one of the keys in _CAT_LABELS, or any freeform string
    endpoint: str          # The endpoint or component this relates to
    note: str              # The actual observation
    priority: str = ObsPriority.INFO
    request_id: str = ""   # Burp request ID if applicable
    method: str = ""       # HTTP method if applicable
    evidence: str = ""     # Short evidence snippet (request/response fragment)
    source: str = ""       # Which module/phase recorded this
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tags: List[str] = field(default_factory=list)

    def to_markdown(self) -> str:
        icon  = _ICONS.get(self.priority, "⚪")
        lines = [
            f"#### {icon} [{self.priority}] {self.endpoint}",
            "",
            f"{self.note}",
            "",
        ]
        meta = []
        if self.method:
            meta.append(f"**Method:** `{self.method}`")
        if self.request_id:
            meta.append(f"**Burp ID:** `{self.request_id}`")
        if self.source:
            meta.append(f"**Source:** {self.source}")
        meta.append(f"**Recorded:** {self.timestamp[:16]} UTC")
        if meta:
            lines.append("  ".join(meta))
            lines.append("")
        if self.evidence:
            lines += ["**Evidence snippet:**", "", "```", self.evidence[:500], "```", ""]
        if self.tags:
            lines.append(f"**Tags:** {', '.join('`' + t + '`' for t in self.tags)}")
            lines.append("")
        lines.append("---")
        lines.append("")
        return "\n".join(lines)


class ObservationTracker:
    """
    Persistent analyst notebook.

    All modules in the toolkit should be passed a shared ObservationTracker
    instance so observations accumulate across phases.
    """

    def __init__(self):
        self._observations: List[Observation] = []

    # ------------------------------------------------------------------
    # Recording
    # ------------------------------------------------------------------

    def note(
        self,
        category: str,
        endpoint: str,
        note: str,
        priority: str = ObsPriority.INFO,
        request_id: str = "",
        method: str = "",
        evidence: str = "",
        source: str = "",
        tags: Optional[List[str]] = None,
    ) -> Observation:
        """
        Record an observation. Returns the created Observation object.

        Args:
            category:   Vulnerability class or topic (idor, auth, follow_up, etc.)
            endpoint:   The endpoint or feature this relates to
            note:       What you observed — be specific
            priority:   ObsPriority.HIGH/MEDIUM/LOW/INFO
            request_id: Burp request ID if you have it
            method:     HTTP method (GET, POST, etc.)
            evidence:   Short request/response fragment as evidence
            source:     Which module or phase recorded this
            tags:       Free-form tags for later filtering
        """
        obs = Observation(
            category=category,
            endpoint=endpoint,
            note=note,
            priority=priority,
            request_id=request_id,
            method=method,
            evidence=evidence,
            source=source,
            tags=tags or [],
        )
        self._observations.append(obs)
        return obs

    def note_interesting(self, endpoint: str, note: str, **kwargs) -> Observation:
        """Shorthand for high-priority 'interesting' observation."""
        return self.note("interesting", endpoint, note,
                         priority=ObsPriority.HIGH, **kwargs)

    def note_follow_up(self, endpoint: str, note: str, **kwargs) -> Observation:
        """Record something to investigate later."""
        return self.note("follow_up", endpoint, note,
                         priority=ObsPriority.MEDIUM, **kwargs)

    def note_token(self, endpoint: str, note: str, **kwargs) -> Observation:
        """Record a credential, token, or sensitive value discovered."""
        return self.note("token", endpoint, note,
                         priority=ObsPriority.HIGH, **kwargs)

    def note_fingerprint(self, endpoint: str, note: str, **kwargs) -> Observation:
        """Record a technology fingerprint or version disclosure."""
        return self.note("recon", endpoint, note,
                         priority=ObsPriority.INFO, **kwargs)

    # ------------------------------------------------------------------
    # Retrieval
    # ------------------------------------------------------------------

    def all(self) -> List[Observation]:
        """Return all observations, sorted by priority then timestamp."""
        return sorted(
            self._observations,
            key=lambda o: (ObsPriority.sort_key(o.priority), o.timestamp),
        )

    def by_category(self, category: str) -> List[Observation]:
        """Return all observations for a given category."""
        return [o for o in self._observations if o.category == category]

    def by_priority(self, priority: str) -> List[Observation]:
        """Return observations at or above a given priority."""
        target_order = ObsPriority.sort_key(priority)
        return [o for o in self._observations
                if ObsPriority.sort_key(o.priority) <= target_order]

    def by_endpoint(self, endpoint_pattern: str) -> List[Observation]:
        """Return observations matching an endpoint substring or regex."""
        import re
        try:
            return [o for o in self._observations if re.search(endpoint_pattern, o.endpoint)]
        except re.error:
            return [o for o in self._observations if endpoint_pattern in o.endpoint]

    def high_priority(self) -> List[Observation]:
        """Return all HIGH priority observations — the important ones."""
        return self.by_priority(ObsPriority.HIGH)

    def follow_up_items(self) -> List[Observation]:
        """Return everything tagged as follow_up."""
        return self.by_category("follow_up")

    def summary(self) -> Dict[str, int]:
        """Return observation counts grouped by category."""
        counts: Dict[str, int] = defaultdict(int)
        for o in self._observations:
            counts[o.category] += 1
        return dict(counts)

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def save(self, output_path: str) -> None:
        """Save all observations to a markdown file."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        total = len(self._observations)
        high  = len(self.by_priority(ObsPriority.HIGH))

        lines = [
            "# Analyst Observations",
            "",
            "*This file is maintained by the Burp MCP Security Analysis Toolkit.*",
            "*All analysis modules contribute observations here. Do not delete.*",
            "",
            f"**Total observations:** {total}  ",
            f"**High priority:** {high}  ",
            f"**Last updated:** {datetime.now(timezone.utc).isoformat()[:16]} UTC",
            "",
            "## Summary",
            "",
            "| Category | Count |",
            "|----------|-------|",
        ]

        for cat, count in sorted(self.summary().items()):
            label = _CAT_LABELS.get(cat, cat)
            lines.append(f"| {label} | {count} |")

        lines += ["", "---", ""]

        # Group by category
        by_cat: Dict[str, List[Observation]] = defaultdict(list)
        for obs in self._observations:
            by_cat[obs.category].append(obs)

        # Sort categories: HIGH priority ones first
        def cat_max_priority(cat_obs: List[Observation]) -> int:
            return min(ObsPriority.sort_key(o.priority) for o in cat_obs)

        for cat in sorted(by_cat.keys(), key=lambda c: cat_max_priority(by_cat[c])):
            label = _CAT_LABELS.get(cat, cat.title())
            lines += [f"## {label}", ""]
            for obs in sorted(by_cat[cat],
                              key=lambda o: ObsPriority.sort_key(o.priority)):
                lines.append(obs.to_markdown())

        path.write_text("\n".join(lines), encoding="utf-8")

    @classmethod
    def load(cls, input_path: str) -> "ObservationTracker":
        """
        Load observations from a saved markdown file.

        Note: This is a best-effort parse for continuation sessions.
        Full round-trip fidelity not guaranteed — structured JSON format is preferred
        for programmatic use. This is for human-readable notes that survive restarts.
        """
        tracker = cls()
        path = Path(input_path)
        if not path.exists():
            return tracker

        # Parse the markdown file to extract observations
        content = path.read_text(encoding="utf-8")

        # Extract observations using pattern matching on the generated markdown
        sections = re.split(r'^#### ', content, flags=re.MULTILINE)
        for section in sections[1:]:  # skip header
            lines = section.strip().split("\n")
            if not lines:
                continue

            # Parse header: [🔴] [HIGH] /api/endpoint
            header = lines[0]
            priority = ObsPriority.INFO
            for p in [ObsPriority.HIGH, ObsPriority.MEDIUM, ObsPriority.LOW]:
                if f"[{p}]" in header:
                    priority = p
                    break

            # Extract endpoint (last "word" in header after priority marker)
            endpoint_match = re.search(r'\] (.+)$', header)
            endpoint = endpoint_match.group(1).strip() if endpoint_match else "unknown"

            # Extract note (first non-empty line after header)
            note = ""
            for line in lines[2:]:
                stripped = line.strip()
                if stripped and not stripped.startswith("**") and not stripped.startswith("```"):
                    note = stripped
                    break

            if note:
                tracker.note(
                    category="interesting",   # category lost in markdown — default
                    endpoint=endpoint,
                    note=note,
                    priority=priority,
                    source="loaded_from_file",
                )

        return tracker

    def save_json(self, output_path: str) -> None:
        """Save observations as JSON for programmatic use."""
        import json
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = [
            {
                "category":   o.category,
                "endpoint":   o.endpoint,
                "note":       o.note,
                "priority":   o.priority,
                "request_id": o.request_id,
                "method":     o.method,
                "evidence":   o.evidence,
                "source":     o.source,
                "timestamp":  o.timestamp,
                "tags":       o.tags,
            }
            for o in self._observations
        ]
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    @classmethod
    def load_json(cls, input_path: str) -> "ObservationTracker":
        """Load observations from JSON format (full fidelity)."""
        import json
        tracker = cls()
        path = Path(input_path)
        if not path.exists():
            return tracker
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            for item in data:
                tracker.note(
                    category=item.get("category", "interesting"),
                    endpoint=item.get("endpoint", ""),
                    note=item.get("note", ""),
                    priority=item.get("priority", ObsPriority.INFO),
                    request_id=item.get("request_id", ""),
                    method=item.get("method", ""),
                    evidence=item.get("evidence", ""),
                    source=item.get("source", ""),
                    tags=item.get("tags", []),
                )
                # Restore original timestamp
                if tracker._observations:
                    tracker._observations[-1].timestamp = item.get("timestamp", "")
        except (json.JSONDecodeError, KeyError):
            pass
        return tracker

    def __len__(self) -> int:
        return len(self._observations)

    def __repr__(self) -> str:
        return f"ObservationTracker({len(self._observations)} observations)"
