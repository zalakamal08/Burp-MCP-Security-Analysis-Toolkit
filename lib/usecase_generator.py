#!/usr/bin/env python3
"""
Usecase Generator - Security test checklists and business context questionnaires.

Three responsibilities:

1. CHECKLIST GENERATOR
   For every triaged endpoint, generate a context-aware "have you done X?" checklist.
   If two auth contexts are defined in scope.yaml, cross-user tests are inserted
   using the REAL user IDs and context names — not generic placeholders.
   All payload suggestions are delegated to PayloadLibrary (with proper encoding).

2. BUSINESS CONTEXT QUESTIONER
   Generates targeted questions based on discovered endpoint categories and indicators.
   Answers feed back in to refine test cases. Also generates follow-up questions
   to ask during a client kick-off call.

3. HUMAN FEEDBACK LOOP
   Surfaces an analyst sanity-check list so nothing is missed before reporting.
   Unanswered business context questions are flagged as gaps.

DESIGN RULES — do NOT violate:
  - No API paths or endpoint URLs are hardcoded here. All path-specific content
    comes from the EndpointFilter triage output or scope.yaml.
  - No payload strings are hardcoded here. All payloads come from PayloadLibrary.
  - Auth context names and user IDs come from scope.yaml auth.contexts — NEVER invented.
  - Test case DESCRIPTIONS are general security knowledge (that's intentional).
  - Observations during checklist generation are written to ObservationTracker.

Usage:
    from lib.usecase_generator import UsecaseGenerator
    from lib.observation_tracker import ObservationTracker

    obs = ObservationTracker()
    gen = UsecaseGenerator(observation_tracker=obs)

    gen.load_endpoints(endpoints)                # from EndpointFilter.prioritize()
    gen.load_auth_contexts(scope_config)         # pulls user IDs from scope.yaml
    gen.apply_context(answers_dict)             # optional: business context answers

    checklist = gen.generate_checklist()
    questions = gen.generate_business_questions()
    hints     = gen.generate_analyst_hints()
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any, Set
from collections import defaultdict

try:
    from payload_library import PayloadLibrary
    from observation_tracker import ObservationTracker, ObsPriority
except ImportError:
    from lib.payload_library import PayloadLibrary
    from lib.observation_tracker import ObservationTracker, ObsPriority


# ---------------------------------------------------------------------------
# Test case knowledge base — general pentesting methodology
# These describe WHAT to test, not HOW to reach it (no hardcoded paths/payloads)
# ---------------------------------------------------------------------------

# Category → list of (group_name, [test_case_descriptions])
CATEGORY_TEST_CASES: Dict[str, List[tuple]] = {
    "auth": [
        ("Authentication Enforcement", [
            "Send the request with no Authorization header — expect 401",
            "Send the request with a syntactically invalid token — expect 401",
            "Send the request with a structurally valid but expired token — expect 401, NOT 200",
            "Send the request with a token issued for a different environment (staging/dev token on production)",
            "Send the request with a token belonging to a lower-privilege role",
        ]),
        ("JWT Security (if JWT is used)", [
            "Decode the JWT and inspect the `alg` claim — it must never be `none`",
            "Craft a token with `alg: none` and an empty signature — expect 401",
            "If RS256: attempt algorithm confusion by signing an HS256 token with the public key as the secret",
            "Modify a high-privilege claim (e.g. `role`, `is_admin`) and re-submit — expect 401 or the original role, not elevation",
            "Set `exp` to a past timestamp — confirm the server rejects it (not just the client)",
        ]),
        ("Session Lifecycle", [
            "Log out of the application, then replay the pre-logout token — expect 401",
            "Change the account password via the API, then replay the pre-change token — expect 401",
            "Verify the server enforces the session count limit defined in the application's policy",
        ]),
    ],
    "admin": [
        ("Horizontal Admin Access", [
            "Attempt to perform admin operations while authenticated as a standard user — expect 403",
            "Attempt to reach admin endpoints without any authentication — expect 401",
            "Test whether removing the `/admin/` path prefix still returns admin-only data",
        ]),
        ("Admin Function Integrity", [
            "Test bulk export/import operations for rate limiting",
            "Verify that 'impersonate user' functionality (if present) is restricted to super-admins",
            "Confirm admin actions produce audit log entries",
            "Verify admin data exports are scoped to the requesting admin's own tenant",
        ]),
    ],
    "payment": [
        ("Financial Logic", [
            "Submit a negative or zero amount — expect server-side rejection",
            "Submit an extremely large amount — check for integer overflow handling",
            "Submit a price value via the client (not server-calculated) — server must recalculate and not trust it",
            "Replay an already-completed payment request — expect idempotent rejection",
        ]),
        ("Payment Authorization", [
            "Attempt to access another account's saved payment methods by ID",
            "Attempt to use a payment method (card, bank) owned by a different account",
            "Attempt to reach the order confirmation step before completing payment",
            "Test whether refund initiation is restricted to the merchant/admin or accessible to all users",
        ]),
    ],
    "data": [
        ("Data Access Scoping", [
            "Access a resource without authentication — expect 401",
            "Access a resource using a different user's valid token — expect 403",
            "Verify bulk/list endpoints only return data owned by the authenticated caller",
        ]),
        ("Unintended Data Exposure", [
            "Inspect the response for fields not visible in the UI (internal IDs, hashes, system metadata, soft-deleted content)",
            "Trigger error conditions and check if error messages contain stack traces, file paths, or internal hostnames",
            "Compare response verbosity between an authenticated and an unauthenticated request to the same endpoint",
        ]),
    ],
    "user": [
        ("Object-Level Authorization", [
            "Enumerate sequential IDs for the user object type and verify each returns 403 for non-owners",
            "Attempt to update a user profile using a path ID belonging to a different user",
            "Verify that deactivated or suspended accounts return 403/404 and not their data",
        ]),
        ("Account Management Security", [
            "Trigger account deletion and verify a confirmation step is required before execution",
            "Attempt a password change and verify the current password is required as proof of knowledge",
            "Trigger an email change and verify notification is sent to both old and new addresses",
            "Test whether the account recovery error messages reveal whether a username/email exists (enumeration)",
        ]),
    ],
    "upload": [
        ("File Type Validation", [
            "Upload a file with a double extension (e.g. a script with an image extension appended)",
            "Upload a file with a null byte injected in the filename to confuse extension parsing",
            "Upload an SVG file containing inline JavaScript (SVG is often treated as non-executable)",
            "Upload a file whose content (magic bytes) contradicts its declared MIME type",
        ]),
        ("Upload Storage Security", [
            "After upload, attempt to access the file directly via URL — verify script execution is not possible",
            "Upload a file with path traversal characters in the filename",
            "Verify uploaded files are served from a separate domain or CDN (not the same origin as the application)",
            "Attempt to upload a file exceeding the documented size limit — verify server-side rejection",
        ]),
    ],
    "api": [
        ("API Surface Security", [
            "Send an OPTIONS preflight request and audit the CORS `Access-Control-Allow-Origin` header",
            "Test HTTP method switching: attempt GET→POST, POST→PUT, DELETE→GET on each endpoint",
            "Send an unexpected Content-Type (e.g. XML where JSON is expected) — verify graceful rejection",
            "Send a deeply nested JSON payload to test for parser recursion limits (DoS probe)",
            "Send JSON with duplicate keys — verify the parser handles ambiguity deterministically",
        ]),
    ],
}

# Indicator → additional test cases added when triage flags the indicator
INDICATOR_TEST_CASES: Dict[str, List[tuple]] = {
    "idor": [
        ("IDOR — Object Access Verification", [
            "Look up the resource ID format (numeric, UUID, hash) from observed responses",
            "Enumerate adjacent IDs of the same type and verify they return 403 for non-owners",
            "Test boundary values: ID=0, ID=-1, ID=null, ID=undefined",
            "Verify that a listing endpoint does not leak IDs belonging to other users",
            "Confirm IDOR by using the cross-user test in the authorization section above",
        ]),
    ],
    "bola": [
        ("BOLA — Tenant/Object Isolation", [
            "Identify the tenant/organization boundary in the URL or request (path segment, header, JWT claim)",
            "Substitute the tenant identifier from Context A with that of Context B — expect 403",
            "Test nested resource access: access `/orgs/{B_org_id}/resource` while authenticated as Org A",
            "Verify listing endpoints return only items belonging to the authenticated tenant",
        ]),
    ],
    "ssrf": [
        ("SSRF — Payloads (see encoding table below)", [
            "Submit each SSRF payload in the URL/webhook/import/redirect parameter",
            "Use Burp Collaborator for DNS-only SSRF: register a collaborator URL and check for interactions",
            "If the cloud vendor is known, test the vendor-specific metadata endpoint (see Payload table)",
            "Test alternative protocols: file://, dict://, gopher:// — one may be permitted while http:// is blocked",
            "Try IPv6 and alternative notations (0x7f000001, 0177.0.0.1) to bypass IP allowlists",
        ]),
    ],
    "injection": [
        ("Injection — Probing (see encoding table below)", [
            "Submit each probe in every distinct input parameter — test them individually, not in bulk",
            "Use URL-encoded form of the payload for GET parameters; raw JSON for request bodies",
            "Compare response times: a significant delay (5s) against a fast baseline confirms time-based blind injection",
            "Capture a Burp request and run sqlmap for automated SQLi: `sqlmap -r request.txt --level=3 --risk=2`",
            "For XSS, test both reflected (immediate response) and stored (retrieve via GET after POST) variants",
        ]),
    ],
    "rate_limit": [
        ("Rate Limit Verification", [
            "Send at least 15 rapid sequential requests to this endpoint using Burp Repeater",
            "Check every response for X-RateLimit-Limit, X-RateLimit-Remaining, Retry-After headers",
            "If a 429 is received, verify it resets correctly after the stated window",
            "Test whether the rate limit is per-IP, per-account, or global (switch IP/token to confirm)",
            "Verify the rate limit applies to unauthenticated requests too",
        ]),
    ],
    "business_logic": [
        ("Workflow Step Integrity", [
            "Identify all steps in this workflow from the session history",
            "Jump directly to the final step without completing intermediate steps — does it succeed?",
            "Repeat the same step twice (idempotency test) — the second call should be rejected or a no-op",
            "Send two requests to the same step simultaneously (race condition) — look for duplicate processing",
            "Attempt to traverse the workflow backwards (e.g. call step 1 after step 3 is complete)",
        ]),
    ],
    "mass_assignment": [
        ("Mass Assignment Probe", [
            "Identify all fields present in the GET response that are NOT present in the POST/PUT request body",
            "Those response-only fields are mass assignment candidates — inject them one by one",
            "After injecting, follow up with a GET to verify if the injected value was stored",
            "Focus on privilege fields first (role, is_admin, permission) before metadata fields",
        ]),
    ],
    "header_attack": [
        ("Header-Based Bypass (see encoding table below)", [
            "Add each bypass header to the original 403 request and compare the response",
            "Test X-Forwarded-For with 127.0.0.1 — if response changes, IP-based ACL is bypassable",
            "Test X-Original-URL / X-Rewrite-URL with restricted paths",
            "Test method override headers (X-HTTP-Method-Override, X-Method-Override, _method)",
        ]),
    ],
}

# Applied to every endpoint regardless of category
UNIVERSAL_TEST_CASES = [
    ("Universal Security Checks", [
        "Confirm the endpoint requires authentication — send request with no token and expect 401",
        "Confirm authorization is enforced — send request with a valid token from a different user and expect 403",
        "Trigger an error state and verify the error response does not contain internal implementation details",
        "Test with a malformed request body (invalid JSON, truncated body) — verify graceful 400, not 500",
        "Inspect security headers on the response: HSTS, X-Content-Type-Options, X-Frame-Options, CSP",
        "Test CORS: send the request with `Origin: https://evil-example.com` and inspect the Allow-Origin response header",
    ]),
]

# ---------------------------------------------------------------------------
# Business context question library
# These are engagement-agnostic knowledge questions — the analyst fills in the answers
# ---------------------------------------------------------------------------

BUSINESS_QUESTIONS = [
    {
        "id": "user_types",
        "topic": "User Model",
        "question": "What types of users/roles does this API serve? (End users, B2B customers, internal employees, service accounts, etc.)",
        "why": "Role boundaries are the primary source of privilege escalation bugs. Without understanding roles, auth tests are guesses.",
        "follow_up": [
            "What operations does each role perform that others cannot?",
            "Is there an admin or superuser role? How is it granted — manual assignment or self-serve?",
            "Can users elevate their own privilege (e.g. free → paid, user → org admin) in-app?",
            "Are service account tokens ever embedded in client-side code or mobile apps?",
        ],
        "triggered_by": [],
    },
    {
        "id": "multi_tenancy",
        "topic": "Data Isolation",
        "question": "Is this a multi-tenant application? Can different organizations/accounts see each other's data?",
        "why": "Multi-tenancy dramatically increases BOLA risk. One tenant seeing another's data is a Critical-severity finding in any context.",
        "follow_up": [
            "How is tenant identity established per-request — URL path, subdomain, header, or JWT claim?",
            "Can a user belong to multiple tenants? If so, how does the API know which tenant context to use?",
            "Are any resources shared between tenants (templates, assets, configuration)?",
            "Is tenant isolation enforced at the database query level or only in application logic?",
        ],
        "triggered_by": ["bola", "idor"],
    },
    {
        "id": "financial_operations",
        "topic": "Financial Transactions",
        "question": "Does the API handle financial transactions, pricing, discounts, refunds, or credits?",
        "why": "Financial logic bugs cause direct, quantifiable business loss and always warrant Critical severity.",
        "follow_up": [
            "Is pricing calculated strictly server-side, or does any price value flow from the client to the server?",
            "Is there a coupon or discount system? How are discounts calculated and applied?",
            "Can a customer initiate a refund themselves, or is that restricted to the merchant/admin role?",
            "Are payment requests idempotent — what prevents a completed payment being replayed?",
        ],
        "triggered_by": ["payment"],
    },
    {
        "id": "pii_data",
        "topic": "Sensitive Data",
        "question": "What categories of personal or sensitive data does this API process or return in responses?",
        "why": "Data sensitivity directly drives the severity of any data exposure finding. PII/PHI/financial data = Critical.",
        "follow_up": [
            "Does this API handle health or medical data (HIPAA scope)?",
            "Does this API handle payment card numbers, CVVs, or bank account details (PCI-DSS scope)?",
            "What jurisdictions do users reside in? (Determines GDPR, CCPA, PIPEDA applicability)",
            "Are any sensitive fields encrypted or masked before being stored in the database?",
        ],
        "triggered_by": ["idor", "data"],
    },
    {
        "id": "third_party_integrations",
        "topic": "External Integrations",
        "question": "Does the API make outbound HTTP requests to external services based on user-supplied input (webhooks, URL imports, link previews, integrations)?",
        "why": "Any user-controllable URL that the server fetches is a potential SSRF entry point.",
        "follow_up": [
            "Are user-supplied URLs validated against an allowlist before the server fetches them?",
            "Are there webhook endpoints where users register callback URLs?",
            "Does the API fetch metadata or previews for user-provided URLs (like Slack link previews)?",
            "Are there file/data import features that fetch content from a URL?",
        ],
        "triggered_by": ["ssrf"],
    },
    {
        "id": "api_versioning",
        "topic": "API Versioning",
        "question": "Does this API have multiple versions (v1, v2, v3, etc.)? Are older versions still deployed and reachable?",
        "why": "Older API versions are a common source of authorization bypasses — security controls added in v2 are absent in v1.",
        "follow_up": [
            "When was the last version deprecated, and is it still reachable via the original URL?",
            "Do all versions share the same backend business logic and database?",
            "Were any authorization checks added between v1 and v2 specifically to address past incidents?",
        ],
        "triggered_by": [],
    },
    {
        "id": "rate_limiting_policy",
        "topic": "Abuse Prevention",
        "question": "Is there a documented rate limiting policy for authentication, OTP, and sensitive endpoints?",
        "why": "Without rate limiting on auth endpoints, credential brute force and OTP enumeration are unconstrained attacks.",
        "follow_up": [
            "Is rate limiting enforced per-IP, per-account, or both?",
            "What is the lockout policy after N failed login attempts — soft lock (CAPTCHA), hard lock,  or silent rejection?",
            "Is there alerting or SIEM integration for unusual traffic patterns on auth endpoints?",
            "Are OTP codes limited to a maximum number of attempts before expiry?",
        ],
        "triggered_by": ["auth", "rate_limit"],
    },
    {
        "id": "password_reset_flow",
        "topic": "Account Recovery",
        "question": "Describe the full password/account recovery flow — what steps are involved from 'forgot password' to 'access restored'?",
        "why": "Password reset flows are the most common path to account takeover. Token prediction, step-skipping, and OTP enumeration are all tested here.",
        "follow_up": [
            "Are reset tokens single-use? Do they expire? What is the expiry window?",
            "Can a reset token be used after the password has already been successfully changed?",
            "Is the token delivered only via email, or also via SMS? Are both channels required?",
            "Is the reset token embedded in the URL or delivered separately from the link?",
        ],
        "triggered_by": ["auth", "business_logic"],
    },
    {
        "id": "file_uploads",
        "topic": "File Handling",
        "question": "Does the application accept file uploads? What file types are permitted, and where are uploaded files stored?",
        "why": "File upload endpoints are high-risk: stored XSS via SVG, RCE via crafted content, path traversal via filename.",
        "follow_up": [
            "Is file type validation done by MIME type header, file extension, or actual file content (magic bytes)?",
            "Are uploaded files served from the same domain as the main application?",
            "Are uploaded files stored on the same application server, or in object storage (S3, GCS, Azure Blob)?",
            "Is there antivirus or content-disposition enforcement on file downloads?",
        ],
        "triggered_by": ["upload"],
    },
    {
        "id": "object_ownership",
        "topic": "Authorization Model",
        "question": "How does the application determine whether a user is authorized to access a specific object? What defines ownership?",
        "why": "Understanding the ownership model is essential for IDOR/BOLA testing. The core test is: 'does User B receive 403 when accessing User A's object?'",
        "follow_up": [
            "Is ownership enforced at the database query level (WHERE owner_id = ?), or checked in application logic after retrieval?",
            "Can objects be shared between users? If so, how are shared access permissions managed?",
            "Are there 'public' or 'global' objects any authenticated user can access? How are they distinguished?",
            "What happens to an object when its owner is deleted? Is it also deleted or does it become orphaned?",
        ],
        "triggered_by": ["idor", "bola", "data", "user"],
    },
    {
        "id": "most_critical_feature",
        "topic": "Business Priorities",
        "question": "What is the single most business-critical feature of this API — the one whose compromise would cause the most damage or revenue loss?",
        "why": "Testing effort should be proportional to business impact. The highest-value target gets the deepest analysis.",
        "follow_up": [
            "What is the approximate financial impact if this feature were fully compromised for 1 hour?",
            "Has this specific feature been penetration tested before? When was the last assessment?",
            "Are there any historical incidents, bug bounty reports, or near-misses related to this feature?",
        ],
        "triggered_by": [],
    },
    {
        "id": "internal_vs_external",
        "topic": "API Exposure",
        "question": "Is this API publicly accessible from the internet, or is it an internal/partner-only API?",
        "why": "Internal APIs often rely on network-level controls that don't hold up if the API becomes internet-accessible.",
        "follow_up": [
            "Are any endpoints designated as 'internal-only'? How is this designation enforced at the application level?",
            "Does the API behave differently for requests originating from internal IP ranges?",
            "Is there a separate public API surface with stricter controls than the internal one?",
        ],
        "triggered_by": [],
    },
]


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class ChecklistItem:
    text: str
    completed: bool = False
    notes: str = ""

    def to_markdown(self) -> str:
        status   = "x" if self.completed else " "
        note_str = f" ← *{self.notes}*" if self.notes else ""
        return f"- [{status}] {self.text}{note_str}"


@dataclass
class ChecklistSection:
    name: str
    items: List[ChecklistItem]

    def to_markdown(self) -> str:
        done  = sum(1 for i in self.items if i.completed)
        lines = [f"#### {self.name} ({done}/{len(self.items)} done)", ""]
        lines.extend(item.to_markdown() for item in self.items)
        return "\n".join(lines)


@dataclass
class EndpointChecklist:
    endpoint: str
    method: str
    category: str
    indicators: List[str]
    sections: List[ChecklistSection]
    payload_sections: List[str] = field(default_factory=list)  # formatted payload tables

    @property
    def total_items(self) -> int:
        return sum(len(s.items) for s in self.sections)

    @property
    def completed_items(self) -> int:
        return sum(sum(1 for i in s.items if i.completed) for s in self.sections)

    @property
    def completion_pct(self) -> int:
        if self.total_items == 0:
            return 0
        return int(100 * self.completed_items / self.total_items)

    def to_markdown(self) -> str:
        ind_str  = ", ".join(f"`{i}`" for i in self.indicators) if self.indicators else "none"
        bar_fill = int(20 * self.completion_pct / 100)
        bar      = "█" * bar_fill + "░" * (20 - bar_fill)
        lines    = [
            f"### `{self.method}` `{self.endpoint}`",
            "",
            f"**Category:** `{self.category}` | **Indicators:** {ind_str}  ",
            f"**Progress:** {self.completed_items}/{self.total_items} — {bar} {self.completion_pct}%",
            "",
        ]
        for section in self.sections:
            lines.append(section.to_markdown())
            lines.append("")
        for ps in self.payload_sections:
            lines.append(ps)
            lines.append("")
        lines += ["---", ""]
        return "\n".join(lines)


@dataclass
class BusinessQuestion:
    question_id: str
    topic: str
    question: str
    why: str
    follow_ups: List[str]
    answer: Optional[str] = None

    def to_markdown(self, include_answer_box: bool = True) -> str:
        lines = [
            f"### ❓ {self.question}",
            "",
            f"> **Why this matters:** {self.why}",
            "",
        ]
        if self.answer:
            lines += [f"**Answer recorded:** {self.answer}", ""]
        elif include_answer_box:
            lines += ["**Answer:** *(fill this in before testing begins)*", ""]
        if self.follow_ups:
            lines += ["**Follow-up questions to ask after getting the initial answer:**", ""]
            for fq in self.follow_ups:
                lines.append(f"- {fq}")
            lines.append("")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main class
# ---------------------------------------------------------------------------

class UsecaseGenerator:
    """
    Generate security test checklists and business context questionnaires
    for a set of triaged API endpoints.

    Auth contexts from scope.yaml are used to generate specific cross-user
    authorization tests — tests reference the real user context names and IDs
    rather than generic placeholders.
    """

    def __init__(self, observation_tracker: Optional[ObservationTracker] = None):
        self._endpoints: List[Any] = []
        self._context: Dict[str, str] = {}
        self._seen_categories: Set[str] = set()
        self._seen_indicators: Set[str] = set()
        self._auth_contexts: Dict[str, Dict] = {}      # from scope.yaml auth.contexts
        self._obs: ObservationTracker = observation_tracker or ObservationTracker()

    # ------------------------------------------------------------------
    # Setup
    # ------------------------------------------------------------------

    def load_endpoints(self, endpoints: List[Any]) -> None:
        """Load triaged endpoints from EndpointFilter.prioritize()."""
        self._endpoints = endpoints
        for ep in endpoints:
            self._seen_categories.add(getattr(ep, "category", "api"))
            for ind in getattr(ep, "indicators", []):
                self._seen_indicators.add(ind)

    def load_auth_contexts(self, scope_config: Any) -> None:
        """
        Load authentication contexts from scope.yaml.

        Reads scope_config.auth_contexts (or scope_config.auth.contexts) and
        stores user IDs and context names for use in cross-user test cases.

        Expected scope.yaml structure:
            auth:
              contexts:
                user_a:
                  token: "Bearer eyJhbGc..."
                  user_id: "123"
                  email: "alice@example.com"
                user_b:
                  token: "Bearer eyJhbGc..."
                  user_id: "456"
                  email: "bob@example.com"
        """
        raw = getattr(scope_config, "raw", {}) or {}
        auth = raw.get("auth", {})
        contexts = auth.get("contexts", {})
        if not contexts and hasattr(scope_config, "auth_contexts"):
            contexts = scope_config.auth_contexts or {}
        self._auth_contexts = contexts
        if len(contexts) >= 2:
            names = list(contexts.keys())
            self._obs.note(
                category="auth",
                endpoint="scope.yaml",
                note=(f"Auth contexts loaded: {names}. "
                      f"Cross-user tests will use real context names and IDs."),
                priority=ObsPriority.INFO,
                source="UsecaseGenerator",
            )
        elif contexts:
            self._obs.note(
                category="auth",
                endpoint="scope.yaml",
                note=(f"Only one auth context found ({list(contexts.keys())}). "
                      "Define a second context (user_b) in scope.yaml to enable cross-user IDOR tests."),
                priority=ObsPriority.MEDIUM,
                source="UsecaseGenerator",
            )

    def apply_context(self, answers: Dict[str, str]) -> None:
        """
        Apply business context answers.
        Keys should match question IDs in BUSINESS_QUESTIONS above.
        """
        self._context.update(answers)

    # ------------------------------------------------------------------
    # Checklist generation
    # ------------------------------------------------------------------

    def generate_checklist(self) -> str:
        """Generate a per-endpoint security test checklist."""
        if not self._endpoints:
            return (
                "# Security Test Checklist\n\n"
                "> ⚠️ No endpoints loaded. Run `triage` first, then call "
                "`UsecaseGenerator.load_endpoints(endpoints)`.\n"
            )

        checklists = [self._build_endpoint_checklist(ep) for ep in self._endpoints]

        total_items = sum(c.total_items for c in checklists)
        done_items  = sum(c.completed_items for c in checklists)
        pct         = int(100 * done_items / total_items) if total_items > 0 else 0
        bar_fill    = int(20 * pct / 100)
        bar         = "█" * bar_fill + "░" * (20 - bar_fill)

        ctx_names = list(self._auth_contexts.keys())
        ctx_note  = (f"`{ctx_names[0]}` and `{ctx_names[1]}`"
                     if len(ctx_names) >= 2 else "*(no auth contexts in scope.yaml)*")

        lines = [
            "# Security Test Checklist",
            "",
            "*Generated by Burp MCP Security Analysis Toolkit*",
            "",
            f"**Auth contexts:** {ctx_note}  ",
            f"**Endpoints:** {len(self._endpoints)}  ",
            f"**Total test cases:** {total_items}",
            "",
            "## Overall Progress",
            "",
            f"**{done_items}/{total_items} completed** — {bar} {pct}%",
            "",
            "| Endpoint | Category | Indicators | Progress |",
            "|----------|----------|------------|----------|",
        ]
        for c in checklists:
            ind_str = ", ".join(c.indicators[:3]) or "—"
            lines.append(
                f"| `{c.method} {c.endpoint}` | {c.category} | {ind_str} | "
                f"{c.completed_items}/{c.total_items} ({c.completion_pct}%) |"
            )

        lines += ["", "---", "", "## Endpoint Test Cases", ""]
        for c in checklists:
            lines.append(c.to_markdown())

        lines += [
            "## How to Use This Checklist",
            "",
            "1. Work through each endpoint section by section",
            "2. Mark items `[x]` as you complete them and add notes after the ←",
            "3. Any item that uncovers a finding → open `output/findings/{indicator}.md` and document it",
            "4. After all high-priority endpoints are > 80% complete, run `sanity check` before `report`",
            "",
        ]
        return "\n".join(lines)

    def _build_endpoint_checklist(self, ep: Any) -> EndpointChecklist:
        category   = getattr(ep, "category", "api")
        indicators = list(getattr(ep, "indicators", []))
        endpoint   = getattr(ep, "path", "/unknown")
        method     = getattr(ep, "method", "GET")

        sections: List[ChecklistSection] = []
        payload_sections: List[str] = []

        # Universal checks
        for group_name, cases in UNIVERSAL_TEST_CASES:
            sections.append(ChecklistSection(
                name=group_name,
                items=[ChecklistItem(c) for c in cases],
            ))

        # Cross-user authorization section — uses REAL context names and IDs from scope.yaml
        cross_user = self._build_cross_user_section(endpoint, method, indicators)
        if cross_user:
            sections.append(cross_user)

        # Category-specific checks
        for group_name, cases in CATEGORY_TEST_CASES.get(category, []):
            sections.append(ChecklistSection(
                name=group_name,
                items=[ChecklistItem(c) for c in cases],
            ))

        # Indicator-specific checks + payload tables
        for indicator in indicators:
            for group_name, cases in INDICATOR_TEST_CASES.get(indicator, []):
                sections.append(ChecklistSection(
                    name=f"[{indicator.upper()}] {group_name}",
                    items=[ChecklistItem(c) for c in cases],
                ))
            # Append payload table for indicators that have payloads
            payloads = PayloadLibrary.all_for_indicator(indicator)
            if payloads:
                table_lines = [
                    f"##### Payload Reference — `{indicator.upper()}` "
                    f"(use URL-encoded form for GET params, raw for JSON body)",
                    "",
                    PayloadLibrary.format_payload_table(payloads),
                    "",
                    "> All encodings are pre-computed. "
                    "Use `.url` for query strings, `.html` for HTML contexts, "
                    "`.b64` for headers that accept base64.",
                ]
                payload_sections.append("\n".join(table_lines))

        # Observation: log any endpoint with multiple high-value indicators
        if len(indicators) >= 2:
            self._obs.note(
                category="follow_up",
                endpoint=f"{method} {endpoint}",
                note=(f"High-value endpoint: {len(indicators)} indicators flagged "
                      f"({', '.join(indicators)}). Prioritize this during testing."),
                priority=ObsPriority.HIGH,
                source="UsecaseGenerator",
            )

        return EndpointChecklist(
            endpoint=endpoint,
            method=method,
            category=category,
            indicators=indicators,
            sections=sections,
            payload_sections=payload_sections,
        )

    def _build_cross_user_section(
        self,
        endpoint: str,
        method: str,
        indicators: List[str],
    ) -> Optional[ChecklistSection]:
        """
        Build a cross-user authorization test section using REAL auth context
        names and IDs from scope.yaml.

        Returns None if fewer than 2 contexts are defined (can't test cross-user).
        """
        if len(self._auth_contexts) < 2:
            # Still generate generic placeholder items so analyst knows what to test
            items = [
                ChecklistItem(
                    "⚠️ Two auth contexts needed for cross-user tests — "
                    "define `user_a` and `user_b` under `auth.contexts` in scope.yaml"
                ),
                ChecklistItem(
                    "Manually authenticate as one user, note their resource IDs, "
                    "then switch sessions and attempt to access those IDs"
                ),
            ]
            return ChecklistSection(
                name="Cross-User Authorization (⚠️ auth contexts not configured)",
                items=items,
            )

        ctx_names = list(self._auth_contexts.keys())
        ctx_a_name = ctx_names[0]
        ctx_b_name = ctx_names[1]
        ctx_a = self._auth_contexts[ctx_a_name]
        ctx_b = self._auth_contexts[ctx_b_name]

        # Extract user IDs and emails — what the analyst defined in scope.yaml
        a_id    = ctx_a.get("user_id", "?")
        b_id    = ctx_b.get("user_id", "?")
        a_email = ctx_a.get("email", "")
        b_email = ctx_b.get("email", "")
        a_label = f"`{ctx_a_name}`" + (f" (user_id: {a_id})" if a_id != "?" else "")
        b_label = f"`{ctx_b_name}`" + (f" (user_id: {b_id})" if b_id != "?" else "")

        items = [
            ChecklistItem(
                f"Authenticate as {a_label}; "
                f"identify the resource ID(s) returned for this endpoint; "
                f"then replay the request authenticated as {b_label} — expect 403"
            ),
            ChecklistItem(
                f"Authenticate as {b_label}; "
                f"attempt to access a resource ID known to belong to {a_label} — expect 403"
            ),
            ChecklistItem(
                f"Compare the full response bodies from {a_label} and {b_label} "
                f"for the same resource — any data from {a_label} in {b_label}'s response confirms IDOR"
            ),
            ChecklistItem(
                f"Check whether the listing/collection endpoint "
                f"(if one exists for this resource type) leaks {a_label}'s resource IDs "
                f"when called by {b_label}"
            ),
        ]

        # Endpoint-type-specific cross-user items
        if "idor" in indicators or "bola" in indicators:
            items.append(ChecklistItem(
                f"Test boundary IDs: if {a_label} has user_id={a_id}, "
                f"test IDs {a_id}_minus_1, {a_id}_plus_1 with {b_label}'s token"
            ))
        if a_email and b_email:
            items.append(ChecklistItem(
                f"Verify that {b_label} ({b_email}) cannot trigger account actions "
                f"(password reset, email change) on behalf of {a_label} ({a_email})"
            ))

        return ChecklistSection(
            name=f"Cross-User Authorization ({ctx_a_name} vs {ctx_b_name})",
            items=items,
        )

    # ------------------------------------------------------------------
    # Business context questionnaire
    # ------------------------------------------------------------------

    def generate_business_questions(self) -> str:
        """
        Generate a business context questionnaire tailored to discovered endpoints.

        Questions are filtered to only those relevant to the endpoint categories
        and indicators found during triage. Unanswered questions are highlighted
        as gaps that could affect finding accuracy.
        """
        relevant  = self._select_relevant_questions()
        answered  = [q for q in relevant if q.answer]
        gaps      = [q for q in relevant if not q.answer]

        lines = [
            "# Business Context Questionnaire",
            "",
            "*Fill this in BEFORE deep testing begins. Better context = more accurate findings.*",
            "",
            "Ask these questions to the client in the kick-off call, or answer them yourself if you know the application.",
            "",
            f"**Total questions:** {len(relevant)}   "
            f"**Answered:** {len(answered)}   "
            f"**Outstanding:** {len(gaps)}",
            "",
        ]

        if gaps:
            lines += [
                "> ⚠️ **Unanswered questions are testing gaps.** "
                "If a business context question is unknown, you are testing blind in that area.",
                "",
            ]

        # Group by topic
        by_topic: Dict[str, List[BusinessQuestion]] = defaultdict(list)
        for q in relevant:
            by_topic[q.topic].append(q)

        for topic, questions in by_topic.items():
            lines += [f"## {topic}", ""]
            for q in questions:
                lines.append(q.to_markdown(include_answer_box=True))

        lines += [
            "---",
            "",
            "## Tips for Client Kick-Off Calls",
            "",
            "1. **Lead with the most critical feature question** — it calibrates the whole engagement",
            "2. **Ask open questions, not yes/no** — use the follow-up questions to get depth",
            "3. **'I'm not sure' = test it** — unknown = unenforced, treat it as possible vulnerability",
            "4. **Ask about past incidents** — what was reported or fixed before reveals known weak spots",
            "5. **Ask about upcoming changes** — features in development often have weaker security",
            "",
            "## Feed Answers Back to Generator",
            "",
            "```python",
            "gen.apply_context({",
            '    "financial_operations": "Yes — Stripe. All prices calculated server-side.",',
            '    "multi_tenancy": "Yes — each org gets an isolated workspace.",',
            '    "user_types": "End users, org admins, platform superadmins.",',
            "})",
            "checklist = gen.generate_checklist()  # regenerate with context-aware items",
            "```",
            "",
        ]
        return "\n".join(lines)

    def generate_analyst_hints(self) -> str:
        """
        Pre-report sanity check — the questions a senior pentester asks themselves
        before writing up. If any box is unchecked, the report is not ready.
        """
        ind_list  = ", ".join(f"`{i}`" for i in sorted(self._seen_indicators)) or "`none yet`"
        ctx_names = list(self._auth_contexts.keys())
        ctx_str   = f"`{ctx_names[0]}` and `{ctx_names[1]}`" if len(ctx_names) >= 2 else "*(not configured)*"

        obs_high  = len(self._obs.by_priority(ObsPriority.HIGH))
        obs_total = len(self._obs)

        lines = [
            "# Pre-Report Analyst Sanity Check",
            "",
            "Answer every item honestly before writing findings. Un-ticked boxes = incomplete engagement.",
            "",
            f"**Auth contexts tested:** {ctx_str}  ",
            f"**Indicators analyzed:** {ind_list}  ",
            f"**Observations recorded:** {obs_total} total, {obs_high} high-priority",
            "",
            "## Evidence Quality",
            "",
            "- [ ] Every finding has a **real Burp request ID** linking directly to the evidence",
            "- [ ] Every IDOR/BOLA finding was confirmed using two real auth contexts (not just suspected)",
            "- [ ] Every 'Confirmed' finding has been reproduced from scratch — not just observed once",
            "- [ ] No finding is marked Confirmed based only on a static code or config review",
            "",
            "## Authorization Coverage",
            "",
            f"- [ ] Cross-user tests were performed using {ctx_str}",
            "- [ ] Every resource type with an ID parameter was tested for object-level access control",
            "- [ ] Listing endpoints were tested — they should not return other users' resource IDs",
            "- [ ] Admin endpoints were tested from a standard user context",
            "",
            "## Indicator Coverage",
            "",
            f"- [ ] All enabled indicators have been analyzed: {ind_list}",
            "- [ ] API version downgrade candidates from `output/endpoints.json` have been tested",
            "- [ ] Business logic flows defined in `scope.yaml` have been step-skip tested",
            "- [ ] All high-priority observations in `output/observations.md` have been resolved",
            "",
            "## Severity Calibration",
            "",
            "- [ ] Severity is based on **actual exploitability** (not theoretical worst case)",
            "- [ ] Attack preconditions are documented (authenticated? privileged? specific timing?)",
            "- [ ] Impact scope is documented (one user? all users? whole system?)",
            "- [ ] No finding has been inflated to justify the engagement cost",
            "",
            "## Business Impact",
            "",
            "- [ ] Every finding explains **what an attacker achieves** — not just 'the parameter is injectable'",
            "- [ ] Financial, reputational, or regulatory impact is described for each finding",
            "- [ ] The most critical feature identified by the client is specifically tested",
            "",
            "## Report Quality",
            "",
            "- [ ] All findings have been deduplicated (`python -m lib report` runs dedup automatically)",
            "- [ ] Attack chains have been generated for correlated findings",
            "- [ ] Executive summary is readable by a non-technical stakeholder in under 5 minutes",
            "- [ ] All tokens, PII, and internal hostnames in evidence have been redacted",
            "",
        ]
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _select_relevant_questions(self) -> List[BusinessQuestion]:
        relevant = []
        for raw in BUSINESS_QUESTIONS:
            triggers = raw.get("triggered_by", [])
            if not triggers or any(
                t in self._seen_categories or t in self._seen_indicators
                for t in triggers
            ):
                relevant.append(BusinessQuestion(
                    question_id=raw["id"],
                    topic=raw["topic"],
                    question=raw["question"],
                    why=raw["why"],
                    follow_ups=raw.get("follow_up", []),
                    answer=self._context.get(raw["id"]),
                ))
        return relevant
