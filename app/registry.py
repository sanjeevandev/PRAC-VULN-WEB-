"""Central vulnerability and chapter registry for Northstar Supply Co.

Maps all 34 actual chapter directories from:
https://github.com/harshdhamaniya/web-application-security

Status vocabulary is strictly honest:
- implementation_status: 'implemented' | 'partial' | 'planned' | 'not_applicable'
- verification_status:   'verified' | 'unverified' | 'not_applicable'
- secure_status:         'implemented' | 'partial' | 'planned' | 'not_applicable'
"""

from dataclasses import asdict, dataclass


VALID_IMPL_STATUSES = ("implemented", "partial", "planned", "not_applicable")
VALID_VERIFY_STATUSES = ("verified", "unverified", "not_applicable")
VALID_SECURE_STATUSES = ("implemented", "partial", "planned", "not_applicable")


@dataclass(frozen=True)
class VulnerabilityEntry:
    chapter_id: str
    name: str
    module_location: str
    endpoint: str
    implementation_status: str
    verification_status: str
    secure_status: str
    subtopic: str = ""
    notes: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# Complete 34-chapter registry aligned to harshdhamaniya/web-application-security.
# Existing Phase 2 SQL Injection implementation is wrapped by app/modules/ch07_injection/sqli.py.
# Blind SQL Injection and all subsequent chapters remain honestly marked 'planned' / 'unverified'.
REGISTRY: tuple[VulnerabilityEntry, ...] = (
    VulnerabilityEntry(
        chapter_id="00-prerequisites",
        name="Lab Environment & Prerequisites",
        module_location="app/config.py",
        endpoint="/api/health",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="not_applicable",
        subtopic="Docker, SQLite, local HTTP server",
        notes="Core Flask + SQLite runtime and Dockerfile/docker-compose.yml isolation.",
    ),
    VulnerabilityEntry(
        chapter_id="01-web-fundamentals",
        name="Core Storefront HTTP & REST Flows",
        module_location="app/routes/main.py",
        endpoint="/, /products, /api/products",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="not_applicable",
        subtopic="HTML forms, sessions, JSON API",
        notes="Baseline Northstar Supply Co. commercial storefront functionality.",
    ),
    VulnerabilityEntry(
        chapter_id="02-browser-security-model",
        name="Clickjacking (Framing Protections)",
        module_location="app/modules/ch02_browser_security/__init__.py",
        endpoint="/account/security, /lab/clickjacking-preview",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="07-iframes-and-framing-protections.md",
        notes="Mode A omits X-Frame-Options and frame-ancestors; Mode B sets X-Frame-Options: DENY and CSP frame-ancestors 'none'.",
    ),
    VulnerabilityEntry(
        chapter_id="03-authentication",
        name="Authentication Weaknesses (Password Reset & User Enumeration)",
        module_location="app/modules/ch03_authentication/__init__.py",
        endpoint="/api/auth/reset-request, /api/auth/reset-confirm",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="03-authentication/README.md",
        notes="Mode A exposes user enumeration and predictable reusable reset tokens; Mode B returns generic responses with SHA-256 hashed random single-use expiring tokens.",
    ),
    VulnerabilityEntry(
        chapter_id="04-session-management",
        name="Session Management Weaknesses",
        module_location="app/modules/ch04_session_management/__init__.py",
        endpoint="/api/session/issue, /api/session/info, /api/session/logout",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="04-session-management/README.md",
        notes="Mode A allows session fixation, omits HttpOnly/SameSite, and does not revoke server-side on logout; Mode B rotates ID, enforces HttpOnly/SameSite=Lax, and revokes on logout.",
    ),
    VulnerabilityEntry(
        chapter_id="05-authorization",
        name="Broken Access Control",
        module_location="app/modules/ch05_authorization/access_control.py",
        endpoint="/api/admin/metrics, /admin/reports",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="05-authorization/README.md",
        notes="Mode A checks authentication only (customers can reach admin metrics/reports); Mode B enforces role == 'admin' (403 otherwise).",
    ),
    VulnerabilityEntry(
        chapter_id="05-authorization",
        name="Insecure Direct Object Reference (IDOR)",
        module_location="app/modules/ch05_authorization/idor.py",
        endpoint="/api/orders/<id>, /orders/<id>",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="05-authorization/README.md",
        notes="Mode A allows authenticated users to read any synthetic order by ID; Mode B enforces owner-or-admin authorization (403 otherwise).",
    ),
    VulnerabilityEntry(
        chapter_id="06-input-handling",
        name="Input Validation & Encoding",
        module_location="app/modules/ch06_input_handling/",
        endpoint="/contact, /feedback, /search",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="Canonicalization, validation gaps",
    ),
    VulnerabilityEntry(
        chapter_id="07-injection",
        name="SQL Injection (Search, Category, Order Lookup, Login)",
        module_location="app/modules/ch07_injection/sqli.py",
        endpoint="/search, /products, /orders/lookup, /login, /api/products/search, /api/products, /api/orders/lookup, /api/auth/login",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="02-sql-injection.md",
        notes="Mode A uses unparameterized SQL queries with error output; Mode B uses parameterized queries and hashed passwords.",
    ),
    VulnerabilityEntry(
        chapter_id="07-injection",
        name="Blind SQL Injection",
        module_location="app/modules/ch07_injection/blind_sqli.py",
        endpoint="/api/orders/status, /orders/status",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="03-blind-sql-injection.md",
        notes="Boolean-based inference and bounded SQLite lab_sleep() (max 0.5s) in Mode A; parameterized query in Mode B.",
    ),
    VulnerabilityEntry(
        chapter_id="07-injection",
        name="Command Injection (Controlled Parser Simulation)",
        module_location="app/modules/ch07_injection/command_injection.py",
        endpoint="/api/tools/shipping-check, /tools/shipping-check",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="05-os-command-injection.md",
        notes="Safe parser simulation (no OS shell execution). Mode A parses chained separators; Mode B enforces strict allowlist regex.",
    ),
    VulnerabilityEntry(
        chapter_id="08-xss",
        name="Reflected XSS",
        module_location="app/modules/ch08_xss/__init__.py",
        endpoint="/lab/xss/reflected",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="02-reflected-xss.md",
        notes="Mode A renders raw HTML via Markup; Mode B uses Jinja2 auto-escaping and CSP header.",
    ),
    VulnerabilityEntry(
        chapter_id="08-xss",
        name="Stored XSS",
        module_location="app/modules/ch08_xss/__init__.py",
        endpoint="/lab/xss/stored, /api/lab/xss/comments",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="03-stored-xss.md",
        notes="Uses dedicated xss_comments SQLite table. Mode A renders raw HTML; Mode B auto-escapes + CSP header.",
    ),
    VulnerabilityEntry(
        chapter_id="08-xss",
        name="DOM-based XSS",
        module_location="app/modules/ch08_xss/__init__.py",
        endpoint="/lab/xss/dom",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="04-dom-xss.md",
        notes="Mode A assigns URL note/hash to innerHTML sink; Mode B uses safe textContent sink + CSP header.",
    ),
    VulnerabilityEntry(
        chapter_id="09-csrf",
        name="Cross-Site Request Forgery",
        module_location="app/modules/ch09_csrf/__init__.py",
        endpoint="/account/email, /api/account/email, /api/csrf-token",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="09-csrf/README.md",
        notes="Mode A omits CSRF token check on account email update; Mode B validates per-session token via hmac.compare_digest.",
    ),
    VulnerabilityEntry(
        chapter_id="10-file-handling",
        name="Path Traversal (Synthetic Virtual Filesystem)",
        module_location="app/modules/ch10_file_handling/traversal.py",
        endpoint="/api/files/read, /files/viewer",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="10-file-handling/README.md",
        notes="Operates strictly on in-memory VIRTUAL_FILES (no host file access). Mode A allows traversal to synthetic decoy; Mode B enforces allowlist.",
    ),
    VulnerabilityEntry(
        chapter_id="10-file-handling",
        name="File Upload (Controlled Inert Storage)",
        module_location="app/modules/ch10_file_handling/upload.py",
        endpoint="/api/files/upload, /api/files/uploads, /api/files/uploads/<name>",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="10-file-handling/README.md",
        notes="Never executes uploaded files; serves with octet-stream and nosniff. Mode A accepts unvalidated extensions; Mode B allowlists extensions, blocks double extensions, and UUID-renames.",
    ),
    VulnerabilityEntry(
        chapter_id="11-ssrf",
        name="Server-Side Request Forgery (Mock Internal Services)",
        module_location="app/modules/ch11_ssrf/__init__.py",
        endpoint="/api/integrations/preview, /internal/mock/status",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="11-ssrf/README.md",
        notes="In-process MOCK_SERVICES only (no outbound network requests). Mode A fetches mock internal hosts; Mode B enforces HTTPS allowlist.",
    ),
    VulnerabilityEntry(
        chapter_id="12-xml-and-xxe",
        name="XML & XXE",
        module_location="app/modules/ch12_xml_and_xxe/",
        endpoint="/api/import/xml (planned)",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="Synthetic XML invoice/catalog parser",
    ),
    VulnerabilityEntry(
        chapter_id="13-deserialization",
        name="Insecure Deserialization (Safe Structured State Simulation)",
        module_location="app/modules/ch13_deserialization/__init__.py",
        endpoint="/api/cart/import",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="13-deserialization/README.md",
        notes="Safe base64+JSON parser (no pickle/eval). Mode A trusts client-supplied role/discount/total_override; Mode B enforces strict schema and server-side totals.",
    ),
    VulnerabilityEntry(
        chapter_id="14-business-logic",
        name="Business Logic Flaws",
        module_location="app/modules/ch14_business_logic/",
        endpoint="/cart, /checkout",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="Price/quantity/discount tampering scenarios",
    ),
    VulnerabilityEntry(
        chapter_id="15-race-conditions",
        name="Race Conditions",
        module_location="app/modules/ch15_race_conditions/",
        endpoint="/api/coupons/redeem (planned)",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="Single-use coupon / inventory concurrency",
    ),
    VulnerabilityEntry(
        chapter_id="16-api-security",
        name="API Security (BOLA, BFLA, Mass Assignment, Exposure)",
        module_location="app/modules/ch16_api_security/__init__.py",
        endpoint="/api/v1/users/<id>, /api/v1/admin/users",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="16-api-security/README.md",
        notes="Independently testable BOLA, BFLA, mass assignment, and excessive data exposure in Mode A; enforced authz, DTO projection, and field allowlist in Mode B.",
    ),
    VulnerabilityEntry(
        chapter_id="17-oauth-and-oidc",
        name="OAuth 2.0 & OIDC (Simulated Provider)",
        module_location="app/modules/ch17_oauth_and_oidc/",
        endpoint="/oauth/* (planned)",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="Local synthetic OAuth flow comparison",
    ),
    VulnerabilityEntry(
        chapter_id="18-tokens-and-jwt",
        name="Tokens & JWT Security",
        module_location="app/modules/ch18_tokens_and_jwt/",
        endpoint="/api/auth/token (planned)",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="Signature verification, claims, expiration",
    ),
    VulnerabilityEntry(
        chapter_id="19-graphql",
        name="GraphQL API Security",
        module_location="app/modules/ch19_graphql/",
        endpoint="/api/graphql (planned)",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="Introspection, depth limits, field auth",
    ),
    VulnerabilityEntry(
        chapter_id="20-websockets",
        name="WebSocket Security",
        module_location="app/modules/ch20_websockets/",
        endpoint="/ws/support (planned)",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="Origin validation & message authorization",
    ),
    VulnerabilityEntry(
        chapter_id="21-http-desync",
        name="HTTP Request Smuggling / Desync Concepts",
        module_location="app/modules/ch21_http_desync/",
        endpoint="N/A (proxy topology lab)",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="Reverse proxy / framing configuration comparison",
    ),
    VulnerabilityEntry(
        chapter_id="22-caching-attacks",
        name="Web Caching & Cache Control",
        module_location="app/modules/ch22_caching_attacks/",
        endpoint="/products, /profile",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="Cache-Control headers and keyed responses",
    ),
    VulnerabilityEntry(
        chapter_id="23-client-side-advanced",
        name="Advanced Client-Side Security",
        module_location="app/modules/ch23_client_side_advanced/",
        endpoint="/dashboard, /search",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="DOM sinks, postMessage, storage handling",
    ),
    VulnerabilityEntry(
        chapter_id="24-misconfiguration",
        name="Security Misconfiguration",
        module_location="app/modules/ch24_misconfiguration/__init__.py",
        endpoint="/api/system/info",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="implemented",
        subtopic="24-misconfiguration/README.md",
        notes="Mode A exposes verbose synthetic diagnostics without hardening headers; Mode B returns minimal payload with nosniff, Referrer-Policy, and Cache-Control.",
    ),
    VulnerabilityEntry(
        chapter_id="25-cryptography",
        name="Cryptographic Weaknesses",
        module_location="app/modules/ch25_cryptography/",
        endpoint="/login, /api/auth/*",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="Weak vs strong password hashing & tokens",
    ),
    VulnerabilityEntry(
        chapter_id="26-cloud-and-modern-surfaces",
        name="Cloud & Container Surfaces (Simulated)",
        module_location="app/modules/ch26_cloud_surfaces/",
        endpoint="/api/metadata/mock (planned)",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="Synthetic mock metadata service only",
    ),
    VulnerabilityEntry(
        chapter_id="27-methodology",
        name="Testing Methodology",
        module_location="docs/methodology (planned)",
        endpoint="N/A",
        implementation_status="not_applicable",
        verification_status="not_applicable",
        secure_status="not_applicable",
        subtopic="Process chapter from reference repository",
    ),
    VulnerabilityEntry(
        chapter_id="28-reconnaissance",
        name="Reconnaissance & Discovery Surface",
        module_location="app/modules/ch28_reconnaissance/",
        endpoint="/robots.txt, /sitemap.xml (planned)",
        implementation_status="planned",
        verification_status="unverified",
        secure_status="planned",
        subtopic="Synthetic endpoints for local lab discovery",
    ),
    VulnerabilityEntry(
        chapter_id="29-burp-suite",
        name="HTTP Interception Compatibility",
        module_location="app/routes/api.py",
        endpoint="/, /api/*",
        implementation_status="implemented",
        verification_status="unverified",
        secure_status="not_applicable",
        subtopic="Standard HTTP/JSON request-response flows",
        notes="Uses plain HTTP forms, cookies, and JSON compatible with intercepting proxies. Manual proxy testing not yet logged as verified.",
    ),
    VulnerabilityEntry(
        chapter_id="30-automation-and-tooling",
        name="Automated Verification & Regression Tests",
        module_location="tests/",
        endpoint="/api/*",
        implementation_status="implemented",
        verification_status="verified",
        secure_status="not_applicable",
        subtopic="unittest regression suite",
    ),
    VulnerabilityEntry(
        chapter_id="31-source-code-review",
        name="Source Code Review Comparisons",
        module_location="app/modules/",
        endpoint="N/A",
        implementation_status="partial",
        verification_status="verified",
        secure_status="partial",
        subtopic="Mode A vs Mode B side-by-side implementations",
        notes="Available currently for Chapter 07 SQL Injection module.",
    ),
    VulnerabilityEntry(
        chapter_id="32-reporting",
        name="Reporting Templates",
        module_location="docs/reporting (planned)",
        endpoint="N/A",
        implementation_status="not_applicable",
        verification_status="not_applicable",
        secure_status="not_applicable",
        subtopic="Documentation chapter from reference repository",
    ),
    VulnerabilityEntry(
        chapter_id="33-secure-development",
        name="Secure Development Controls (Mode B)",
        module_location="app/modules/",
        endpoint="All Mode B endpoints",
        implementation_status="partial",
        verification_status="verified",
        secure_status="partial",
        subtopic="Parameterized queries, salted hashing, allowlists",
        notes="Mode B controls implemented and verified for Phase 1 & Phase 2 SQLi endpoints.",
    ),
)


def list_chapter_ids() -> list[str]:
    """Return unique ordered chapter identifiers across all 34 repository chapters."""
    seen = set()
    ordered = []
    for entry in REGISTRY:
        if entry.chapter_id not in seen:
            seen.add(entry.chapter_id)
            ordered.append(entry.chapter_id)
    return ordered


def get_chapter_entries(chapter_id: str) -> list[VulnerabilityEntry]:
    """Return all registry entries matching a chapter_id."""
    return [entry for entry in REGISTRY if entry.chapter_id == chapter_id]


def is_valid_chapter(chapter_id: str) -> bool:
    return chapter_id in set(list_chapter_ids())


def get_registry_summary() -> dict:
    """Return honest aggregate counts across the registry."""
    summary = {
        "total_entries": len(REGISTRY),
        "total_chapters": len(list_chapter_ids()),
        "implementation": {k: 0 for k in VALID_IMPL_STATUSES},
        "verification": {k: 0 for k in VALID_VERIFY_STATUSES},
        "secure": {k: 0 for k in VALID_SECURE_STATUSES},
    }
    for entry in REGISTRY:
        summary["implementation"][entry.implementation_status] += 1
        summary["verification"][entry.verification_status] += 1
        summary["secure"][entry.secure_status] += 1
    return summary


def export_registry() -> list[dict]:
    return [entry.to_dict() for entry in REGISTRY]
