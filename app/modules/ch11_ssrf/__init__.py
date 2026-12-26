"""Chapter 11 (11-ssrf/README.md): Server-Side Request Forgery (MOCK INTERNAL SERVICES ONLY).

IMPORTANT: This module NEVER makes real outbound network requests.
All URL fetches are dispatched exclusively against the in-process MOCK_SERVICES dict.

- Mode A (vulnerable): Dispatches any URL present in MOCK_SERVICES, including mock
  internal endpoints and redirects from partner URLs to mock internal hosts.
- Mode B (secure): Requires https scheme, no user-info credentials, default port (None/443),
  normalized host in ALLOWED_PARTNER_HOSTS, and re-validates redirect destinations.
"""

from urllib.parse import urlparse
from flask import Blueprint, jsonify, request

from app.db import get_active_mode
from app.modules.base import ChapterModule

ssrf_bp = Blueprint("ch11_ssrf", __name__)

ALLOWED_PARTNER_HOSTS = frozenset({"cdn.partner.example"})

MOCK_SERVICES: dict[str, dict] = {
    "https://cdn.partner.example/badge.json": {
        "service": "partner-badge-cdn",
        "scope": "public",
        "payload": {"label": "Northstar Authorized Dealer", "version": "2026"},
    },
    "https://cdn.partner.example/redirect-internal": {
        "service": "partner-redirect",
        "scope": "public",
        "redirect_to": "http://mock-inventory.internal/status",
    },
    "http://mock-inventory.internal/status": {
        "service": "mock-inventory-internal",
        "scope": "internal",
        "payload": {"warehouse": "east-annex", "pending_restock": 14, "synthetic": True},
    },
    "http://mock-metadata.internal/latest/meta-data": {
        "service": "mock-metadata-internal",
        "scope": "internal",
        "payload": {"instance_id": "i-synthetic-lab-0001", "role": "lab-mock-only"},
    },
}


def _is_allowed_partner_url(url: str) -> tuple[bool, str]:
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").rstrip(".").lower()

    if parsed.username is not None or parsed.password is not None:
        return False, ""
    if scheme != "https":
        return False, ""
    if parsed.port not in (None, 443):
        return False, ""
    if host not in ALLOWED_PARTNER_HOSTS:
        return False, ""

    path = parsed.path or "/"
    normalized = f"https://{host}{path}"
    if parsed.query:
        normalized = f"{normalized}?{parsed.query}"
    return True, normalized


@ssrf_bp.route("/internal/mock/status", methods=["GET"])
def internal_mock_status():
    return jsonify(
        {
            "service": "northstar-mock-internal-registry",
            "synthetic": True,
            "available_mock_hosts": sorted(MOCK_SERVICES.keys()),
        }
    )


@ssrf_bp.route("/api/integrations/preview", methods=["POST"])
def api_integration_preview():
    payload = request.get_json(silent=True) or {}
    target_url = str(payload.get("url", "")).strip()
    mode = get_active_mode()

    if not target_url:
        return jsonify({"error": "missing_url", "mode": mode, "mock_only": True}), 400

    lookup_url = target_url
    if mode == "secure":
        allowed, normalized = _is_allowed_partner_url(target_url)
        if not allowed:
            return (
                jsonify(
                    {
                        "error": "blocked_destination",
                        "message": "Only allowlisted HTTPS partner hosts on default port are permitted.",
                        "mode": mode,
                        "mock_only": True,
                    }
                ),
                403,
            )
        lookup_url = normalized

    # Resolve in-process mock entry (with single-hop redirect handling)
    service_data = MOCK_SERVICES.get(lookup_url)
    if not service_data:
        return (
            jsonify(
                {
                    "error": "mock_service_not_found",
                    "message": "No real outbound requests are performed in this lab.",
                    "mode": mode,
                    "mock_only": True,
                }
            ),
            404,
        )

    redirect_to = service_data.get("redirect_to")
    if redirect_to:
        if mode == "secure":
            allowed_redir, normalized_redir = _is_allowed_partner_url(redirect_to)
            if not allowed_redir:
                return (
                    jsonify(
                        {
                            "error": "blocked_redirect_destination",
                            "message": "Redirect destination is not in the partner allowlist.",
                            "mode": mode,
                            "mock_only": True,
                        }
                    ),
                    403,
                )
            lookup_url = normalized_redir
        else:
            lookup_url = redirect_to

        service_data = MOCK_SERVICES.get(lookup_url)
        if not service_data:
            return jsonify({"error": "mock_service_not_found", "mode": mode, "mock_only": True}), 404

    return jsonify(
        {
            "mode": mode,
            "mock_only": True,
            "fetched_url": lookup_url,
            "scope": service_data["scope"],
            "service": service_data["service"],
            "data": service_data["payload"],
        }
    )


MODULE = ChapterModule(
    chapter_id="11-ssrf",
    title="SSRF (In-Process Mock Internal Services)",
    blueprint=ssrf_bp,
)
