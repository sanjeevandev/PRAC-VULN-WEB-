"""Chapter 24 (24-misconfiguration/README.md): Security Misconfiguration module.

- Mode A (vulnerable): Exposes verbose synthetic diagnostic details (framework/Python versions,
  active mode, cookie flags, DB backend type) and omits defensive response headers.
- Mode B (secure): Returns minimal status payload and sets X-Content-Type-Options,
  Referrer-Policy, and Cache-Control headers.
"""

import importlib.metadata
import platform
from flask import Blueprint, current_app, jsonify, make_response

from app.db import get_active_mode
from app.modules.base import ChapterModule

misconfig_bp = Blueprint("ch24_misconfiguration", __name__)


@misconfig_bp.route("/api/system/info", methods=["GET"])
def api_system_info():
    mode = get_active_mode()
    if mode == "secure":
        resp = make_response(jsonify({"status": "ok"}))
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # Mode A: verbose diagnostic disclosure with missing hardening headers
    return jsonify(
        {
            "status": "ok",
            "mode": mode,
            "framework": f"Flask {importlib.metadata.version('flask')}",
            "python_version": platform.python_version(),
            "database_backend": "sqlite3",
            "session_cookie_httponly": bool(current_app.config.get("SESSION_COOKIE_HTTPONLY")),
            "debug_enabled": bool(current_app.debug),
            "synthetic_warning": "verbose_diagnostic_endpoint",
        }
    )


MODULE = ChapterModule(
    chapter_id="24-misconfiguration",
    title="Security Misconfiguration",
    blueprint=misconfig_bp,
)
