"""Chapter 02 (02-browser-security-model/07-iframes-and-framing-protections.md): Clickjacking.

- Mode A (vulnerable): Omits X-Frame-Options and CSP frame-ancestors headers so the page
  can be embedded in cross-origin iframes.
- Mode B (secure): Sets X-Frame-Options: DENY and Content-Security-Policy: frame-ancestors 'none'.
"""

from flask import Blueprint, make_response, render_template

from app.db import get_active_mode
from app.modules.base import ChapterModule

browser_sec_bp = Blueprint("ch02_browser_security", __name__)


def _apply_framing_headers(resp, mode: str):
    if mode == "secure":
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    return resp


@browser_sec_bp.route("/account/security", methods=["GET"])
def account_security():
    mode = get_active_mode()
    resp = make_response(render_template("account_security.html"))
    return _apply_framing_headers(resp, mode)


@browser_sec_bp.route("/lab/clickjacking-preview", methods=["GET"])
def clickjacking_preview():
    mode = get_active_mode()
    resp = make_response(render_template("account_security.html", preview=True))
    return _apply_framing_headers(resp, mode)


MODULE = ChapterModule(
    chapter_id="02-browser-security-model",
    title="Clickjacking & Framing Protections",
    blueprint=browser_sec_bp,
)
