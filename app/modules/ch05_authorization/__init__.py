"""Chapter 05: Authorization module (Broken Access Control & IDOR)."""

from flask import Blueprint
from app.modules.base import ChapterModule
from app.modules.ch05_authorization.access_control import access_control_bp
from app.modules.ch05_authorization.idor import idor_bp

authz_bp = Blueprint("ch05_authorization", __name__)
authz_bp.register_blueprint(access_control_bp)
authz_bp.register_blueprint(idor_bp)

MODULE = ChapterModule(
    chapter_id="05-authorization",
    title="Broken Access Control & IDOR",
    blueprint=authz_bp,
)
