"""Chapter 07: Injection module package.

Contains:
- Phase 2 SQL Injection adapter (app/modules/ch07_injection/sqli.py)
- Phase 3 Blind SQL Injection blueprint (app/modules/ch07_injection/blind_sqli.py)
- Batch 3 Command Injection simulation blueprint (app/modules/ch07_injection/command_injection.py)
"""

from flask import Blueprint
from app.modules.base import ChapterModule
from app.modules.ch07_injection.blind_sqli import blind_sqli_bp
from app.modules.ch07_injection.command_injection import cmd_inj_bp

ch07_bp = Blueprint("ch07_injection", __name__)
ch07_bp.register_blueprint(blind_sqli_bp)
ch07_bp.register_blueprint(cmd_inj_bp)

MODULE = ChapterModule(
    chapter_id="07-injection",
    title="Injection (SQLi, Blind SQLi, Simulated Command Injection)",
    blueprint=ch07_bp,
)
