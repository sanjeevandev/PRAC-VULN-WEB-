"""Chapter 10: File Handling module (Virtual Path Traversal & Controlled Inert Upload)."""

from flask import Blueprint
from app.modules.base import ChapterModule
from app.modules.ch10_file_handling.traversal import traversal_bp
from app.modules.ch10_file_handling.upload import upload_bp

file_handling_bp = Blueprint("ch10_file_handling", __name__)
file_handling_bp.register_blueprint(traversal_bp)
file_handling_bp.register_blueprint(upload_bp)

MODULE = ChapterModule(
    chapter_id="10-file-handling",
    title="File Security (Virtual Path Traversal & Inert Upload)",
    blueprint=file_handling_bp,
)
