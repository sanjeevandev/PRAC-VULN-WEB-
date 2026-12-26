"""Chapter 10 (10-file-handling/README.md): File Upload (CONTROLLED INERT STORAGE).

IMPORTANT: Uploaded files are NEVER executed. All files are stored inside the
configured UPLOAD_FOLDER using basename-only safety and served exclusively as
inert downloads with Content-Type: application/octet-stream and nosniff.

- Mode A (vulnerable): Accepts unvalidated file extensions (e.g. .php, .sh, .html, .svg)
  and keeps the original filename without UUID renaming or size/type validation.
- Mode B (secure): Enforces extension allowlist (.txt, .pdf, .png, .jpg), forbids double
  extensions, checks a 1 MB size limit, and renames files to a random UUID.
"""

import os
import uuid
from flask import Blueprint, current_app, jsonify, make_response, request, send_from_directory
from werkzeug.utils import secure_filename

from app.db import get_active_mode

upload_bp = Blueprint("ch10_upload", __name__)

ALLOWED_EXTENSIONS = frozenset({".txt", ".pdf", ".png", ".jpg"})
ALLOWED_MIME_BY_EXT = {
    ".txt": frozenset({"text/plain", "application/octet-stream"}),
    ".pdf": frozenset({"application/pdf"}),
    ".png": frozenset({"image/png"}),
    ".jpg": frozenset({"image/jpeg"}),
}
MAX_SECURE_BYTES = 1 * 1024 * 1024  # 1 MB


def _list_stored_uploads() -> list[str]:
    folder = current_app.config["UPLOAD_FOLDER"]
    os.makedirs(folder, exist_ok=True)
    return sorted(
        f for f in os.listdir(folder) if not f.startswith(".") and os.path.isfile(os.path.join(folder, f))
    )


@upload_bp.route("/api/files/uploads", methods=["GET"])
def api_list_uploads():
    return jsonify({"mode": get_active_mode(), "files": _list_stored_uploads()})


def save_validated_upload(uploaded, folder: str, mode: str) -> tuple[dict, int]:
    """Validate and save an uploaded file strictly inside folder as inert bytes."""
    if not uploaded or not uploaded.filename:
        return {"error": "missing_file", "mode": mode}, 400

    original_name = os.path.basename(uploaded.filename.replace("\\", "/"))
    raw_bytes = uploaded.read()
    size_bytes = len(raw_bytes)
    os.makedirs(folder, exist_ok=True)

    if mode == "secure":
        if size_bytes > MAX_SECURE_BYTES:
            return {"error": "file_too_large", "mode": mode}, 400

        safe_original = secure_filename(original_name)
        lower_name = safe_original.lower()
        parts = lower_name.split(".")
        if len(parts) != 2:
            return {"error": "invalid_filename_or_double_extension", "mode": mode}, 400

        ext = f".{parts[1]}"
        if ext not in ALLOWED_EXTENSIONS:
            return {"error": "extension_not_allowed", "mode": mode, "ext": ext}, 400

        declared_mime = (uploaded.mimetype or "").lower().strip()
        if declared_mime and declared_mime not in ALLOWED_MIME_BY_EXT[ext]:
            return (
                {
                    "error": "mime_type_mismatch",
                    "mode": mode,
                    "ext": ext,
                    "mimetype": declared_mime,
                },
                400,
            )

        stored_name = f"{uuid.uuid4().hex}{ext}"
        with open(os.path.join(folder, stored_name), "wb") as fh:
            fh.write(raw_bytes)

        return (
            {
                "status": "uploaded",
                "mode": mode,
                "inert_storage": True,
                "original_name": safe_original,
                "stored_name": stored_name,
                "size_bytes": size_bytes,
            },
            201,
        )

    # Mode A: accepts unvalidated extension & keeps original basename (stored inertly)
    stored_name = original_name or f"upload-{uuid.uuid4().hex[:8]}"
    dest = os.path.join(folder, stored_name)
    if os.path.commonpath([os.path.abspath(folder), os.path.abspath(dest)]) != os.path.abspath(folder):
        return {"error": "invalid_path", "mode": mode}, 400

    with open(dest, "wb") as fh:
        fh.write(raw_bytes)

    return (
        {
            "status": "uploaded",
            "mode": mode,
            "inert_storage": True,
            "warning": "unvalidated_upload",
            "original_name": original_name,
            "stored_name": stored_name,
            "size_bytes": size_bytes,
        },
        201,
    )


@upload_bp.route("/api/files/upload", methods=["POST"])
def api_upload_file():
    mode = get_active_mode()
    uploaded = request.files.get("file")
    folder = current_app.config["UPLOAD_FOLDER"]
    body, status = save_validated_upload(uploaded, folder, mode)
    return jsonify(body), status


@upload_bp.route("/api/files/uploads/<path:name>", methods=["GET"])
def api_download_upload(name: str):
    folder = current_app.config["UPLOAD_FOLDER"]
    base_name = os.path.basename(name.replace("\\", "/"))
    full_path = os.path.join(folder, base_name)
    if not os.path.isfile(full_path):
        return jsonify({"error": "not_found"}), 404

    resp = make_response(
        send_from_directory(
            folder,
            base_name,
            as_attachment=True,
            mimetype="application/octet-stream",
        )
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp
