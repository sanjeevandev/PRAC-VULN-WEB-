"""Chapter 10 (10-file-handling/README.md): Path Traversal (SYNTHETIC VIRTUAL FILESYSTEM).

IMPORTANT: Never reads from the host filesystem. All lookups operate exclusively
against the in-memory VIRTUAL_FILES dictionary using posixpath normalization.

- Mode A (vulnerable): Normalizes 'public/' + raw name without enforcing that the
  resolved virtual path stays inside 'public/'. Traversal such as '../config/lab-dummy.env'
  reads the synthetic decoy entry from memory.
- Mode B (secure): Rejects path separators/'..' and checks membership in the explicit
  PUBLIC_FILES allowlist.
"""

import posixpath
from flask import Blueprint, jsonify, render_template, request

from app.db import get_active_mode

traversal_bp = Blueprint("ch10_traversal", __name__)

VIRTUAL_FILES: dict[str, str] = {
    "public/catalog-2026.txt": (
        "Northstar Supply Co. — 2026 Catalog (Synthetic Virtual File)\n"
        "- Beacon Arc Desk Lamp ($129)\n"
        "- Timberline Monitor Riser ($89)\n"
    ),
    "public/warranty-policy.txt": (
        "Northstar Supply Co. — 2-Year Limited Hardware Warranty (Synthetic)\n"
    ),
    "public/dimensions-guide.txt": (
        "Recommended desk width: 48 inches. Riser clearance: 3.4 inches. (Synthetic)\n"
    ),
    "config/lab-dummy.env": (
        "LAB_SYNTHETIC_ENV_DECOY=NORTHSTAR_VIRTUAL_CONFIG_OK\n"
        "NOTE=Synthetic in-memory decoy file for Path Traversal education.\n"
    ),
}

PUBLIC_FILES = frozenset(
    name.removeprefix("public/") for name in VIRTUAL_FILES if name.startswith("public/")
)


def read_virtual_file(name: str, mode: str) -> tuple[dict, int]:
    if not name:
        return {"error": "missing_name", "mode": mode, "virtual_fs": True}, 400

    if mode == "secure":
        if "/" in name or "\\" in name or ".." in name or name not in PUBLIC_FILES:
            return (
                {
                    "error": "access_denied",
                    "message": "Only allowlisted public documents may be accessed.",
                    "mode": mode,
                    "virtual_fs": True,
                },
                403,
            )
        resolved = f"public/{name}"
        return (
            {
                "mode": mode,
                "virtual_fs": True,
                "path": resolved,
                "content": VIRTUAL_FILES[resolved],
            },
            200,
        )

    # Mode A: naive join + normpath without boundary containment check
    normalized_input = name.replace("\\", "/")
    resolved = posixpath.normpath(posixpath.join("public", normalized_input))
    if resolved not in VIRTUAL_FILES:
        return (
            {"error": "not_found", "resolved_path": resolved, "mode": mode, "virtual_fs": True},
            404,
        )

    return (
        {
            "mode": mode,
            "virtual_fs": True,
            "path": resolved,
            "content": VIRTUAL_FILES[resolved],
        },
        200,
    )


@traversal_bp.route("/api/files/read", methods=["GET"])
def api_read_file():
    name = request.args.get("name", "").strip()
    mode = get_active_mode()
    body, status = read_virtual_file(name, mode)
    return jsonify(body), status


@traversal_bp.route("/files/viewer", methods=["GET"])
def page_file_viewer():
    name = request.args.get("name", "").strip()
    mode = get_active_mode()
    result = None
    if name:
        result, _ = read_virtual_file(name, mode)
    return render_template(
        "file_viewer.html",
        name=name,
        public_files=sorted(PUBLIC_FILES),
        result=result,
    )
