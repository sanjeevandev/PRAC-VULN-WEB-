"""Chapter 07 (05-os-command-injection.md): Command Injection (CONTROLLED SIMULATION).

IMPORTANT: This module is a SAFE PARSER SIMULATION.
It NEVER invokes os.system, subprocess, popen, eval, or any operating-system shell.
All command outputs are static synthetic strings from a fixed dictionary.

- Mode A (vulnerable simulation): Concatenates input into a simulated command string and
  splits on shell separators (';', '&&', '|') to demonstrate how unvalidated metacharacters
  lead to unintended chained command parsing.
- Mode B (secure): Enforces a strict allowlist regex on the tracking code before processing.
"""

import re
from flask import Blueprint, jsonify, render_template, request

from app.db import get_active_mode

cmd_inj_bp = Blueprint("ch07_command_injection", __name__)

_TRACKING_ALLOWLIST = re.compile(r"^[A-Za-z0-9\-]{4,24}$")
_SEPARATOR_RE = re.compile(r"(?:;|&&|\|\||\|)")

_SIMULATED_OUTPUTS = {
    "id": "uid=1000(labuser) gid=1000(labuser) groups=1000(labuser) [SIMULATED]",
    "whoami": "labuser [SIMULATED]",
    "pwd": "/app [SIMULATED]",
    "ls": "app/  sample_files/  uploads/  run.py [SIMULATED]",
}


def _simulate_carrier_check(tracking_code: str, mode: str) -> tuple[dict, int]:
    if not tracking_code:
        return {"error": "missing_tracking_code", "mode": mode, "simulation": True}, 400

    if mode == "secure":
        if not _TRACKING_ALLOWLIST.fullmatch(tracking_code):
            return (
                {
                    "error": "invalid_tracking_code",
                    "message": "Tracking code may only contain letters, digits, and hyphens (4-24 chars).",
                    "mode": mode,
                    "simulation": True,
                },
                400,
            )
        return (
            {
                "mode": mode,
                "simulation": True,
                "injected": False,
                "command": f"carrier-status --code {tracking_code}",
                "parsed_commands": [f"carrier-status --code {tracking_code}"],
                "output": f"Shipment {tracking_code}: In transit — Hub Portland (synthetic).",
            },
            200,
        )

    # Mode A: simulated command string concatenation + metacharacter parsing
    raw_cmd = f"carrier-status --code {tracking_code}"
    parts = [p.strip() for p in _SEPARATOR_RE.split(raw_cmd) if p.strip()]
    extra_parts = parts[1:]
    injected = len(extra_parts) > 0

    outputs = [f"Shipment {parts[0].replace('carrier-status --code ', '').strip()}: Lookup queued (synthetic)."]
    for part in extra_parts:
        first_token = part.split()[0].lower() if part.split() else ""
        if first_token in _SIMULATED_OUTPUTS:
            outputs.append(_SIMULATED_OUTPUTS[first_token])
        else:
            outputs.append(f"[SIMULATED] Parsed unexpected command token: {first_token or part}")

    return (
        {
            "mode": mode,
            "simulation": True,
            "injected": injected,
            "command": raw_cmd,
            "parsed_commands": parts,
            "output": "\n".join(outputs),
        },
        200,
    )


@cmd_inj_bp.route("/api/tools/shipping-check", methods=["POST"])
def api_shipping_check():
    payload = request.get_json(silent=True) or {}
    code = str(payload.get("tracking_code", "") or request.form.get("tracking_code", "")).strip()
    mode = get_active_mode()
    body, status = _simulate_carrier_check(code, mode)
    return jsonify(body), status


@cmd_inj_bp.route("/tools/shipping-check", methods=["GET", "POST"])
def page_shipping_check():
    mode = get_active_mode()
    result = None
    code = ""
    if request.method == "POST":
        code = request.form.get("tracking_code", "").strip()
        result, _ = _simulate_carrier_check(code, mode)
    return render_template("shipping_check.html", tracking_code=code, result=result)
