"""Application configuration loaded from environment variables."""

import os


BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEFAULT_PLACEHOLDER_SECRET = "northstar-local-lab-session-key-change-me"


def _parse_origins(raw: str) -> tuple[str, ...]:
    return tuple(o.strip().rstrip("/") for o in raw.split(",") if o.strip())


class Config:
    SECRET_KEY = os.environ.get("LAB_SECRET_KEY", DEFAULT_PLACEHOLDER_SECRET)
    DB_PATH = os.environ.get(
        "LAB_DB_PATH", os.path.join(BASE_DIR, "data", "store.db")
    )
    UPLOAD_FOLDER = os.environ.get(
        "LAB_UPLOAD_FOLDER", os.path.join(BASE_DIR, "uploads")
    )
    SAMPLE_FILES_FOLDER = os.path.join(BASE_DIR, "sample_files")
    DEFAULT_MODE = os.environ.get("LAB_MODE", "vulnerable").lower()
    if DEFAULT_MODE not in ("vulnerable", "secure"):
        DEFAULT_MODE = "vulnerable"
    ALLOW_MODE_HEADER = (
        os.environ.get("LAB_ALLOW_MODE_HEADER", "true").strip().lower() != "false"
    )
    CORS_ALLOWED_ORIGINS = _parse_origins(
        os.environ.get(
            "LAB_CORS_ALLOWED_ORIGINS",
            "http://127.0.0.1:8080,http://localhost:8080",
        )
    )
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 5 MB
