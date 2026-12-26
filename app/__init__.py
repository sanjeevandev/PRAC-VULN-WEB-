"""Northstar Supply Co. Flask application factory."""

import warnings
from flask import Flask, request, session

from app.config import Config, DEFAULT_PLACEHOLDER_SECRET
from app.db import close_db, get_active_chapter, get_active_mode, get_db, init_db
from app.modules import register_modules
from app.registry import get_chapter_entries


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    if (
        app.config.get("SECRET_KEY") == DEFAULT_PLACEHOLDER_SECRET
        and not app.config.get("TESTING")
    ):
        warnings.warn(
            "Using default placeholder LAB_SECRET_KEY. Set a unique LAB_SECRET_KEY "
            "environment variable for any shared or non-development lab environment.",
            RuntimeWarning,
            stacklevel=2,
        )

    init_db(app)
    app.teardown_appcontext(close_db)

    from app.routes.main import main_bp
    from app.routes.auth import auth_bp
    from app.routes.shop import shop_bp
    from app.routes.admin import admin_bp
    from app.routes.api import api_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(shop_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(api_bp, url_prefix="/api")

    register_modules(app)

    @app.after_request
    def apply_mode_headers_and_cors(response):
        mode = get_active_mode()
        origin = request.headers.get("Origin", "").strip().rstrip("/")

        # Dynamic CORS handling for /api/*
        if request.path.startswith("/api/"):
            if mode == "vulnerable":
                # Preserve Mode A permissive CORS demonstration
                response.headers["Access-Control-Allow-Origin"] = "*"
                response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Lab-Mode, X-CSRF-Token"
                response.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, PUT, DELETE, OPTIONS"
            elif origin:
                allowed = set(app.config.get("CORS_ALLOWED_ORIGINS", ()))
                if origin in allowed:
                    response.headers["Access-Control-Allow-Origin"] = origin
                    response.headers["Vary"] = "Origin"
                    response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Lab-Mode, X-CSRF-Token"
                    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, PUT, DELETE, OPTIONS"

        # Global baseline Mode B security headers (preserve module-specific CSP headers)
        if mode == "secure":
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("X-Frame-Options", "DENY")
            response.headers.setdefault(
                "Referrer-Policy", "strict-origin-when-cross-origin"
            )
            if not request.path.startswith("/static/"):
                response.headers.setdefault("Cache-Control", "no-store")

        return response

    @app.context_processor
    def inject_globals():
        user = None
        cart_count = 0
        user_id = session.get("user_id")
        if user_id:
            db = get_db()
            user = db.execute(
                "SELECT id, username, email, full_name, role, department, phone, shipping_address "
                "FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if user:
                row = db.execute(
                    "SELECT COALESCE(SUM(quantity), 0) AS total FROM cart_items WHERE user_id = ?",
                    (user_id,),
                ).fetchone()
                cart_count = row["total"] if row else 0
        active_chapter = get_active_chapter()
        return {
            "current_user": user,
            "cart_count": cart_count,
            "lab_mode": get_active_mode(),
            "active_chapter": active_chapter,
            "active_chapter_entries": get_chapter_entries(active_chapter),
        }

    return app
