"""Authentication, registration, dashboard, and profile routes."""

from datetime import datetime, timezone
from flask import (
    Blueprint,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import generate_password_hash

from app.db import get_active_mode, get_db
from app.services.auth_service import authenticate_user

auth_bp = Blueprint("auth", __name__)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        email = request.form.get("email", "").strip().lower()
        full_name = request.form.get("full_name", "").strip()
        password = request.form.get("password", "")

        if not (username and email and full_name and password):
            flash("All fields are required to create an account.", "error")
            return render_template("register.html")

        db = get_db()
        existing = db.execute(
            "SELECT id FROM users WHERE email = ? OR username = ?",
            (email, username),
        ).fetchone()
        if existing:
            flash("An account with that email or username already exists.", "error")
            return render_template("register.html")

        pw_hash = generate_password_hash(password)
        cur = db.execute(
            """
            INSERT INTO users
            (username, email, full_name, role, department, phone, shipping_address,
             password_plain, password_hash, created_at)
            VALUES (?, ?, ?, 'customer', 'Customer', '', '', ?, ?, ?)
            """,
            (username, email, full_name, password, pw_hash, _now_iso()),
        )
        db.commit()
        session["user_id"] = cur.lastrowid
        flash("Welcome to Northstar Supply Co.! Your account is ready.", "success")
        return redirect(url_for("auth.dashboard"))

    return render_template("register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    db_error = None
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        mode = get_active_mode()

        user, db_error = authenticate_user(email, password, mode)
        if user:
            session.pop("csrf_token", None)
            session["user_id"] = user["id"]
            flash(f"Signed in as {user['full_name']}.", "success")
            return redirect(url_for("auth.dashboard"))
        if not db_error:
            flash("Invalid email or password.", "error")

    return render_template("login.html", db_error=db_error)


@auth_bp.route("/logout")
def logout():
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("main.index"))


@auth_bp.route("/dashboard")
def dashboard():
    user_id = session.get("user_id")
    if not user_id:
        return redirect(url_for("auth.login"))
    db = get_db()
    orders = db.execute(
        "SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC",
        (user_id,),
    ).fetchall()
    return render_template("dashboard.html", orders=orders)


@auth_bp.route("/profile", methods=["GET", "POST"])
def profile():
    user_id = session.get("user_id")
    if not user_id:
        return redirect(url_for("auth.login"))

    db = get_db()
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        phone = request.form.get("phone", "").strip()
        shipping_address = request.form.get("shipping_address", "").strip()
        if full_name:
            db.execute(
                "UPDATE users SET full_name = ?, phone = ?, shipping_address = ? WHERE id = ?",
                (full_name, phone, shipping_address, user_id),
            )
            db.commit()
            flash("Profile details updated.", "success")
        return redirect(url_for("auth.profile"))

    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return render_template("profile.html", profile_user=user)
