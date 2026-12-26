"""Public storefront routes: home, catalogue, search, contact, feedback, lab controls."""

from datetime import datetime, timezone
from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)

from app.db import (
    get_active_chapter,
    get_active_mode,
    get_db,
    reset_database,
    set_active_chapter,
    set_active_mode,
)
from app.registry import (
    REGISTRY,
    get_registry_summary,
    is_valid_chapter,
    list_chapter_ids,
)
from app.queries import (
    ALLOWED_CATEGORIES,
    filter_products_by_category,
    search_products,
)

main_bp = Blueprint("main", __name__)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@main_bp.route("/")
def index():
    db = get_db()
    featured = db.execute(
        "SELECT * FROM products WHERE featured = 1 ORDER BY id ASC LIMIT 4"
    ).fetchall()
    return render_template(
        "index.html",
        featured_products=featured,
        categories=ALLOWED_CATEGORIES,
    )


@main_bp.route("/products")
def products():
    category = request.args.get("category", "").strip()
    mode = get_active_mode()
    items, db_error = filter_products_by_category(category, mode)
    return render_template(
        "products.html",
        products=items,
        categories=ALLOWED_CATEGORIES,
        selected_category=category,
        db_error=db_error,
    )


@main_bp.route("/products/<int:product_id>", methods=["GET", "POST"])
def product_detail(product_id: int):
    db = get_db()
    product = db.execute(
        "SELECT * FROM products WHERE id = ?", (product_id,)
    ).fetchone()
    if not product:
        return render_template("404.html"), 404

    if request.method == "POST":
        author = request.form.get("author_name", "").strip() or "Anonymous Customer"
        rating_raw = request.form.get("rating", "5")
        comment = request.form.get("comment", "").strip()
        try:
            rating = max(1, min(5, int(rating_raw)))
        except ValueError:
            rating = 5
        if comment:
            db.execute(
                "INSERT INTO reviews (product_id, user_id, author_name, rating, comment, created_at) "
                "VALUES (?, NULL, ?, ?, ?, ?)",
                (product_id, author, rating, comment, _now_iso()),
            )
            db.commit()
            flash("Thank you! Your review has been posted.", "success")
            return redirect(url_for("main.product_detail", product_id=product_id))

    reviews = db.execute(
        "SELECT * FROM reviews WHERE product_id = ? ORDER BY created_at DESC, id DESC",
        (product_id,),
    ).fetchall()
    return render_template("product_detail.html", product=product, reviews=reviews)


@main_bp.route("/search")
def search():
    q = request.args.get("q", "").strip()
    mode = get_active_mode()
    results = []
    db_error = None
    if q:
        results, db_error = search_products(q, mode)
    return render_template(
        "search.html",
        query=q,
        results=results,
        db_error=db_error,
    )


@main_bp.route("/contact", methods=["GET", "POST"])
def contact():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        subject = request.form.get("subject", "").strip()
        message = request.form.get("message", "").strip()
        if not (name and email and subject and message):
            flash("Please complete all fields before submitting.", "error")
        else:
            db = get_db()
            db.execute(
                "INSERT INTO contact_messages (name, email, subject, message, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (name, email, subject, message, _now_iso()),
            )
            db.commit()
            flash("Your message has been sent to our support team.", "success")
            return redirect(url_for("main.contact"))
    return render_template("contact.html")


@main_bp.route("/feedback", methods=["GET", "POST"])
def feedback():
    db = get_db()
    if request.method == "POST":
        author = request.form.get("author_name", "").strip() or "Store Visitor"
        product_id_raw = request.form.get("product_id", "1")
        rating_raw = request.form.get("rating", "5")
        comment = request.form.get("comment", "").strip()
        try:
            product_id = int(product_id_raw)
        except ValueError:
            product_id = 1
        try:
            rating = max(1, min(5, int(rating_raw)))
        except ValueError:
            rating = 5
        if comment:
            db.execute(
                "INSERT INTO reviews (product_id, user_id, author_name, rating, comment, created_at) "
                "VALUES (?, NULL, ?, ?, ?, ?)",
                (product_id, author, rating, comment, _now_iso()),
            )
            db.commit()
            flash("Feedback recorded. Thank you!", "success")
            return redirect(url_for("main.feedback"))

    product_list = db.execute("SELECT id, name FROM products ORDER BY name ASC").fetchall()
    recent_reviews = db.execute(
        "SELECT r.*, p.name AS product_name FROM reviews r "
        "JOIN products p ON p.id = r.product_id "
        "ORDER BY r.id DESC LIMIT 20"
    ).fetchall()
    return render_template(
        "feedback.html",
        products=product_list,
        reviews=recent_reviews,
    )


@main_bp.route("/lab/mode", methods=["POST"])
def switch_mode():
    target_mode = request.form.get("mode", "").strip().lower()
    if target_mode in ("vulnerable", "secure"):
        set_active_mode(target_mode)
        label = "Mode A (Vulnerable)" if target_mode == "vulnerable" else "Mode B (Secure)"
        flash(f"Environment switched to {label}.", "info")
    next_url = request.form.get("next") or request.referrer or url_for("main.index")
    return redirect(next_url)


@main_bp.route("/lab/reset", methods=["POST"])
def reset_lab():
    reset_database(current_app)
    flash("Synthetic lab database has been reset to its default state.", "success")
    return redirect(url_for("main.index"))


@main_bp.route("/lab/registry")
def lab_registry():
    return render_template(
        "registry.html",
        entries=REGISTRY,
        chapter_ids=list_chapter_ids(),
        summary=get_registry_summary(),
    )


@main_bp.route("/lab/chapter", methods=["POST"])
def switch_chapter():
    chapter_id = request.form.get("chapter_id", "").strip()
    if is_valid_chapter(chapter_id):
        set_active_chapter(chapter_id)
        flash(
            f"Active learning chapter highlighted: {chapter_id}. "
            "Implemented modules remain available.",
            "info",
        )
    else:
        flash(f"Unknown chapter identifier: {chapter_id}", "error")
    next_url = request.form.get("next") or url_for("main.lab_registry")
    return redirect(next_url)
