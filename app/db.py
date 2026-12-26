"""SQLite database initialization, seeding, mode storage, and reset helpers."""

import os
import sqlite3
import time
from datetime import datetime, timezone
from flask import current_app, g
from werkzeug.security import generate_password_hash


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS lab_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'customer',
    department TEXT DEFAULT 'Customer',
    phone TEXT DEFAULT '',
    shipping_address TEXT DEFAULT '',
    password_plain TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sku TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    price REAL NOT NULL,
    stock INTEGER NOT NULL DEFAULT 0,
    rating REAL NOT NULL DEFAULT 4.5,
    short_desc TEXT NOT NULL,
    description TEXT NOT NULL,
    specs TEXT NOT NULL,
    image_key TEXT NOT NULL,
    featured INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL,
    user_id INTEGER,
    author_name TEXT NOT NULL,
    rating INTEGER NOT NULL,
    comment TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE IF NOT EXISTS cart_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    quantity INTEGER NOT NULL DEFAULT 1,
    UNIQUE(user_id, product_id),
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_ref TEXT UNIQUE NOT NULL,
    user_id INTEGER NOT NULL,
    total_amount REAL NOT NULL,
    status TEXT NOT NULL,
    shipping_address TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS order_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    product_name TEXT NOT NULL,
    unit_price REAL NOT NULL,
    quantity INTEGER NOT NULL,
    FOREIGN KEY (order_id) REFERENCES orders(id),
    FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE IF NOT EXISTS contact_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    subject TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    file_size TEXT NOT NULL,
    uploaded_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS internal_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    note_code TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    classification TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS xss_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    author_name TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS password_resets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token_value TEXT NOT NULL,
    is_hashed INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS lab_sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
"""


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _bounded_lab_sleep(seconds) -> int:
    """Safe bounded SQLite delay helper for Blind SQLi education (max 0.5s)."""
    try:
        delay = float(seconds)
    except (TypeError, ValueError):
        return 0
    delay = max(0.0, min(delay, 0.5))
    time.sleep(delay)
    return 1


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        db_path = current_app.config["DB_PATH"]
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.create_function("lab_sleep", 1, _bounded_lab_sleep)
        g.db = conn
    return g.db


def close_db(exception=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def _seed_data(conn: sqlite3.Connection, default_mode: str = "vulnerable") -> None:
    now = _now_iso()

    conn.execute(
        "INSERT OR IGNORE INTO lab_settings (key, value) VALUES ('mode', ?)",
        (default_mode,),
    )
    conn.execute(
        "INSERT OR IGNORE INTO lab_settings (key, value) VALUES ('active_chapter', '07-injection')"
    )

    users = [
        (
            "admin",
            "admin@northstar.local",
            "Maya Chen",
            "admin",
            "Store Operations",
            "555-0100",
            "100 Harbor Way, Suite 400, Portland, OR",
            "NorthstarAdmin!2026",
            generate_password_hash("NorthstarAdmin!2026"),
            now,
        ),
        (
            "alex",
            "alex@northstar.local",
            "Alex Rivera",
            "customer",
            "Customer",
            "555-0142",
            "482 Alder Street, Apt 3B, Seattle, WA",
            "customer123",
            generate_password_hash("customer123"),
            now,
        ),
        (
            "jordan",
            "jordan@northstar.local",
            "Jordan Patel",
            "customer",
            "Customer",
            "555-0198",
            "719 Cedar Avenue, Austin, TX",
            "workspace2026",
            generate_password_hash("workspace2026"),
            now,
        ),
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO users
        (username, email, full_name, role, department, phone, shipping_address,
         password_plain, password_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        users,
    )

    products = [
        (
            "NS-LGT-01",
            "Beacon Arc Desk Lamp",
            "Lighting",
            129.00,
            24,
            4.8,
            "Dimmable aluminum task lamp with warm-to-cool color tuning.",
            "Precision-machined anodized aluminum desk lamp featuring stepless dimming, a weighted steel base, and three preset color temperatures for long studio sessions.",
            "CRI 95+ | 2700K-5000K | 12W LED | USB-C powered",
            "lamp",
            1,
        ),
        (
            "NS-DSK-02",
            "Timberline Monitor Riser",
            "Desk",
            89.00,
            18,
            4.7,
            "Solid walnut shelf elevating dual displays with cable channel.",
            "Hand-finished American walnut riser that lifts monitors to an ergonomic eye level while creating open storage below for keyboards and notebooks.",
            "42 in x 9 in x 4.2 in | Max load 60 lb | Matte oil finish",
            "riser",
            1,
        ),
        (
            "NS-AUD-03",
            "Fieldwork Studio Headphones",
            "Audio",
            199.00,
            15,
            4.6,
            "Closed-back reference headphones with memory foam pads.",
            "Balanced acoustic tuning designed for quiet offices and editing suites. Includes detachable braided cables and a structured travel pouch.",
            "40 mm dynamic drivers | 32 Ohm | 3.5 mm + 6.35 mm adapter",
            "headphones",
            1,
        ),
        (
            "NS-ACC-04",
            " Meridian Mechanical Keyboard",
            "Accessories",
            159.00,
            31,
            4.9,
            "75% hot-swappable keyboard with tactile switches and PBT caps.",
            "Gasket-mounted aluminum chassis delivers a soft, quiet typing feel. Supports wired USB-C and multi-host wireless switching across three devices.",
            "84 keys | Hot-swap PCB | PBT dye-sub keycaps | 4000 mAh battery",
            "keyboard",
            1,
        ),
        (
            "NS-STG-05",
            "Gridline Felt Desk Organizer",
            "Storage",
            44.00,
            42,
            4.5,
            "Modular merino-blend tray system for pens, adapters, and cables.",
            "Three interlocking trays keep everyday hardware tidy without scratching desk surfaces. Washable acoustic felt dampens keystroke and object clatter.",
            "3-piece modular set | 4 mm compressed felt | Charcoal",
            "organizer",
            0,
        ),
        (
            "NS-STN-06",
            "Surveyor Dot-Grid Notebook",
            "Stationery",
            22.00,
            85,
            4.8,
            "Lay-flat hardcover notebook with 120 gsm fountain-pen-friendly paper.",
            "Thread-sewn binding opens completely flat on busy desks. Features numbered pages, an index spread, and twin ribbon bookmarks.",
            "192 pages | A5 size | 5 mm dot grid | 120 gsm acid-free",
            "notebook",
            0,
        ),
        (
            "NS-ACC-07",
            "Harbor USB-C Docking Hub",
            "Accessories",
            114.00,
            27,
            4.4,
            "9-in-1 aluminum hub with 4K HDMI, Ethernet, and 100W pass-through.",
            "Compact desktop dock expanding single-port laptops into full workstation connectivity with reliable Gigabit networking and rapid SD card transfers.",
            "HDMI 2.0 4K60 | GbE RJ45 | 3x USB-A | SD/microSD | 100W PD",
            "hub",
            0,
        ),
        (
            "NS-DSK-08",
            "Contour Merino Desk Mat",
            "Desk",
            58.00,
            39,
            4.7,
            "Extended wool-felt mat that softens wrists and defines your workspace.",
            "Naturally water-repellent desk pad stitched around a non-slip cork base. Sizes cleanly under full keyboards and notebooks with generous mouse clearance.",
            "35 in x 16 in | Wool felt + cork backing | Graphite",
            "mat",
            0,
        ),
        (
            "NS-LGT-09",
            "Solstice Ambient Light Bar",
            "Lighting",
            74.00,
            19,
            4.6,
            "Monitor-mounted bias light bar that reduces screen glare.",
            "Asymmetric optical lens illuminates your desk surface without reflecting off glossy displays. Controlled by a weighted wireless rotary puck.",
            "500 lm | 3000K-6500K | Clamp fits 5-40 mm monitors",
            "lightbar",
            0,
        ),
        (
            "NS-STG-10",
            "Waypoint Cable Tray Kit",
            "Storage",
            36.00,
            50,
            4.5,
            "Clamp-on under-desk steel channel requiring zero drilling.",
            "Houses power strips and bulky adapters neatly beneath standing or fixed desks. Felt-lined brackets protect tabletop finishes.",
            "17 in length | Powder-coated steel | Includes 6 velcro ties",
            "tray",
            0,
        ),
        (
            "NS-AUD-11",
            "Draft USB Condenser Mic",
            "Audio",
            139.00,
            12,
            4.7,
            "Cardioid desktop microphone for clear voice calls and recordings.",
            "Built-in pop filter, zero-latency headphone monitoring, and a physical tap-to-mute ring make daily standups and studio voiceovers effortless.",
            "24-bit / 96 kHz | Cardioid pattern | USB-C | Steel stand",
            "mic",
            0,
        ),
        (
            "NS-STN-12",
            "Precision Brass Rollerball Pen",
            "Stationery",
            38.00,
            64,
            4.9,
            "Machined raw brass pen that develops a unique patina over time.",
            "Balanced weight distribution reduces hand fatigue during long notes. Compatible with standard ceramic rollerball refills worldwide.",
            "Solid C360 brass | 0.5 mm black refill | 38 g",
            "pen",
            0,
        ),
    ]
    # Trim leading whitespace on names
    products = [
        (p[0], p[1].strip(), *p[2:]) for p in products
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO products
        (sku, name, category, price, stock, rating, short_desc, description, specs, image_key, featured)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        products,
    )

    # Seed sample reviews only if empty
    if conn.execute("SELECT COUNT(*) FROM reviews").fetchone()[0] == 0:
        reviews = [
            (1, 2, "Alex Rivera", 5, "Bright, even illumination with zero flicker on video calls.", now),
            (2, 3, "Jordan Patel", 5, "Solid walnut build and fits my mechanical keyboard underneath.", now),
            (3, 2, "Alex Rivera", 4, "Very clean soundstage; ear cushions are comfortable for hours.", now),
            (4, 3, "Jordan Patel", 5, "Favorite 75% board I have used. Quiet tactile feedback.", now),
        ]
        conn.executemany(
            """
            INSERT INTO reviews (product_id, user_id, author_name, rating, comment, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            reviews,
        )

    # Seed sample orders only if empty
    if conn.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 0:
        orders = [
            ("NS-2026-1001", 2, 218.00, "Shipped", "482 Alder Street, Apt 3B, Seattle, WA", now),
            ("NS-2026-1002", 3, 159.00, "Processing", "719 Cedar Avenue, Austin, TX", now),
            ("NS-2026-1003", 2, 66.00, "Delivered", "482 Alder Street, Apt 3B, Seattle, WA", now),
        ]
        conn.executemany(
            """
            INSERT INTO orders (order_ref, user_id, total_amount, status, shipping_address, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            orders,
        )
        order_items = [
            (1, 1, "Beacon Arc Desk Lamp", 129.00, 1),
            (1, 2, "Timberline Monitor Riser", 89.00, 1),
            (2, 4, "Meridian Mechanical Keyboard", 159.00, 1),
            (3, 5, "Gridline Felt Desk Organizer", 44.00, 1),
            (3, 6, "Surveyor Dot-Grid Notebook", 22.00, 1),
        ]
        conn.executemany(
            """
            INSERT INTO order_items (order_id, product_id, product_name, unit_price, quantity)
            VALUES (?, ?, ?, ?, ?)
            """,
            order_items,
        )

    # Seed synthetic contact messages only if empty
    if conn.execute("SELECT COUNT(*) FROM contact_messages").fetchone()[0] == 0:
        conn.execute(
            """
            INSERT INTO contact_messages (name, email, subject, message, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "Sam Taylor",
                "sam.taylor@example.local",
                "Bulk order quote",
                "Interested in outfitting 12 studio desks with monitor risers and lamps.",
                now,
            ),
        )

    # Seed sample downloadable files metadata
    files = [
        ("product-catalog-2026.txt", "2026 Product Catalog Summary", "Catalog", "1.4 KB", "admin", now),
        ("warranty-policy.txt", "Hardware Warranty & Return Policy", "Policy", "0.9 KB", "admin", now),
        ("desk-dimensions-guide.txt", "Desk Setup Dimensions Guide", "Guide", "1.1 KB", "admin", now),
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO files (filename, title, category, file_size, uploaded_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        files,
    )

    # Synthetic internal-only notes (demonstrates unauthorized data exposure via SQLi)
    notes = [
        (
            "INT-001",
            "Q4 Wholesale Margin Policy",
            "Standard partner discount tier is 18% off MSRP (synthetic internal note).",
            "internal",
        ),
        (
            "INT-002",
            "Warehouse Relocation Schedule",
            "East annex inventory transfer scheduled for second weekend of next month.",
            "internal",
        ),
        (
            "INT-003",
            "Synthetic Lab Verification Token",
            "LAB_SYNTHETIC_INTERNAL_RECORD_OK",
            "restricted",
        ),
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO internal_notes (note_code, title, content, classification)
        VALUES (?, ?, ?, ?)
        """,
        notes,
    )


def init_db(app) -> None:
    db_path = app.config["DB_PATH"]
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    _ensure_sample_files(app.config["SAMPLE_FILES_FOLDER"])

    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        _seed_data(conn, app.config["DEFAULT_MODE"])
        conn.commit()
    finally:
        conn.close()


def reset_database(app) -> None:
    """Drop all tables and re-seed fresh synthetic data."""
    db_path = app.config["DB_PATH"]
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    _ensure_sample_files(app.config["SAMPLE_FILES_FOLDER"])

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = OFF;")
        tables = [
            "lab_sessions",
            "password_resets",
            "xss_comments",
            "order_items",
            "orders",
            "cart_items",
            "reviews",
            "contact_messages",
            "files",
            "internal_notes",
            "products",
            "users",
            "lab_settings",
        ]
        for tbl in tables:
            conn.execute(f"DROP TABLE IF EXISTS {tbl};")
        conn.executescript(SCHEMA_SQL)
        conn.execute("PRAGMA foreign_keys = ON;")
        _seed_data(conn, app.config["DEFAULT_MODE"])
        conn.commit()
    finally:
        conn.close()


def _ensure_sample_files(folder: str) -> None:
    os.makedirs(folder, exist_ok=True)
    samples = {
        "product-catalog-2026.txt": (
            "Northstar Supply Co. — 2026 Catalog Summary (Synthetic)\n"
            "======================================================\n\n"
            "- Lighting: Beacon Arc Desk Lamp ($129), Solstice Ambient Light Bar ($74)\n"
            "- Desk: Timberline Monitor Riser ($89), Contour Merino Desk Mat ($58)\n"
            "- Audio: Fieldwork Studio Headphones ($199), Draft USB Condenser Mic ($139)\n"
            "- Accessories: Meridian Mechanical Keyboard ($159), Harbor USB-C Docking Hub ($114)\n"
            "- Storage: Gridline Felt Desk Organizer ($44), Waypoint Cable Tray Kit ($36)\n"
            "- Stationery: Surveyor Dot-Grid Notebook ($22), Precision Brass Rollerball Pen ($38)\n"
        ),
        "warranty-policy.txt": (
            "Northstar Supply Co. — Warranty & Returns (Synthetic)\n"
            "=====================================================\n\n"
            "All workspace hardware includes a 2-year limited warranty covering\n"
            "manufacturing defects. Unopened items may be returned within 30 days.\n"
        ),
        "desk-dimensions-guide.txt": (
            "Northstar Supply Co. — Desk Dimensions Guide (Synthetic)\n"
            "========================================================\n\n"
            "Recommended minimum desk width: 48 inches.\n"
            "Monitor riser clearance height: 3.4 inches.\n"
            "Extended desk mat footprint: 35 x 16 inches.\n"
        ),
    }
    for name, content in samples.items():
        path = os.path.join(folder, name)
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)


def get_active_mode() -> str:
    """Resolve current mode: optional X-Lab-Mode header overrides DB setting when enabled."""
    from flask import request, has_request_context

    if has_request_context() and current_app.config.get("ALLOW_MODE_HEADER", True):
        hdr = request.headers.get("X-Lab-Mode", "").strip().lower()
        if hdr in ("vulnerable", "secure"):
            return hdr

    db = get_db()
    row = db.execute("SELECT value FROM lab_settings WHERE key = 'mode'").fetchone()
    if row and row["value"] in ("vulnerable", "secure"):
        return row["value"]
    return current_app.config["DEFAULT_MODE"]


def set_active_mode(mode: str) -> str:
    normalized = mode.strip().lower()
    if normalized not in ("vulnerable", "secure"):
        raise ValueError("Mode must be 'vulnerable' or 'secure'.")
    db = get_db()
    db.execute(
        """
        INSERT INTO lab_settings (key, value) VALUES ('mode', ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """,
        (normalized,),
    )
    db.commit()
    return normalized


def get_active_chapter() -> str:
    """Return the currently highlighted learning chapter id."""
    db = get_db()
    row = db.execute(
        "SELECT value FROM lab_settings WHERE key = 'active_chapter'"
    ).fetchone()
    if row and row["value"]:
        return row["value"]
    return "07-injection"


def set_active_chapter(chapter_id: str) -> str:
    """Persist the currently highlighted learning chapter id without hiding other modules."""
    from app.registry import is_valid_chapter

    normalized = chapter_id.strip()
    if not is_valid_chapter(normalized):
        raise ValueError(f"Unknown chapter id: {normalized}")
    db = get_db()
    db.execute(
        """
        INSERT INTO lab_settings (key, value) VALUES ('active_chapter', ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """,
        (normalized,),
    )
    db.commit()
    return normalized
