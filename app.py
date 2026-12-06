import os
import re
import json
import sqlite3
import time
from functools import wraps
from pathlib import Path
from datetime import timedelta, datetime
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = Path(__file__).resolve().parent
app = Flask(__name__, template_folder=str(BASE_DIR / "tamplates"))
_DEFAULT_SECRET = "car-preview-secret-key"
_production = os.environ.get("AUTOLAB_PRODUCTION") == "1"
app.secret_key = os.environ.get("SECRET_KEY") or _DEFAULT_SECRET
if _production and app.secret_key == _DEFAULT_SECRET:
    raise RuntimeError(
        "SECRET_KEY must be set to a strong random value in production."
    )
app.permanent_session_lifetime = timedelta(days=7)

DB_PATH = Path(os.environ.get("AUTOLAB_DB", str(BASE_DIR / "autolab.db")))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    email         TEXT UNIQUE,
    full_name     TEXT,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'Member',
    provider      TEXT DEFAULT 'local',
    created_at    TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS activity (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL,
    kind       TEXT NOT NULL,
    model_type TEXT NOT NULL,
    model_id   INTEGER NOT NULL,
    model_name TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS login_logs (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    username_attempted TEXT NOT NULL,
    user_id           INTEGER,
    status            TEXT NOT NULL,
    ip_address        TEXT,
    user_agent        TEXT,
    login_time        TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS user_activity (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER,
    username    TEXT,
    action_type TEXT NOT NULL,
    item_name   TEXT,
    category    TEXT,
    url_visited TEXT,
    viewed_at   TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_activity_user ON activity(user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS vehicles (
    kind        TEXT NOT NULL,
    id          INTEGER NOT NULL,
    name        TEXT NOT NULL,
    brand       TEXT NOT NULL,
    category    TEXT NOT NULL,
    price       TEXT,
    image       TEXT,
    website     TEXT,
    description TEXT,
    specs       TEXT,
    highlights  TEXT,
        active      INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (kind, id)
);
CREATE TABLE IF NOT EXISTS leads (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER,
    name       TEXT NOT NULL,
    email      TEXT,
    phone      TEXT,
    kind       TEXT NOT NULL,
    vehicle_id INTEGER NOT NULL,
    vehicle    TEXT,
    message    TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS user_saved (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    vehicle TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_activity_time ON user_activity(viewed_at DESC);
CREATE INDEX IF NOT EXISTS idx_login_logs_time ON login_logs(login_time DESC);
"""


def get_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    try:
        conn.executescript(SCHEMA)

        cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
        if "role" not in cols:
            conn.execute(
                "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'Member'"
            )

        seed = [
            ("admin", "admin@autolab.local", "Administrator", "admin123", "Admin"),
            ("user", "user@autolab.local", "Customer", "drive123", "Member"),
        ]
        for username, email, name, pwd, role in seed:
            row = conn.execute(
                "SELECT id FROM users WHERE username = ?", (username,)
            ).fetchone()
            if not row:
                conn.execute(
                    "INSERT INTO users (username, email, full_name, password_hash, role, provider) "
                    "VALUES (?, ?, ?, ?, ?, 'local')",
                    (username, email, name, generate_password_hash(pwd), role),
                )
            else:
                conn.execute(
                    "UPDATE users SET role = ? WHERE username = ?", (role, username)
                )
        conn.commit()
    finally:
        conn.close()


def find_user_by_login(identifier):
    conn = get_db()
    try:
        return conn.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (identifier, identifier),
        ).fetchone()
    finally:
        conn.close()


def find_user_by_id(user_id):
    conn = get_db()
    try:
        return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    finally:
        conn.close()


def create_user(username, email, full_name, password, provider="local", role="Member"):
    conn = get_db()
    try:
        cur = conn.execute(
            "INSERT INTO users (username, email, full_name, password_hash, role, provider) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (username, email, full_name, generate_password_hash(password), role, provider),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def log_activity(user_id, kind, model_type, model_id, model_name):
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO activity (user_id, kind, model_type, model_id, model_name) "
            "VALUES (?, ?, ?, ?, ?)",
            (user_id, kind, model_type, model_id, model_name),
        )
        conn.commit()
    finally:
        conn.close()


def user_activity(user_id, limit=40):
    conn = get_db()
    try:
        return conn.execute(
            "SELECT * FROM activity WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT ?",
            (user_id, limit),
        ).fetchall()
    finally:
        conn.close()


def log_login_attempt(username_attempted, status, user_id=None):
    """Record every login attempt with IP and browser user agent."""
    ip = (
        request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        or request.remote_addr
        or "unknown"
    )
    agent = request.headers.get("User-Agent", "unknown")
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO login_logs (username_attempted, user_id, status, ip_address, user_agent) "
            "VALUES (?, ?, ?, ?, ?)",
            (username_attempted, user_id, status, ip, agent[:500]),
        )
        conn.commit()
    finally:
        conn.close()


def login_logs(query="", status="", limit=200):
    conn = get_db()
    try:
        sql = "SELECT * FROM login_logs"
        where, params = [], []
        if query:
            where.append("username_attempted LIKE ?")
            params.append(f"%{query}%")
        if status:
            where.append("status = ?")
            params.append(status)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY login_time DESC, id DESC LIMIT ?"
        params.append(limit)
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def login_stats():
    conn = get_db()
    try:
        total = conn.execute("SELECT COUNT(*) c FROM login_logs").fetchone()["c"]
        ok = conn.execute(
            "SELECT COUNT(*) c FROM login_logs WHERE status = 'Success'"
        ).fetchone()["c"]
        users = conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
        return {"total": total, "success": ok, "failed": total - ok, "users": users}
    finally:
        conn.close()


def users_with_stats():
    conn = get_db()
    try:
        return conn.execute(
            "SELECT u.id, u.username, u.email, u.role, u.created_at, "
            "COUNT(l.id) AS login_count, MAX(l.login_time) AS last_login "
            "FROM users u LEFT JOIN login_logs l ON l.user_id = u.id "
            "GROUP BY u.id ORDER BY u.id"
        ).fetchall()
    finally:
        conn.close()


def clear_login_logs():
    conn = get_db()
    try:
        conn.execute("DELETE FROM login_logs")
        conn.commit()
    finally:
        conn.close()


def delete_login_log(log_id):
    conn = get_db()
    try:
        conn.execute("DELETE FROM login_logs WHERE id = ?", (log_id,))
        conn.commit()
    finally:
        conn.close()


def log_user_activity(user_id, username, action_type, item_name=None,
                      category=None, url_visited=None):
    """Record a viewed product or clicked link for a user."""
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO user_activity (user_id, username, action_type, item_name, "
            "category, url_visited) VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, username, action_type, item_name, category, url_visited),
        )
        conn.commit()
    finally:
        conn.close()


def user_activity_rows(query="", limit=200):
    conn = get_db()
    try:
        sql = "SELECT * FROM user_activity"
        params = []
        if query:
            sql += " WHERE username LIKE ? OR item_name LIKE ? OR category LIKE ?"
            like = f"%{query}%"
            params = [like, like, like]
        sql += " ORDER BY viewed_at DESC, id DESC LIMIT ?"
        params.append(limit)
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def viewed_stats():
    conn = get_db()
    try:
        total = conn.execute("SELECT COUNT(*) c FROM user_activity").fetchone()["c"]
        return {"total": total}
    finally:
        conn.close()


def clear_user_activity():
    conn = get_db()
    try:
        conn.execute("DELETE FROM user_activity")
        conn.commit()
    finally:
        conn.close()


def delete_user_account(user_id):
    conn = get_db()
    try:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
    finally:
        conn.close()


def current_user():
    uid = session.get("uid")
    return find_user_by_id(uid) if uid else None


def login_user(row):
    session.permanent = True
    session["uid"] = row["id"]
    session["user"] = row["username"]
    session["user_name"] = row["full_name"] or row["username"]
    session["role"] = row["role"]
    session["provider"] = row["provider"]
from data.vehicles import CARS, BIKES


def seed_vehicles():
    """Populate the vehicles table from data/vehicles.py once."""
    conn = get_db()
    try:
        rows = conn.execute("SELECT COUNT(*) c FROM vehicles").fetchone()["c"]
        if rows:
            return
        for kind, items in (("car", CARS), ("bike", BIKES)):
            for item in items:
                conn.execute(
                    "INSERT OR REPLACE INTO vehicles (kind, id, name, brand, category, "
                    "price, image, website, description, specs, highlights, active) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
                    (
                        kind, item["id"], item["name"], item["brand"], item["category"],
                        item["price"], item["image"], item["official_website"],
                        item["description"], json.dumps(item["specs"]),
                        json.dumps(item["highlights"]),
                    ),
                )
        conn.commit()
    finally:
        conn.close()


def load_vehicles():
    """Return the live catalogue from the database (seeded from code on first run)."""
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT * FROM vehicles WHERE active = 1 ORDER BY kind, id"
        ).fetchall()
    finally:
        conn.close()

    cars, bikes = [], []
    for r in rows:
        item = {
            "id": r["id"],
            "name": r["name"],
            "brand": r["brand"],
            "category": r["category"],
            "price": r["price"],
            "image": r["image"],
            "official_website": r["website"],
            "description": r["description"],
            "specs": json.loads(r["specs"] or "{}"),
            "highlights": json.loads(r["highlights"] or "[]"),
        }
        (cars if r["kind"] == "car" else bikes).append(item)
    return cars, bikes


def all_vehicles_admin():
    conn = get_db()
    try:
        return conn.execute(
            "SELECT * FROM vehicles ORDER BY kind, id"
        ).fetchall()
    finally:
        conn.close()


def set_vehicle_active(kind, vehicle_id, active):
    conn = get_db()
    try:
        conn.execute(
            "UPDATE vehicles SET active = ? WHERE kind = ? AND id = ?",
            (1 if active else 0, kind, vehicle_id),
        )
        conn.commit()
    finally:
        conn.close()


def update_vehicle_price(kind, vehicle_id, price):
    conn = get_db()
    try:
        conn.execute(
            "UPDATE vehicles SET price = ? WHERE kind = ? AND id = ?",
            (price, kind, vehicle_id),
        )
        conn.commit()
    finally:
        conn.close()


def save_lead(user_id, name, email, phone, kind, vehicle_id, vehicle, message):
    conn = get_db()
    try:
        cur = conn.execute(
            "INSERT INTO leads (user_id, name, email, phone, kind, vehicle_id, "
            "vehicle, message) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (user_id, name, email, phone, kind, vehicle_id, vehicle, message),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def all_leads():
    conn = get_db()
    try:
        return conn.execute(
            "SELECT * FROM leads ORDER BY created_at DESC, id DESC"
        ).fetchall()
    finally:
        conn.close()


def saved_vehicles(user_id):
    conn = get_db()
    try:
        return conn.execute(
            "SELECT vehicle FROM user_saved WHERE user_id = ? ORDER BY id DESC",
            (user_id,),
        ).fetchall()
    finally:
        conn.close()


def toggle_saved(user_id, key):
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT id FROM user_saved WHERE user_id = ? AND vehicle = ?",
            (user_id, key),
        ).fetchone()
        if row:
            conn.execute("DELETE FROM user_saved WHERE id = ?", (row["id"],))
            conn.commit()
            return False
        conn.execute(
            "INSERT INTO user_saved (user_id, vehicle) VALUES (?, ?)", (user_id, key)
        )
        conn.commit()
        return True
    finally:
        conn.close()


def _resolve_card_image(kind, item):
    """Prefer the local .webp asset, fall back to the bundled gallery photo."""
    webp_path = item.get("image", "")
    if webp_path and (BASE_DIR / webp_path.lstrip("/")).exists():
        return webp_path
    legacy = f"/static/images/{kind}{item['id']}_1.jpg"
    if (BASE_DIR / legacy.lstrip("/")).exists():
        return legacy
    placeholder = "/static/images/placeholders/car-default.svg"
    if kind == "bike":
        placeholder = "/static/images/placeholders/bike-default.svg"
    return placeholder


for _car in CARS:
    _car["image"] = _resolve_card_image("car", _car)
for _bike in BIKES:
    _bike["image"] = _resolve_card_image("bike", _bike)


def get_categories():
    return sorted(set(car["category"] for car in CARS))


def get_bike_categories():
    return sorted(set(bike["category"] for bike in BIKES))


VIEW_LABELS = ["Front View", "Side View", "Opposite Side", "Detail View"]


def spec_number(specs, *keys):
    """Pull the first numeric value found for the given spec keys."""
    for key in keys:
        raw = specs.get(key)
        if not raw:
            continue
        m = re.search(r"\d+(?:\.\d+)?", str(raw))
        if m:
            return float(m.group(0))
    return 0


def get_bike_gallery(bike):
    """Return all available angle images for a bike (main image first)."""
    base_id = bike["id"]
    images = []
    for slot in range(1, 5):
        path = BASE_DIR / "static" / "images" / f"bike{base_id}_{slot}.jpg"
        if path.exists() and path.stat().st_size > 4000:
            images.append(f"/static/images/bike{base_id}_{slot}.jpg")
    if not images:
        images = [bike["image"]]
    return images


def get_gallery(car):
    """Return all available angle images for a car (main image first)."""
    base_id = car["id"]
    images = []
    for slot in range(1, 5):
        path = BASE_DIR / "static" / "images" / f"car{base_id}_{slot}.jpg"
        if path.exists() and path.stat().st_size > 4000:
            images.append(f"/static/images/car{base_id}_{slot}.jpg")
    if not images:
        images = [car["image"]]
    return images


_LOGIN_ATTEMPTS = {}
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 600


def login_rate_limited(key):
    """Return True when too many failed attempts happened recently."""
    now = time.time()
    hits = [t for t in _LOGIN_ATTEMPTS.get(key, []) if now - t < LOGIN_WINDOW_SECONDS]
    _LOGIN_ATTEMPTS[key] = hits
    return len(hits) >= LOGIN_MAX_FAILURES


def record_login_failure(key):
    _LOGIN_ATTEMPTS.setdefault(key, []).append(time.time())


def clear_login_failures(key):
    _LOGIN_ATTEMPTS.pop(key, None)


def client_key():
    return request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or (
        request.remote_addr or "unknown"
    )


@app.route("/health")
def health():
    """Unauthenticated liveness probe."""
    return "ok", 200


def login_required(f):
    """Require an authenticated session for showroom routes."""

    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            flash("Please sign in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)

    return wrapper


SHOWROOM_ENDPOINTS = {"home", "cars", "car_detail", "bikes", "bike_detail", "account"}


@app.before_request
def require_login():
    public = {"login", "register", "auth_google", "static", "health"}

    if request.endpoint == "static":
        return None

    if request.endpoint and request.endpoint not in public and "user" not in session:
        return redirect(url_for("login", next=request.path))

    if (
        request.method == "GET"
        and request.endpoint in SHOWROOM_ENDPOINTS
        and "user" in session
        and not request.path.startswith(("/static", "/track_view", "/management", "/logout", "/clear_"))
    ):
        log_user_activity(
            session.get("uid"),
            session.get("user"),
            "page_view",
            session.get("user_name"),
            request.endpoint,
            request.path,
        )
    return None


@app.route("/track_view", methods=["POST"])
@login_required
def track_view():
    """JSON beacon endpoint used by static/tracker.js."""
    payload = request.get_json(silent=True) or {}
    log_user_activity(
        session.get("uid"),
        session.get("user"),
        payload.get("action_type") or "click",
        payload.get("item_name"),
        payload.get("category"),
        payload.get("url_visited") or request.referrer,
    )
    return {"ok": True}


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("account"))
    if request.method == "POST":
        if login_rate_limited(client_key()):
            flash("Too many failed attempts. Please wait 10 minutes.", "danger")
            return render_template("login.html"), 429

        identifier = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        remember = request.form.get("remember")
        row = find_user_by_login(identifier)

        if row and check_password_hash(row["password_hash"], password):
            session.permanent = bool(remember)
            login_user(row)
            clear_login_failures(client_key())
            log_login_attempt(row["username"], "Success", row["id"])
            flash(f"Welcome back, {row['full_name'] or row['username']}.", "success")
            target = request.args.get("next") or (
                url_for("management") if row["role"] == "Admin" else url_for("home")
            )
            return redirect(target)

        record_login_failure(client_key())
        log_login_attempt(identifier, "Failed", row["id"] if row else None)
        flash("Invalid credentials. Create an account or try again.", "danger")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user():
        return redirect(url_for("account"))
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        if not full_name or not username or not email or not password:
            flash("All fields are required.", "danger")
        elif password != confirm:
            flash("Passwords do not match.", "danger")
        elif len(password) < 6:
            flash("Password must be at least 6 characters.", "danger")
        elif find_user_by_login(username) or find_user_by_login(email):
            flash("That username or email is already registered.", "danger")
        else:
            uid = create_user(username, email, full_name, password, "local", "Member")
            row = find_user_by_id(uid)
            login_user(row)
            log_login_attempt(username, "Success", uid)
            flash(f"Account created. Welcome, {full_name}.", "success")
            return redirect(url_for("home"))
    return render_template("register.html")


@app.route("/auth/google")
def auth_google():
    """Continue with Google (demo provider, no OAuth credentials required)."""
    email = (request.args.get("email") or "demo.user@gmail.com").strip().lower()
    row = find_user_by_login(email)
    if not row:
        username = email.split("@")[0] or "google_user"
        base, n = username, 1
        while find_user_by_login(username):
            n += 1
            username = f"{base}{n}"
        full_name = request.args.get("name") or "Google User"
        uid = create_user(
            username, email, full_name,
            generate_password_hash(os.urandom(8).hex()), "google", "Member",
        )
        row = find_user_by_id(uid)
        flash(f"Signed in with Google as {email}.", "success")
    else:
        flash(f"Welcome back, {row['full_name'] or row['username']}.", "success")
    login_user(row)
    log_login_attempt(row["username"], "Success", row["id"])
    return redirect(request.args.get("next") or url_for("home"))


@app.route("/management")
@login_required
def management():
    row = current_user()
    if row["role"] != "Admin":
        flash("The management dashboard is restricted to Admins.", "danger")
        return redirect(url_for("home"))
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()
    if status not in ("Success", "Failed"):
        status = ""
    return render_template(
        "management.html",
        user=row,
        logs=login_logs(q, status),
        users=users_with_stats(),
        stats=login_stats(),
        viewed=viewed_stats(),
        activities=user_activity_rows(q),
        vehicles=all_vehicles_admin(),
        leads=all_leads(),
        q=q,
        status=status,
        is_admin=(row["role"] == "Admin"),
    )


@app.route("/management/clear", methods=["POST"])
@login_required
def management_clear():
    row = current_user()
    if row["role"] != "Admin":
        flash("Only an Admin can clear login history.", "danger")
        return redirect(url_for("management"))
    clear_login_logs()
    flash("Login history cleared.", "success")
    return redirect(url_for("management"))


@app.route("/management/log/<int:log_id>/delete", methods=["POST"])
@login_required
def management_delete(log_id):
    row = current_user()
    if row["role"] != "Admin":
        flash("Only an Admin can delete entries.", "danger")
        return redirect(url_for("management"))
    delete_login_log(log_id)
    flash("Entry deleted.", "success")
    return redirect(url_for("management"))


@app.route("/management/viewed/clear", methods=["POST"])
@login_required
def management_clear_viewed():
    row = current_user()
    if row["role"] != "Admin":
        flash("Only an Admin can clear tracking data.", "danger")
        return redirect(url_for("management"))
    clear_user_activity()
    flash("Viewed products and links cleared.", "success")
    return redirect(url_for("management"))


@app.route("/management/user/<int:user_id>/delete", methods=["POST"])
@login_required
def management_delete_user(user_id):
    row = current_user()
    if row["role"] != "Admin":
        flash("Only an Admin can delete users.", "danger")
        return redirect(url_for("management"))
    if user_id == row["id"]:
        flash("You cannot delete your own account.", "danger")
        return redirect(url_for("management"))
    delete_user_account(user_id)
    flash("User deleted.", "success")
    return redirect(url_for("management"))


@app.route("/management/vehicle/<kind>/<int:vehicle_id>/toggle", methods=["POST"])
@login_required
def management_toggle_vehicle(kind, vehicle_id):
    row = current_user()
    if row["role"] != "Admin":
        flash("Only an Admin can change the catalogue.", "danger")
        return redirect(url_for("management"))
    conn = get_db()
    try:
        cur = conn.execute(
            "SELECT active FROM vehicles WHERE kind = ? AND id = ?", (kind, vehicle_id)
        ).fetchone()
    finally:
        conn.close()
    if not cur:
        flash("Vehicle not found.", "danger")
        return redirect(url_for("management"))
    set_vehicle_active(kind, vehicle_id, not cur["active"])
    flash("Catalogue updated.", "success")
    return redirect(url_for("management"))


@app.route("/management/vehicle/<kind>/<int:vehicle_id>/price", methods=["POST"])
@login_required
def management_vehicle_price(kind, vehicle_id):
    row = current_user()
    if row["role"] != "Admin":
        flash("Only an Admin can edit prices.", "danger")
        return redirect(url_for("management"))
    update_vehicle_price(kind, vehicle_id, request.form.get("price", "").strip())
    flash("Price updated.", "success")
    return redirect(url_for("management"))


@app.route("/save/<kind>/<int:vehicle_id>", methods=["POST"])
@login_required
def save_vehicle(kind, vehicle_id):
    row = current_user()
    key = f"{kind}{vehicle_id}"
    added = toggle_saved(row["id"], key)
    flash("Saved to your garage." if added else "Removed from your garage.", "success")
    return redirect(request.form.get("next") or url_for("saved"))


@app.route("/saved")
@login_required
def saved():
    row = current_user()
    keys = [r["vehicle"] for r in saved_vehicles(row["id"])]
    items = []
    for key in keys:
        kind = "car" if key.startswith("car") else "bike"
        vid = int(key[3:] or key[4:])
        pool = CARS if kind == "car" else BIKES
        item = next((x for x in pool if x["id"] == vid), None)
        if item:
            items.append((kind, item))
    return render_template("saved.html", items=items, user=row)


@app.route("/inquiry", methods=["GET", "POST"])
@login_required
def inquiry():
    row = current_user()
    kind = request.values.get("kind", "car")
    vid = request.values.get("id", 1, type=int)
    pool = CARS if kind == "car" else BIKES
    item = next((x for x in pool if x["id"] == vid), None)
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        message = request.form.get("message", "").strip()
        if not name:
            flash("Please enter your name.", "danger")
        else:
            save_lead(
                row["id"], name, email, phone, kind,
                item["id"] if item else 0,
                item["name"] if item else "",
                message,
            )
            log_user_activity(
                row["id"], row["user"], "inquiry",
                item["name"] if item else "", kind, url_for("inquiry", kind=kind, id=vid),
            )
            flash("Your test drive request has been saved.", "success")
            return redirect(url_for("account"))
    return render_template("inquiry.html", item=item, kind=kind, user=row)


@app.route("/account")
def account():
    row = current_user()
    if not row:
        return redirect(url_for("login"))
    acts = user_activity(row["id"])
    stats = {"view": 0, "buy": 0, "visit": 0}
    for a in acts:
        stats[a["kind"]] = stats.get(a["kind"], 0) + 1
    return render_template(
        "account.html",
        user=row,
        activity=acts,
        stats=stats,
        cars=CARS,
        bikes=BIKES,
    )


@app.route("/buy/<kind>/<int:item_id>")
@login_required
def buy(kind, item_id):
    item = None
    if kind == "car":
        item = next((c for c in CARS if c["id"] == item_id), None)
    else:
        item = next((b for b in BIKES if b["id"] == item_id), None)
    if not item:
        flash("Model not found.", "danger")
        return redirect(url_for("home"))
    row = current_user()
    if row:
        log_activity(row["id"], "buy", kind, item_id, item["name"])
        flash(f"Saved {item['name']} to your buy history.", "success")
    return redirect(item["official_website"])


@app.route("/logout")
def logout():
    name = session.get("user_name", "User")
    session.clear()
    flash(f"Goodbye, {name}.", "info")
    return redirect(url_for("login"))


@app.route("/")
@login_required
def home():
    groups = []
    for cat in get_categories():
        items = [c for c in CARS if c["category"] == cat]
        groups.append({
            "category": cat,
            "cars": items[:10],
            "total": len(items),
        })
    bike_groups = []
    for cat in get_bike_categories():
        items = [b for b in BIKES if b["category"] == cat]
        bike_groups.append({
            "category": cat,
            "bikes": items[:10],
            "total": len(items),
        })

    showroom = []
    for name in GROUPS:
        if name == BIKE_GROUP:
            items = BIKES
        elif name == "Luxury":
            items = [c for c in CARS if car_group(c) == "Luxury"]
        else:
            items = [c for c in CARS if car_group(c) == "Sports"]
        showroom.append({
            "name": name,
            "cars": [c for c in items if c in CARS][:10],
            "bikes": [b for b in items if b in BIKES][:10],
            "total": len(items),
        })

    mixed = []
    for i in range(max(len(CARS), len(BIKES))):
        if i < len(CARS):
            mixed.append({"kind": "car", "item": CARS[i]})
        if i < len(BIKES):
            mixed.append({"kind": "bike", "item": BIKES[i]})
    return render_template(
        "home.html",
        groups=groups,
        categories=get_categories(),
        total=len(CARS),
        brands=sorted({c["brand"] for c in CARS}),
        bike_groups=bike_groups,
        bike_categories=get_bike_categories(),
        bike_total=len(BIKES),
        showroom=showroom,
        groups_list=GROUPS,
        mixed=mixed[:24],
    )


@app.route("/cars")
@login_required
def cars():
    selected = request.args.get("category", "")
    group = request.args.get("group", "")
    if selected:
        filtered = [c for c in CARS if c["category"] == selected]
    elif group:
        filtered = [c for c in CARS if car_group(c) == group]
    else:
        filtered = CARS
    return render_template(
        "cars.html",
        cars=filtered,
        categories=get_categories(),
        selected=selected,
        group=group,
        groups_list=GROUPS[:2],
        compare_data=compare_map(CARS),
    )


@app.route("/car/<int:car_id>")
@login_required
def car_detail(car_id):
    car = next((c for c in CARS if c["id"] == car_id), None)
    if not car:
        flash("Car not found.", "danger")
        return redirect(url_for("cars"))
    row = current_user()
    if row:
        log_activity(row["id"], "view", "car", car_id, car["name"])
    return render_template(
        "car_detail.html",
        car=car,
        gallery=get_gallery(car),
        view_labels=VIEW_LABELS,
        power_value=spec_number(car["specs"], "Horsepower", "Power"),
        accel_value=spec_number(car["specs"], "0-100 km/h"),
        top_value=spec_number(car["specs"], "Top Speed"),
    )


@app.route("/bike/<int:bike_id>")
@login_required
def bike_detail(bike_id):
    bike = next((b for b in BIKES if b["id"] == bike_id), None)
    if not bike:
        flash("Bike not found.", "danger")
        return redirect(url_for("bikes"))
    row = current_user()
    if row:
        log_activity(row["id"], "view", "bike", bike_id, bike["name"])
    return render_template(
        "bike_detail.html",
        bike=bike,
        gallery=get_bike_gallery(bike),
        view_labels=VIEW_LABELS,
        power_value=spec_number(bike["specs"], "Power", "Horsepower"),
        accel_value=spec_number(bike["specs"], "0-100 km/h"),
        top_value=spec_number(bike["specs"], "Top Speed"),
    )


GROUP_OF_CATEGORY = {
    "Luxury Sedan": "Luxury",
    "Luxury SUV": "Luxury",
    "MPV": "Luxury",
    "Sedan": "Luxury",
    "SUV": "Luxury",
    "Off-roader": "Luxury",
    "Supercar": "Sports",
    "Sports Coupe": "Sports",
    "Muscle Coupe": "Sports",
    "Hatchback": "Sports",
    "Electric Sedan": "Sports",
    "Electric SUV": "Sports",
    "Electric Crossover": "Sports",
}

BIKE_GROUP = "Bikes"
GROUPS = ["Luxury", "Sports", BIKE_GROUP]


def car_group(car):
    return GROUP_OF_CATEGORY.get(car.get("category"), "Luxury")


def bike_group(bike):
    return BIKE_GROUP


def compare_map(items):
    """Build the small JSON payload the compare drawer needs."""
    out = {}
    for item in items:
        specs = item["specs"]
        out[str(item["id"])] = {
            "name": item["name"],
            "price": item["price"],
            "power": specs.get("Horsepower") or specs.get("Power") or "-",
            "torque": specs.get("Torque") or "-",
            "accel": specs.get("0-100 km/h") or "-",
            "top": specs.get("Top Speed") or specs.get("Range") or "-",
            "cat": item["category"],
        }
    return out


@app.route("/bikes")
@login_required
def bikes():
    selected = request.args.get("category", "")
    if selected:
        filtered = [b for b in BIKES if b["category"] == selected]
    else:
        filtered = BIKES
    return render_template(
        "bikes.html",
        bikes=filtered,
        categories=get_bike_categories(),
        selected=selected,
        compare_data=compare_map(BIKES),
    )


init_db()
seed_vehicles()
CARS, BIKES = load_vehicles()


if __name__ == "__main__":
    app.run(debug=True)
