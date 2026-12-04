import os
import re
import sqlite3
from functools import wraps
from pathlib import Path
from datetime import timedelta, datetime
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = Path(__file__).resolve().parent
app = Flask(__name__, template_folder=str(BASE_DIR / "tamplates"))
app.secret_key = os.environ.get("SECRET_KEY", "car-preview-secret-key")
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
CARS = [
    {
        "id": 1,
        "name": "Tesla Model S Plaid",
        "brand": "Tesla",
        "category": "Electric Sedan",
        "price": "₹1,35,00,000",
        "image": "/static/images/cars/tesla-model-s-plaid.webp",
        "official_website": "https://www.tesla.com",
        "description": "Blistering electric performance with tri-motor all-wheel drive. 0-100 km/h in under 2 seconds and a range of over 630 km on a single charge.",
        "specs": {
            "Powertrain": "Tri-motor AWD Electric",
            "Horsepower": "1,020 hp",
            "0-100 km/h": "1.99 sec",
            "Top Speed": "322 km/h",
            "Range": "630 km",
            "Battery": "100 kWh",
        },
        "highlights": [
            "1,020 hp tri-motor powertrain",
            "Yoke steering wheel",
            "17-inch touchscreen",
            "Autopilot capability",
            "630 km EPA range",
        ],
    },
    {
        "id": 2,
        "name": "Porsche 911 GT3 RS",
        "brand": "Porsche",
        "category": "Sports Coupe",
        "price": "₹3,15,00,000",
        "image": "/static/images/cars/porsche-911-gt3-rs.webp",
        "official_website": "https://www.porsche.com",
        "description": "Track-focused precision with a naturally aspirated 4.0-liter flat-six engine. Built for the circuit, legal for the street.",
        "specs": {
            "Powertrain": "4.0L Naturally Aspirated Flat-6",
            "Horsepower": "518 hp",
            "0-100 km/h": "3.0 sec",
            "Top Speed": "296 km/h",
            "Transmission": "7-speed PDK",
            "Weight": "1,430 kg",
        },
        "highlights": [
            "Naturally aspirated flat-six",
            "Track-optimized aerodynamics",
            "7-speed PDK transmission",
            "Lightweight construction",
            "Rear-axle steering",
        ],
    },
    {
        "id": 3,
        "name": "Mercedes-Benz S-Class",
        "brand": "Mercedes-Benz",
        "category": "Luxury Sedan",
        "price": "₹1,60,00,000",
        "image": "/static/images/cars/mercedes-benz-s-class.webp",
        "official_website": "https://www.mercedes-benz.com",
        "description": "The pinnacle of automotive luxury. Cutting-edge comfort, executive rear seating, and advanced driver assistance.",
        "specs": {
            "Powertrain": "3.0L Turbo Inline-6",
            "Horsepower": "429 hp",
            "0-100 km/h": "4.7 sec",
            "Top Speed": "210 km/h",
            "Transmission": "9-speed Automatic",
            "Seating": "5 passengers",
        },
        "highlights": [
            "MBUX Hyperscreen",
            "Executive rear seat package",
            "Burmeister sound system",
            "Air suspension",
            "Level 3 autonomous driving",
        ],
    },
    {
        "id": 4,
        "name": "Ford Mustang GT",
        "brand": "Ford",
        "category": "Muscle Coupe",
        "price": "₹75,00,000",
        "image": "/static/images/cars/ford-mustang-gt.webp",
        "official_website": "https://www.ford.com",
        "description": "American muscle with a 5.0-liter V8. Raw power, iconic styling, and an unmistakable exhaust note.",
        "specs": {
            "Powertrain": "5.0L V8",
            "Horsepower": "480 hp",
            "0-100 km/h": "4.2 sec",
            "Top Speed": "262 km/h",
            "Transmission": "6-speed Manual",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "5.0L Coyote V8 engine",
            "Manual transmission option",
            "Magneride suspension",
            "Launch control",
            "Track apps telemetry",
        ],
    },
    {
        "id": 5,
        "name": "BMW M4 Competition",
        "brand": "BMW",
        "category": "Sports Coupe",
        "price": "₹1,10,00,000",
        "image": "/static/images/cars/bmw-m4-competition.webp",
        "official_website": "https://www.bmw.com",
        "description": "Driver-focused dynamics with a twin-turbo inline-six. Precise handling meets everyday usability.",
        "specs": {
            "Powertrain": "3.0L Twin-Turbo Inline-6",
            "Horsepower": "503 hp",
            "0-100 km/h": "3.8 sec",
            "Top Speed": "290 km/h",
            "Transmission": "8-speed M Steptronic",
            "Drivetrain": "xDrive AWD",
        },
        "highlights": [
            "Twin-turbo inline-six",
            "M xDrive AWD system",
            "Adaptive M suspension",
            "M Sport exhaust",
            "Carbon fiber roof",
        ],
    },
    {
        "id": 6,
        "name": "Lamborghini Huracán EVO",
        "brand": "Lamborghini",
        "category": "Supercar",
        "price": "₹4,20,00,000",
        "image": "/static/images/cars/lamborghini-hurac-n-evo.webp",
        "official_website": "https://www.lamborghini.com",
        "description": "Italian exotic performance with a naturally aspirated V10. Aggressive styling and razor-sharp handling.",
        "specs": {
            "Powertrain": "5.2L Naturally Aspirated V10",
            "Horsepower": "631 hp",
            "0-100 km/h": "2.9 sec",
            "Top Speed": "325 km/h",
            "Transmission": "7-speed Dual Clutch",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "Naturally aspirated V10",
            "Lamborghini Dinamica Veicolo",
            "Aerodynamic bodywork",
            "Digital cockpit",
            "Magnetoreliic suspension",
        ],
    },
    {
        "id": 7,
        "name": "Hyundai Ioniq 5",
        "brand": "Hyundai",
        "category": "Electric SUV",
        "price": "₹46,00,000",
        "image": "/static/images/cars/hyundai-ioniq-5.webp",
        "official_website": "https://www.hyundai.com",
        "description": "Modern electric SUV with ultra-fast charging, spacious interior, and distinctive retro-futuristic design.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "320 hp",
            "0-100 km/h": "5.1 sec",
            "Top Speed": "185 km/h",
            "Range": "480 km",
            "Battery": "77.4 kWh",
        },
        "highlights": [
            "800V ultra-fast charging",
            "Vehicle-to-load (V2L)",
            "480 km WLTP range",
            "Minimalist interior",
            "Pixel lighting design",
        ],
    },
    {
        "id": 8,
        "name": "Toyota Fortuner",
        "brand": "Toyota",
        "category": "SUV",
        "price": "₹38,00,000",
        "image": "/static/images/cars/toyota-fortuner.webp",
        "official_website": "https://www.toyota.com",
        "description": "Rugged and reliable SUV built for Indian roads. Strong off-road capability with comfortable cabin space.",
        "specs": {
            "Powertrain": "2.8L Turbo Diesel",
            "Horsepower": "201 hp",
            "0-100 km/h": "10.5 sec",
            "Top Speed": "175 km/h",
            "Transmission": "6-speed Automatic",
            "Drivetrain": "4WD",
        },
        "highlights": [
            "2.8L GD-6 diesel engine",
            "4WD with low range",
            "7-seater cabin",
            "Terrain select modes",
            "High ground clearance",
        ],
    },
    {
        "id": 9,
        "name": "BMW iX",
        "brand": "BMW",
        "category": "Electric SUV",
        "price": "₹1,25,00,000",
        "image": "/static/images/cars/bmw-ix.webp",
        "official_website": "https://www.bmw.com",
        "description": "BMW's flagship electric SUV combining luxury, sustainability, and impressive performance.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "516 hp",
            "0-100 km/h": "4.6 sec",
            "Top Speed": "200 km/h",
            "Range": "630 km",
            "Battery": "105.2 kWh",
        },
        "highlights": [
            "516 hp electric powertrain",
            "630 km WLTP range",
            "Curved display dashboard",
            "Sustainable materials",
            "Adaptive air suspension",
        ],
    },
    {
        "id": 10,
        "name": "Audi Q7",
        "brand": "Audi",
        "category": "Luxury SUV",
        "price": "₹85,00,000",
        "image": "/static/images/cars/audi-q7.webp",
        "official_website": "https://www.audi.com",
        "description": "Premium seven-seat SUV with quattro all-wheel drive, refined comfort, and advanced technology.",
        "specs": {
            "Powertrain": "3.0L Turbo V6",
            "Horsepower": "340 hp",
            "0-100 km/h": "5.9 sec",
            "Top Speed": "235 km/h",
            "Transmission": "8-speed Tiptronic",
            "Drivetrain": "quattro AWD",
        },
        "highlights": [
            "quattro permanent AWD",
            "7-seat configuration",
            "Virtual Cockpit",
            "Adaptive air suspension",
            "MMI touch response",
        ],
    },
    {
        "id": 11,
        "name": "Kia EV6",
        "brand": "Kia",
        "category": "Electric Crossover",
        "price": "₹62,00,000",
        "image": "/static/images/cars/kia-ev6.webp",
        "official_website": "https://www.kia.com",
        "description": "Dedicated electric platform with ultra-fast charging, bold styling, and engaging driving dynamics.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "320 hp",
            "0-100 km/h": "5.2 sec",
            "Top Speed": "185 km/h",
            "Range": "506 km",
            "Battery": "77.4 kWh",
        },
        "highlights": [
            "800V charging architecture",
            "506 km WLTP range",
            "GT-line styling",
            "Augmented reality HUD",
            "Smart regenerative braking",
        ],
    },
    {
        "id": 12,
        "name": "Mahindra Thar",
        "brand": "Mahindra",
        "category": "Off-roader",
        "price": "₹16,00,000",
        "image": "/static/images/cars/mahindra-thar.webp",
        "official_website": "https://www.mahindra.com",
        "description": "Iconic Indian off-roader with modern comfort, removable roof, and genuine 4x4 capability.",
        "specs": {
            "Powertrain": "2.0L Turbo Petrol / 2.2L Diesel",
            "Horsepower": "150-205 hp",
            "0-100 km/h": "11.0 sec",
            "Top Speed": "155 km/h",
            "Transmission": "6-speed Manual/Auto",
            "Drivetrain": "4WD",
        },
        "highlights": [
            "Genuine 4x4 with low range",
            "Removable hardtop roof",
            "18-inch alloy wheels",
            "Touchscreen infotainment",
            "High ground clearance",
        ],
    },
    {
        "id": 13,
        "name": "Tata Nexon EV",
        "brand": "Tata",
        "category": "Electric SUV",
        "price": "₹15,00,000",
        "image": "/static/images/cars/tata-nexon-ev.webp",
        "official_website": "https://www.tatamotors.com",
        "description": "India's popular electric compact SUV with Ziptron technology, long range, and urban-friendly dimensions.",
        "specs": {
            "Powertrain": "Electric Motor",
            "Horsepower": "129 hp",
            "0-100 km/h": "9.0 sec",
            "Top Speed": "120 km/h",
            "Range": "453 km",
            "Battery": "30.2 kWh",
        },
        "highlights": [
            "Ziptron EV technology",
            "453 km ARAI range",
            "Fast charging 0-80% in 60 min",
            "Connected car features",
            "Regenerative braking",
        ],
    },
    {
        "id": 14,
        "name": "MG Hector",
        "brand": "MG",
        "category": "SUV",
        "price": "₹20,00,000",
        "image": "/static/images/cars/mg-hector.webp",
        "official_website": "https://www.mgmotor.co.in",
        "description": "Feature-packed mid-size SUV with a large touchscreen, sunroof, and comfortable cabin for Indian families.",
        "specs": {
            "Powertrain": "1.5L Turbo Petrol",
            "Horsepower": "143 hp",
            "0-100 km/h": "9.8 sec",
            "Top Speed": "190 km/h",
            "Transmission": "6-speed Manual",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "10.4-inch HD touchscreen",
            "Panoramic sunroof",
            "i-SMART connected tech",
            "6-way power driver seat",
            "LED lighting",
        ],
    },
    {
        "id": 15,
        "name": "Mahindra XUV700",
        "brand": "Mahindra",
        "category": "SUV",
        "price": "₹24,00,000",
        "image": "/static/images/cars/mahindra-xuv700.webp",
        "official_website": "https://www.mahindra.com",
        "description": "Bold and capable SUV with ADAS, panoramic sunroof, and powerful turbo-petrol or diesel engine options.",
        "specs": {
            "Powertrain": "2.0L mStallion Turbo Petrol",
            "Horsepower": "200 hp",
            "0-100 km/h": "7.8 sec",
            "Top Speed": "200 km/h",
            "Transmission": "6-speed Manual/Auto",
            "Drivetrain": "FWD / AWD",
        },
        "highlights": [
            "ADAS Level 2 safety",
            "Dual-zone climate control",
            "Panoramic sunroof",
            "10.25-inch infotainment",
            "7-seater layout",
        ],
    },
    {
        "id": 16,
        "name": "Toyota Innova Crysta",
        "brand": "Toyota",
        "category": "MPV",
        "price": "₹28,00,000",
        "image": "/static/images/cars/toyota-innova-crysta.webp",
        "official_website": "https://www.toyota.com",
        "description": "Trusted family MPV with spacious seven-seat cabin, smooth automatic transmission, and strong resale value.",
        "specs": {
            "Powertrain": "2.4L Diesel / 2.0L Petrol",
            "Horsepower": "150 hp",
            "0-100 km/h": "11.5 sec",
            "Top Speed": "180 km/h",
            "Transmission": "5-speed Manual / Auto",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "7-seater captain seats",
            "Wooden interior trim",
            "Auto climate control",
            "Rear AC vents",
            "Toyota reliability",
        ],
    },
    {
        "id": 17,
        "name": "Kia Seltos",
        "brand": "Kia",
        "category": "SUV",
        "price": "₹18,00,000",
        "image": "/static/images/cars/kia-seltos.webp",
        "official_website": "https://www.kia.com",
        "description": "Stylish compact SUV with premium features, multiple engine choices, and segment-first technology.",
        "specs": {
            "Powertrain": "1.5L NA / 1.5L Turbo Petrol",
            "Horsepower": "115 hp",
            "0-100 km/h": "10.2 sec",
            "Top Speed": "180 km/h",
            "Transmission": "6-speed iMT / CVT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "10.25-inch touchscreen",
            "Bose premium sound",
            "Ventilated front seats",
            "LED headlamps",
            "Blind spot view monitor",
        ],
    },
    {
        "id": 18,
        "name": "Hyundai Creta",
        "brand": "Hyundai",
        "category": "SUV",
        "price": "₹22,00,000",
        "image": "/static/images/cars/hyundai-creta.webp",
        "official_website": "https://www.hyundai.com",
        "description": "India's favorite compact SUV with bold design, connected features, and efficient powertrain options.",
        "specs": {
            "Powertrain": "1.5L NA / 1.5L Turbo Petrol",
            "Horsepower": "115 hp",
            "0-100 km/h": "10.5 sec",
            "Top Speed": "175 km/h",
            "Transmission": "6-speed MT / iVT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Panoramic sunroof",
            "BlueLink connected tech",
            "Ventilated seats",
            "Digital instrument cluster",
            "Wireless charging",
        ],
    },
    {
        "id": 19,
        "name": "Tata Harrier",
        "brand": "Tata",
        "category": "SUV",
        "price": "₹21,00,000",
        "image": "/static/images/cars/tata-harrier.webp",
        "official_website": "https://www.tatamotors.com",
        "description": "Bold SUV built on Omega architecture with striking design, feature-rich cabin, and strong road presence.",
        "specs": {
            "Powertrain": "2.0L Kryotec Diesel",
            "Horsepower": "170 hp",
            "0-100 km/h": "10.0 sec",
            "Top Speed": "180 km/h",
            "Transmission": "6-speed Manual / Auto",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Omega ARC platform",
            "Terrain response modes",
            "JBL sound system",
            "Panoramic sunroof",
            "ADAS safety suite",
        ],
    },
    {
        "id": 20,
        "name": "Volvo XC40 Recharge",
        "brand": "Volvo",
        "category": "Electric SUV",
        "price": "₹56,00,000",
        "image": "/static/images/cars/volvo-xc40-recharge.webp",
        "official_website": "https://www.volvocars.com",
        "description": "Swedish luxury electric compact SUV with minimalist design, safety tech, and premium materials.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "402 hp",
            "0-100 km/h": "4.7 sec",
            "Top Speed": "180 km/h",
            "Range": "418 km",
            "Battery": "78 kWh",
        },
        "highlights": [
            "Google built-in infotainment",
            "Pilot Assist driver aid",
            "Premium Harman Kardon audio",
            "Sustainable interior materials",
            "One-pedal driving",
        ],
    },
    {
        "id": 21,
        "name": "Skoda Kushaq",
        "brand": "Skoda",
        "category": "SUV",
        "price": "₹19,00,000",
        "image": "/static/images/cars/skoda-kushaq.webp",
        "official_website": "https://www.skoda-auto.com",
        "description": "European-styled compact SUV with solid build quality, turbo-petrol engines, and spacious cabin.",
        "specs": {
            "Powertrain": "1.0L / 1.5L TSI Turbo Petrol",
            "Horsepower": "115 hp",
            "0-100 km/h": "9.5 sec",
            "Top Speed": "185 km/h",
            "Transmission": "6-speed MT / AT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "TSI turbo-petrol engine",
            "Virtual cockpit",
            "Wireless Android Auto",
            "Front ventilated seats",
            "Rain-sensing wipers",
        ],
    },
    {
        "id": 22,
        "name": "Volkswagen Taigun",
        "brand": "Volkswagen",
        "category": "SUV",
        "price": "₹20,00,000",
        "image": "/static/images/cars/volkswagen-taigun.webp",
        "official_website": "https://www.volkswagen.com",
        "description": "German-engineered compact SUV with MQB platform, turbo-petrol power, and solid safety ratings.",
        "specs": {
            "Powertrain": "1.0L / 1.5L TSI Turbo Petrol",
            "Horsepower": "115 hp",
            "0-100 km/h": "9.8 sec",
            "Top Speed": "185 km/h",
            "Transmission": "6-speed MT / AT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "MQB-A0-IN platform",
            "Digital cockpit",
            "Panoramic sunroof",
            "Ventilated front seats",
            "ESP with multi-collision brake",
        ],
    },
    {
        "id": 23,
        "name": "Toyota Fortuner",
        "brand": "Toyota",
        "category": "SUV",
        "price": "₹42,00,000",
        "image": "/static/images/cars/toyota-fortuner.webp",
        "official_website": "https://www.toyota.com",
        "description": "Premium ladder-frame SUV with commanding road presence, off-road ability, and refined cabin.",
        "specs": {
            "Powertrain": "2.8L Turbo Diesel",
            "Horsepower": "201 hp",
            "0-100 km/h": "10.5 sec",
            "Top Speed": "175 km/h",
            "Transmission": "6-speed Manual / Auto",
            "Drivetrain": "4WD / RWD",
        },
        "highlights": [
            "2.8L GD-6 diesel engine",
            "4WD with low-range",
            "7-seater leather cabin",
            "Terrain select modes",
            "LED projector headlamps",
        ],
    },
    {
        "id": 24,
        "name": "Land Rover Defender 110",
        "brand": "Land Rover",
        "category": "Off-roader",
        "price": "₹1,00,00,000",
        "image": "/static/images/cars/land-rover-defender-110.webp",
        "official_website": "https://www.landrover.com",
        "description": "Iconic off-road legend with modern luxury, Terrain Response, and go-anywhere capability.",
        "specs": {
            "Powertrain": "3.0L Inline-6 Turbo Petrol",
            "Horsepower": "400 hp",
            "0-100 km/h": "6.2 sec",
            "Top Speed": "209 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "Terrain Response 2",
            "All-terrain progress control",
            "Air suspension",
            "Meridian sound system",
            "Wade sensing",
        ],
    },
    {
        "id": 25,
        "name": "Maruti Suzuki Swift",
        "brand": "Maruti Suzuki",
        "category": "Hatchback",
        "price": "₹6,50,000",
        "image": "/static/images/cars/maruti-suzuki-swift.webp",
        "official_website": "https://www.marutisuzuki.com",
        "description": "India's best-selling hatchback with peppy performance, great mileage, and affordable maintenance.",
        "specs": {
            "Powertrain": "1.2L K-Series Petrol",
            "Horsepower": "82 hp",
            "0-100 km/h": "12.0 sec",
            "Top Speed": "165 km/h",
            "Transmission": "5-speed Manual / AMT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Best-in-class mileage",
            "Compact and nimble",
            "Touchscreen infotainment",
            "Dual airbags",
            "Low maintenance cost",
        ],
    },
    {
        "id": 26,
        "name": "Hyundai i10 Grand",
        "brand": "Hyundai",
        "category": "Hatchback",
        "price": "₹7,00,000",
        "image": "/static/images/cars/hyundai-i10-grand.webp",
        "official_website": "https://www.hyundai.com",
        "description": "Premium hatchback with stylish design, feature-rich cabin, and efficient engine options.",
        "specs": {
            "Powertrain": "1.2L Kappa Petrol",
            "Horsepower": "83 hp",
            "0-100 km/h": "11.5 sec",
            "Top Speed": "165 km/h",
            "Transmission": "5-speed Manual / AMT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Stylish exterior design",
            "Feature-rich interior",
            "Good rear seat space",
            "Safety features",
            "Hyundai service network",
        ],
    },
    {
        "id": 27,
        "name": "Tata Altroz",
        "brand": "Tata",
        "category": "Hatchback",
        "price": "₹8,00,000",
        "image": "/static/images/cars/tata-altroz.webp",
        "official_website": "https://www.tatamotors.com",
        "description": "Premium hatchback with 5-star safety rating, striking design, and spacious cabin.",
        "specs": {
            "Powertrain": "1.2L Revotron Petrol / 1.5L Diesel",
            "Horsepower": "86 hp",
            "0-100 km/h": "11.0 sec",
            "Top Speed": "165 km/h",
            "Transmission": "5-speed Manual",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "5-star Global NCAP safety",
            "Harman sound system",
            "Multi-drive modes",
            "Cooled glove box",
            "Segment-first features",
        ],
    },
    {
        "id": 28,
        "name": "Honda City",
        "brand": "Honda",
        "category": "Sedan",
        "price": "₹12,00,000",
        "image": "/static/images/cars/honda-city.webp",
        "official_website": "https://www.honda.com",
        "description": "Refined mid-size sedan with spacious cabin, strong engine, and Honda's renowned reliability.",
        "specs": {
            "Powertrain": "1.5L i-VTEC Petrol",
            "Horsepower": "121 hp",
            "0-100 km/h": "9.5 sec",
            "Top Speed": "190 km/h",
            "Transmission": "Manual / CVT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Spacious cabin",
            "Sunroof",
            "LaneWatch camera",
            " Honda Connect",
            "Strong resale value",
        ],
    },
    {
        "id": 29,
        "name": "Hyundai Verna",
        "brand": "Hyundai",
        "category": "Sedan",
        "price": "₹11,00,000",
        "image": "/static/images/cars/hyundai-verna.webp",
        "official_website": "https://www.hyundai.com",
        "description": "Stylish sedan with modern design, connected features, and efficient powertrains.",
        "specs": {
            "Powertrain": "1.5L MPI / Turbo Petrol",
            "Horsepower": "115 hp",
            "0-100 km/h": "9.8 sec",
            "Top Speed": "190 km/h",
            "Transmission": "Manual / IVT / DCT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Bluelink connected car",
            "Sunroof",
            "Digital cluster",
            "ADAS (top variant)",
            "Premium interiors",
        ],
    },
    {
        "id": 30,
        "name": "Maruti Suzuki Baleno",
        "brand": "Maruti Suzuki",
        "category": "Hatchback",
        "price": "₹7,50,000",
        "image": "/static/images/cars/maruti-suzuki-baleno.webp",
        "official_website": "https://www.marutisuzuki.com",
        "description": "Premium hatchback with Nexa dealership experience, good features, and refined engine.",
        "specs": {
            "Powertrain": "1.2L Dual Jet Petrol",
            "Horsepower": "90 hp",
            "0-100 km/h": "11.0 sec",
            "Top Speed": "170 km/h",
            "Transmission": "5-speed Manual / AMT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Nexa premium experience",
            "Head-up display",
            "Arkamys sound system",
            "Good fuel efficiency",
            "Large service network",
        ],
    },
    {
        "id": 31,
        "name": "Tata Punch",
        "brand": "Tata",
        "category": "SUV",
        "price": "₹7,00,000",
        "image": "/static/images/cars/tata-punch.webp",
        "official_website": "https://www.tatamotors.com",
        "description": "Micro SUV with SUV styling, 5-star safety rating, and urban-friendly dimensions.",
        "specs": {
            "Powertrain": "1.2L Revotron Petrol",
            "Horsepower": "86 hp",
            "0-100 km/h": "12.0 sec",
            "Top Speed": "165 km/h",
            "Transmission": "5-speed Manual / AMT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "5-star Global NCAP rating",
            "SUV styling",
            "High ground clearance",
            "Harman sound system",
            "Multiple drive modes",
        ],
    },
    {
        "id": 32,
        "name": "Hyundai Exter",
        "brand": "Hyundai",
        "category": "SUV",
        "price": "₹7,00,000",
        "image": "/static/images/cars/hyundai-exter.webp",
        "official_website": "https://www.hyundai.com",
        "description": "Compact micro SUV with dashcam, sunroof, and Hyundai's connected car tech.",
        "specs": {
            "Powertrain": "1.2L Kappa Petrol",
            "Horsepower": "83 hp",
            "0-100 km/h": "12.5 sec",
            "Top Speed": "160 km/h",
            "Transmission": "5-speed Manual / AMT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Industry-first dashcam",
            "Sunroof",
            "Bluelink connectivity",
            "6 airbags",
            "Stylish design",
        ],
    },
    {
        "id": 33,
        "name": "Mahindra Scorpio-N",
        "brand": "Mahindra",
        "category": "SUV",
        "price": "₹15,00,000",
        "image": "/static/images/cars/mahindra-scorpio-n.webp",
        "official_website": "https://www.mahindra.com",
        "description": "Bold SUV with powerful engine options, 4WD capability, and commanding road presence.",
        "specs": {
            "Powertrain": "2.0L mStallion Petrol / 2.2L Diesel",
            "Horsepower": "200 hp",
            "0-100 km/h": "8.5 sec",
            "Top Speed": "180 km/h",
            "Transmission": "6-speed Manual / Auto",
            "Drivetrain": "RWD / 4WD",
        },
        "highlights": [
            "AdrenoX connected tech",
            "Sony 3D sound system",
            "4WD with terrain modes",
            "Sunroof",
            "ADAS safety suite",
        ],
    },
    {
        "id": 34,
        "name": "Toyota Urban Cruiser Hyryder",
        "brand": "Toyota",
        "category": "SUV",
        "price": "₹12,00,000",
        "image": "/static/images/cars/toyota-urban-cruiser-hyryder.webp",
        "official_website": "https://www.toyota.com",
        "description": "Strong hybrid SUV with Toyota reliability, AWD option, and premium features.",
        "specs": {
            "Powertrain": "1.5L Strong Hybrid / TNGA Petrol",
            "Horsepower": "116 hp",
            "0-100 km/h": "10.5 sec",
            "Top Speed": "170 km/h",
            "Transmission": "e-CVT / 5-speed Manual",
            "Drivetrain": "FWD / AWD",
        },
        "highlights": [
            "Strong hybrid technology",
            "Panoramic sunroof",
            "360-degree camera",
            "Head-up display",
            "Toyota reliability",
        ],
    },
    {
        "id": 35,
        "name": "Maruti Suzuki Grand Vitara",
        "brand": "Maruti Suzuki",
        "category": "SUV",
        "price": "₹12,00,000",
        "image": "/static/images/cars/maruti-suzuki-grand-vitara.webp",
        "official_website": "https://www.marutisuzuki.com",
        "description": "Nexa's mid-size SUV with strong hybrid tech, sunroof, and premium cabin.",
        "specs": {
            "Powertrain": "1.5L Strong Hybrid / Petrol",
            "Horsepower": "116 hp",
            "0-100 km/h": "10.5 sec",
            "Top Speed": "170 km/h",
            "Transmission": "e-CVT / 5-speed Manual / AT",
            "Drivetrain": "FWD / AWD",
        },
        "highlights": [
            "Strong hybrid option",
            "Panoramic sunroof",
            "360-degree camera",
            "Head-up display",
            "Nexa premium experience",
        ],
    },
    {
        "id": 36,
        "name": "Kia Seltos GTX+",
        "brand": "Kia",
        "category": "SUV",
        "price": "₹18,00,000",
        "image": "/static/images/cars/kia-seltos-gtx.webp",
        "official_website": "https://www.kia.com",
        "description": "Premium compact SUV with bold design, connected features, and segment-first tech.",
        "specs": {
            "Powertrain": "1.5L Turbo Petrol / Diesel",
            "Horsepower": "160 hp",
            "0-100 km/h": "8.5 sec",
            "Top Speed": "190 km/h",
            "Transmission": "7-speed DCT / 6-speed AT / iMT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Bose sound system",
            "Ventilated seats",
            "10.25-inch touchscreen",
            "Blind spot view monitor",
            "Wireless charging",
        ],
    },
    {
        "id": 37,
        "name": "MG Astor",
        "brand": "MG",
        "category": "SUV",
        "price": "₹12,00,000",
        "image": "/static/images/cars/mg-astor.webp",
        "official_website": "https://www.mgmotor.co.in",
        "description": "AI-powered SUV with personal AI assistant, panoramic sunroof, and ADAS Level 2.",
        "specs": {
            "Powertrain": "1.3L Turbo Petrol / 1.5L NA Petrol",
            "Horsepower": "140 hp",
            "0-100 km/h": "9.5 sec",
            "Top Speed": "190 km/h",
            "Transmission": "CVT / Manual",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Personal AI assistant",
            "ADAS Level 2",
            "Panoramic skyroof",
            "Digital cluster",
            "Voice commands",
        ],
    },
    {
        "id": 38,
        "name": "Volkswagen Virtus",
        "brand": "Volkswagen",
        "category": "Sedan",
        "price": "₹13,00,000",
        "image": "/static/images/cars/volkswagen-virtus.webp",
        "official_website": "https://www.volkswagen.com",
        "description": "German-engineered sedan with MQB platform, turbo-petrol engines, and solid build quality.",
        "specs": {
            "Powertrain": "1.0L / 1.5L TSI Turbo Petrol",
            "Horsepower": "115 hp",
            "0-100 km/h": "9.5 sec",
            "Top Speed": "190 km/h",
            "Transmission": "6-speed MT / AT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "MQB platform",
            "Digital cockpit",
            "Ventilated seats",
            "Sunroof",
            "Solid build quality",
        ],
    },
    {
        "id": 39,
        "name": "Skoda Slavia",
        "brand": "Skoda",
        "category": "Sedan",
        "price": "₹13,00,000",
        "image": "/static/images/cars/skoda-slavia.webp",
        "official_website": "https://www.skoda-auto.com",
        "description": "European-styled sedan with turbo-petrol engines, spacious cabin, and solid build.",
        "specs": {
            "Powertrain": "1.0L / 1.5L TSI Turbo Petrol",
            "Horsepower": "115 hp",
            "0-100 km/h": "9.5 sec",
            "Top Speed": "195 km/h",
            "Transmission": "6-speed MT / AT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "TSI turbo-petrol engine",
            "Virtual cockpit",
            "Wireless smartphone link",
            "Rain-sensing wipers",
            "Solid build quality",
        ],
    },
    {
        "id": 40,
        "name": "Honda City e:HEV",
        "brand": "Honda",
        "category": "Sedan",
        "price": "₹19,00,000",
        "image": "/static/images/cars/honda-city-e-hev.webp",
        "official_website": "https://www.honda.com",
        "description": "Hybrid version of Honda City with strong hybrid tech, excellent mileage, and refined drive.",
        "specs": {
            "Powertrain": "1.5L Atkinson Cycle + Electric Motor",
            "Horsepower": "126 hp",
            "0-100 km/h": "9.0 sec",
            "Top Speed": "175 km/h",
            "Transmission": "e-CVT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Strong hybrid technology",
            "27 km/l mileage",
            "Honda Connect",
            "ADAS (top variant)",
            "Premium interiors",
        ],
    },
    {
        "id": 41,
        "name": "Tata Curvv",
        "brand": "Tata",
        "category": "SUV",
        "price": "₹12,00,000",
        "image": "/static/images/cars/tata-curvv.webp",
        "official_website": "https://www.tatamotors.com",
        "description": "Coupe SUV with striking design, EV and ICE options, and Tata's safety pedigree.",
        "specs": {
            "Powertrain": "1.2L Turbo Petrol / Electric",
            "Horsepower": "125 hp",
            "0-100 km/h": "9.0 sec",
            "Top Speed": "180 km/h",
            "Transmission": "6-speed Manual / DCT / Automatic",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Coupe SUV styling",
            "ADAS Level 2",
            "Panoramic sunroof",
            "12.3-inch touchscreen",
            "JBL sound system",
        ],
    },
    {
        "id": 42,
        "name": "Hyundai Creta N Line",
        "brand": "Hyundai",
        "category": "SUV",
        "price": "₹18,00,000",
        "image": "/static/images/cars/hyundai-creta-n-line.webp",
        "official_website": "https://www.hyundai.com",
        "description": "Sporty version of Creta with turbo-petrol engine, DCT, and N Line styling cues.",
        "specs": {
            "Powertrain": "1.5L Turbo GDi Petrol",
            "Horsepower": "160 hp",
            "0-100 km/h": "8.0 sec",
            "Top Speed": "195 km/h",
            "Transmission": "7-speed DCT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "N Line sport styling",
            "Turbo GDi engine",
            "7-speed DCT",
            "Sport-tuned suspension",
            "Dual exhaust tips",
        ],
    },
    {
        "id": 43,
        "name": "Maruti Suzuki Wagon R",
        "brand": "Maruti Suzuki",
        "category": "Hatchback",
        "price": "₹6,00,000",
        "image": "/static/images/cars/maruti-suzuki-wagon-r.webp",
        "official_website": "https://www.marutisuzuki.com",
        "description": "Tall-boy hatchback with spacious interior, good visibility, and affordable running costs.",
        "specs": {
            "Powertrain": "1.0L / 1.2L K-Series Petrol",
            "Horsepower": "82 hp",
            "0-100 km/h": "13.0 sec",
            "Top Speed": "155 km/h",
            "Transmission": "5-speed Manual / AMT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Spacious tall-boy design",
            "Good visibility",
            "Affordable maintenance",
            "Large service network",
            "CNG option available",
        ],
    },
    {
        "id": 44,
        "name": "Hyundai Santro",
        "brand": "Hyundai",
        "category": "Hatchback",
        "price": "₹5,00,000",
        "image": "/static/images/cars/hyundai-santro.webp",
        "official_website": "https://www.hyundai.com",
        "description": "Entry-level hatchback with modern design, touchscreen infotainment, and efficient engine.",
        "specs": {
            "Powertrain": "1.1L MPI Petrol",
            "Horsepower": "69 hp",
            "0-100 km/h": "14.0 sec",
            "Top Speed": "150 km/h",
            "Transmission": "5-speed Manual / AMT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Touchscreen infotainment",
            "Mild hybrid tech",
            "Rear parking sensors",
            "Affordable pricing",
            "Hyundai service network",
        ],
    },
    {
        "id": 45,
        "name": "Tata Tiago",
        "brand": "Tata",
        "category": "Hatchback",
        "price": "₹6,00,000",
        "image": "/static/images/cars/tata-tiago.webp",
        "official_website": "https://www.tatamotors.com",
        "description": "Compact hatchback with solid build quality, stylish design, and feature-rich cabin.",
        "specs": {
            "Powertrain": "1.2L Revotron Petrol",
            "Horsepower": "86 hp",
            "0-100 km/h": "12.5 sec",
            "Top Speed": "160 km/h",
            "Transmission": "5-speed Manual / AMT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Solid build quality",
            "Harman sound system",
            "Electric sunroof",
            "4-star safety rating",
            "CNG option available",
        ],
    },
    {
        "id": 46,
        "name": "Honda Amaze",
        "brand": "Honda",
        "category": "Sedan",
        "price": "₹8,00,000",
        "image": "/static/images/cars/honda-amaze.webp",
        "official_website": "https://www.honda.com",
        "description": "Compact sedan with spacious cabin, CVT option, and Honda's renowned reliability.",
        "specs": {
            "Powertrain": "1.2L i-DTEC Diesel / 1.2L Petrol",
            "Horsepower": "100 hp",
            "0-100 km/h": "11.0 sec",
            "Top Speed": "175 km/h",
            "Transmission": "5-speed Manual / CVT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Spacious cabin",
            "Diesel engine option",
            "CVT automatic",
            "Good fuel efficiency",
            "Honda reliability",
        ],
    },
    {
        "id": 47,
        "name": "Renault Kiger",
        "brand": "Renault",
        "category": "SUV",
        "price": "₹7,00,000",
        "image": "/static/images/cars/renault-kiger.webp",
        "official_website": "https://www.renault.com",
        "description": "Stylish compact SUV with turbo-petrol engine, connected features, and competitive pricing.",
        "specs": {
            "Powertrain": "1.0L Turbo Petrol / 1.0L NA Petrol",
            "Horsepower": "100 hp",
            "0-100 km/h": "11.0 sec",
            "Top Speed": "170 km/h",
            "Transmission": "5-speed Manual / CVT / AMT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Turbo-petrol engine",
            "Connected car tech",
            "Wireless charging",
            "Stylish design",
            "Competitive pricing",
        ],
    },
    {
        "id": 48,
        "name": "Nissan Magnite",
        "brand": "Nissan",
        "category": "SUV",
        "price": "₹7,00,000",
        "image": "/static/images/cars/nissan-magnite.webp",
        "official_website": "https://www.nissan.com",
        "description": "Compact SUV with bold styling, turbo-petrol engine, and Nissan's global platform.",
        "specs": {
            "Powertrain": "1.0L Turbo Petrol / 1.0L NA Petrol",
            "Horsepower": "100 hp",
            "0-100 km/h": "11.0 sec",
            "Top Speed": "170 km/h",
            "Transmission": "5-speed Manual / CVT / AMT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Bold SUV styling",
            "Turbo-petrol engine",
            "Wireless Apple CarPlay",
            "Good ground clearance",
            "Competitive pricing",
        ],
    },
    {
        "id": 49,
        "name": "Mahindra XUV300",
        "brand": "Mahindra",
        "category": "SUV",
        "price": "₹10,00,000",
        "image": "/static/images/cars/mahindra-xuv300.webp",
        "official_website": "https://www.mahindra.com",
        "description": "Sub-compact SUV with strong build, turbo-petrol and diesel options, and safety features.",
        "specs": {
            "Powertrain": "1.2L mStallion Turbo Petrol / 1.5L Diesel",
            "Horsepower": "110 hp",
            "0-100 km/h": "10.5 sec",
            "Top Speed": "175 km/h",
            "Transmission": "6-speed Manual / AMT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Strong build quality",
            "7 airbags",
            "Sunroof",
            "Dual-zone climate",
            "Good safety rating",
        ],
    },
    {
        "id": 50,
        "name": "Tata Safari",
        "brand": "Tata",
        "category": "SUV",
        "price": "₹18,00,000",
        "image": "/static/images/cars/tata-safari.webp",
        "official_website": "https://www.tatamotors.com",
        "description": "Bold 6/7-seater SUV with Impact 2.0 design, ADAS, and strong road presence.",
        "specs": {
            "Powertrain": "2.0L Kryotec Diesel",
            "Horsepower": "170 hp",
            "0-100 km/h": "10.0 sec",
            "Top Speed": "180 km/h",
            "Transmission": "6-speed Manual / Automatic",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "6/7-seater layout",
            "ADAS safety suite",
            "Panoramic sunroof",
            "JBL sound system",
            "Impact 2.0 design",
        ],
    },
    {
        "id": 51,
        "name": "MG Hector Plus",
        "brand": "MG",
        "category": "SUV",
        "price": "₹18,00,000",
        "image": "/static/images/cars/mg-hector-plus.webp",
        "official_website": "https://www.mgmotor.co.in",
        "description": "6/7-seater SUV with large touchscreen, sunroof, and i-SMART connected tech.",
        "specs": {
            "Powertrain": "1.5L Turbo Petrol / 2.0L Diesel",
            "Horsepower": "143 hp",
            "0-100 km/h": "9.5 sec",
            "Top Speed": "185 km/h",
            "Transmission": "6-speed Manual / CVT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "6/7-seater layout",
            "10.4-inch touchscreen",
            "Panoramic sunroof",
            "i-SMART connected tech",
            "Captain seats",
        ],
    },
    {
        "id": 52,
        "name": "Kia Carens",
        "brand": "Kia",
        "category": "MPV",
        "price": "₹12,00,000",
        "image": "/static/images/cars/kia-carens.webp",
        "official_website": "https://www.kia.com",
        "description": "Stylish MPV with SUV-like design, connected features, and flexible seating options.",
        "specs": {
            "Powertrain": "1.5L Turbo Petrol / 1.5L Diesel",
            "Horsepower": "160 hp",
            "0-100 km/h": "9.0 sec",
            "Top Speed": "185 km/h",
            "Transmission": "6-speed MT / iMT / 7-speed DCT / 6-speed AT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "SUV-like MPV design",
            "6/7-seater options",
            "Connected car tech",
            "Sunroof",
            "Premium cabin",
        ],
    },
    {
        "id": 53,
        "name": "Toyota Innova Hycross",
        "brand": "Toyota",
        "category": "MPV",
        "price": "₹20,00,000",
        "image": "/static/images/cars/toyota-innova-hycross.webp",
        "official_website": "https://www.toyota.com",
        "description": "Premium MPV with strong hybrid tech, spacious cabin, and Toyota reliability.",
        "specs": {
            "Powertrain": "2.0L Strong Hybrid / 2.0L Petrol",
            "Horsepower": "186 hp",
            "0-100 km/h": "9.0 sec",
            "Top Speed": "180 km/h",
            "Transmission": "e-CVT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Strong hybrid technology",
            "Spacious 7-seater cabin",
            "Panoramic sunroof",
            "ADAS (top variant)",
            "Toyota reliability",
        ],
    },
    {
        "id": 54,
        "name": "Kia Sonet",
        "brand": "Kia",
        "category": "SUV",
        "price": "₹9,00,000",
        "image": "/static/images/cars/kia-sonet.webp",
        "official_website": "https://www.kia.com",
        "description": "Compact SUV with bold design, connected features, and multiple engine options.",
        "specs": {
            "Powertrain": "1.2L NA / 1.0L Turbo / 1.5L Diesel",
            "Horsepower": "83 hp",
            "0-100 km/h": "11.5 sec",
            "Top Speed": "170 km/h",
            "Transmission": "5-speed MT / iMT / 7-speed DCT / 6-speed AT",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Bold design",
            "Connected car tech",
            "Sunroof",
            "Bose sound system",
            "Multiple engine options",
        ],
    },
    {
        "id": 55,
        "name": "Hyundai Tucson",
        "brand": "Hyundai",
        "category": "SUV",
        "price": "₹32,00,000",
        "image": "/static/images/cars/hyundai-tucson.webp",
        "official_website": "https://www.hyundai.com",
        "description": "Premium SUV with parametric design, ADAS Level 2, and powerful engine options.",
        "specs": {
            "Powertrain": "2.0L Petrol / 2.0L Diesel",
            "Horsepower": "159 hp",
            "0-100 km/h": "10.5 sec",
            "Top Speed": "195 km/h",
            "Transmission": "6-speed AT / 8-speed AT",
            "Drivetrain": "FWD / AWD",
        },
        "highlights": [
            "Parametric design",
            "ADAS Level 2",
            "Panoramic sunroof",
            "Digital cluster",
            "Bose sound system",
        ],
    },
    {
        "id": 56,
        "name": "Volvo XC90",
        "brand": "Volvo",
        "category": "Luxury SUV",
        "price": "₹95,00,000",
        "image": "/static/images/cars/volvo-xc90.webp",
        "official_website": "https://www.volvocars.com",
        "description": "Swedish luxury SUV with hybrid tech, safety-first approach, and premium craftsmanship.",
        "specs": {
            "Powertrain": "2.0L Turbo + Electric (Recharge)",
            "Horsepower": "455 hp",
            "0-100 km/h": "5.4 sec",
            "Top Speed": "180 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "Recharge hybrid technology",
            "Pilot Assist safety",
            "Bowers & Wilkins audio",
            "7-seater luxury cabin",
            "Scandinavian design",
        ],
    },
    {
        "id": 57,
        "name": "BMW X5",
        "brand": "BMW",
        "category": "Luxury SUV",
        "price": "₹95,00,000",
        "image": "/static/images/cars/bmw-x5.webp",
        "official_website": "https://www.bmw.com",
        "description": "BMW's flagship SUV with powerful engines, luxury features, and advanced driving dynamics.",
        "specs": {
            "Powertrain": "3.0L Turbo Inline-6",
            "Horsepower": "340 hp",
            "0-100 km/h": "5.5 sec",
            "Top Speed": "240 km/h",
            "Transmission": "8-speed Steptronic",
            "Drivetrain": "xDrive AWD",
        },
        "highlights": [
            "BMW xDrive AWD",
            "Curved display dashboard",
            "Panoramic sky lounge",
            "Bowers & Wilkins audio",
            "Driving Assistant Professional",
        ],
    },
    {
        "id": 58,
        "name": "Mercedes-Benz GLE",
        "brand": "Mercedes-Benz",
        "category": "Luxury SUV",
        "price": "₹1,00,00,000",
        "image": "/static/images/cars/mercedes-benz-gle.webp",
        "official_website": "https://www.mercedes-benz.com",
        "description": "Luxury SUV with MBUX Hyperscreen, air suspension, and Mercedes-Benz refinement.",
        "specs": {
            "Powertrain": "3.0L Turbo Inline-6",
            "Horsepower": "367 hp",
            "0-100 km/h": "5.7 sec",
            "Top Speed": "240 km/h",
            "Transmission": "9-speed Automatic",
            "Drivetrain": "4MATIC AWD",
        },
        "highlights": [
            "MBUX Hyperscreen",
            "AIRMATIC air suspension",
            "Burmeister sound system",
            "Executive rear seats",
            "Energizing comfort control",
        ],
    },
    {
        "id": 59,
        "name": "Audi Q8",
        "brand": "Audi",
        "category": "Luxury SUV",
        "price": "₹1,30,00,000",
        "image": "/static/images/cars/audi-q8.webp",
        "official_website": "https://www.audi.com",
        "description": "Luxury coupe SUV with quattro AWD, virtual cockpit, and Audi's premium craftsmanship.",
        "specs": {
            "Powertrain": "3.0L Turbo V6",
            "Horsepower": "340 hp",
            "0-100 km/h": "5.9 sec",
            "Top Speed": "250 km/h",
            "Transmission": "8-speed Tiptronic",
            "Drivetrain": "quattro AWD",
        },
        "highlights": [
            "quattro AWD system",
            "Virtual Cockpit Plus",
            "MMI touch response",
            "Adaptive air suspension",
            "Matrix LED headlights",
        ],
    },
    {
        "id": 60,
        "name": "Lexus RX",
        "brand": "Lexus",
        "category": "Luxury SUV",
        "price": "₹1,10,00,000",
        "image": "/static/images/cars/lexus-rx.webp",
        "official_website": "https://www.lexus.com",
        "description": "Lexus luxury SUV with hybrid tech, exceptional craftsmanship, and refined ride quality.",
        "specs": {
            "Powertrain": "2.5L Hybrid / 3.5L V6",
            "Horsepower": "249 hp",
            "0-100 km/h": "7.5 sec",
            "Top Speed": "200 km/h",
            "Transmission": "e-CVT / 8-speed Automatic",
            "Drivetrain": "E-Four AWD",
        },
        "highlights": [
            "Lexus hybrid system",
            "Takumi craftsmanship",
            "Mark Levinson audio",
            "Adaptive suspension",
            "Lexus Safety System+",
        ],
    },
    {
        "id": 61,
        "name": "Ferrari 812 Superfast",
        "brand": "Ferrari",
        "category": "Supercar",
        "price": "₹5,20,00,000",
        "image": "/static/images/cars/ferrari-812-superfast.webp",
        "official_website": "https://www.ferrari.com",
        "description": "Ferrari's flagship V12 grand tourer with 800 hp and breathtaking performance.",
        "specs": {
            "Powertrain": "6.5L Naturally Aspirated V12",
            "Horsepower": "800 hp",
            "0-100 km/h": "2.9 sec",
            "Top Speed": "340 km/h",
            "Transmission": "7-speed Dual Clutch",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "800 hp V12 engine",
            "340 km/h top speed",
            "Aerospace materials",
            "Active aerodynamics",
            "Ferrari DNA",
        ],
    },
    {
        "id": 62,
        "name": "Ferrari SF90 Stradale",
        "brand": "Ferrari",
        "category": "Supercar",
        "price": "₹7,50,00,000",
        "image": "/static/images/cars/ferrari-sf90-stradale.webp",
        "official_website": "https://www.ferrari.com",
        "description": "Ferrari's first plug-in hybrid supercar with 1,000 hp combined output.",
        "specs": {
            "Powertrain": "4.0L Twin-Turbo V8 + 3 Electric Motors",
            "Horsepower": "1,000 hp",
            "0-100 km/h": "2.5 sec",
            "Top Speed": "340 km/h",
            "Transmission": "8-speed Dual Clutch",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "1,000 hp hybrid powertrain",
            "Plug-in hybrid system",
            "eAWD performance",
            "Ferrari eManettino",
            "Carbon fiber chassis",
        ],
    },
    {
        "id": 63,
        "name": "Lamborghini Aventador SVJ",
        "brand": "Lamborghini",
        "category": "Supercar",
        "price": "₹6,50,00,000",
        "image": "/static/images/cars/lamborghini-aventador-svj.webp",
        "official_website": "https://www.lamborghini.com",
        "description": "The ultimate Lamborghini V12 supercar with ALA aerodynamics and track performance.",
        "specs": {
            "Powertrain": "6.5L Naturally Aspirated V12",
            "Horsepower": "770 hp",
            "0-100 km/h": "2.8 sec",
            "Top Speed": "350 km/h",
            "Transmission": "7-speed ISR",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "770 hp V12 engine",
            "ALA aerodynamics",
            "350 km/h top speed",
            "Nürburgring record",
            "Carbon fiber monocoque",
        ],
    },
    {
        "id": 64,
        "name": "McLaren 720S",
        "brand": "McLaren",
        "category": "Supercar",
        "price": "₹4,80,00,000",
        "image": "/static/images/cars/mclaren-720s.webp",
        "official_website": "https://www.mclaren.com",
        "description": "British supercar with twin-turbo V8 and carbon fiber monocage construction.",
        "specs": {
            "Powertrain": "4.0L Twin-Turbo V8",
            "Horsepower": "720 hp",
            "0-100 km/h": "2.9 sec",
            "Top Speed": "341 km/h",
            "Transmission": "7-speed Dual Clutch",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "720 hp twin-turbo V8",
            "Carbon fiber monocage",
            "341 km/h top speed",
            "Proactive chassis control",
            "Dihedral doors",
        ],
    },
    {
        "id": 65,
        "name": "Porsche 911 Turbo S",
        "brand": "Porsche",
        "category": "Supercar",
        "price": "₹2,50,00,000",
        "image": "/static/images/cars/porsche-911-turbo-s.webp",
        "official_website": "https://www.porsche.com",
        "description": "Porsche's ultimate 911 with turbocharged flat-six and AWD performance.",
        "specs": {
            "Powertrain": "3.8L Twin-Turbo Flat-6",
            "Horsepower": "640 hp",
            "0-100 km/h": "2.7 sec",
            "Top Speed": "330 km/h",
            "Transmission": "8-speed PDK",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "640 hp flat-six engine",
            "Porsche AWD system",
            "330 km/h top speed",
            "PDK transmission",
            "Iconic 911 design",
        ],
    },
    {
        "id": 66,
        "name": "Audi R8",
        "brand": "Audi",
        "category": "Supercar",
        "price": "₹2,30,00,000",
        "image": "/static/images/cars/audi-r8.webp",
        "official_website": "https://www.audi.com",
        "description": "Audi's mid-engine supercar with naturally aspirated V10 and quattro AWD.",
        "specs": {
            "Powertrain": "5.2L Naturally Aspirated V10",
            "Horsepower": "570 hp",
            "0-100 km/h": "3.4 sec",
            "Top Speed": "330 km/h",
            "Transmission": "7-speed S tronic",
            "Drivetrain": "quattro AWD",
        },
        "highlights": [
            "570 hp V10 engine",
            "quattro permanent AWD",
            "Virtual cockpit",
            "Magnetic ride suspension",
            "Audi Sport heritage",
        ],
    },
    {
        "id": 67,
        "name": "Mercedes-AMG GT Black Series",
        "brand": "Mercedes-Benz",
        "category": "Supercar",
        "price": "₹4,50,00,000",
        "image": "/static/images/cars/mercedes-amg-gt-black-series.webp",
        "official_website": "https://www.mercedes-benz.com",
        "description": "Track-focused AMG with 730 hp V8 and extreme aerodynamics.",
        "specs": {
            "Powertrain": "4.0L Twin-Turbo V8",
            "Horsepower": "730 hp",
            "0-100 km/h": "3.2 sec",
            "Top Speed": "325 km/h",
            "Transmission": "7-speed Dual Clutch",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "730 hp AMG V8",
            "Track-focused aerodynamics",
            "325 km/h top speed",
            "Carbon fiber body",
            "AMG performance",
        ],
    },
    {
        "id": 68,
        "name": "Chevrolet Corvette C8 Z06",
        "brand": "Chevrolet",
        "category": "Supercar",
        "price": "₹1,40,00,000",
        "image": "/static/images/cars/chevrolet-corvette-c8-z06.webp",
        "official_website": "https://www.chevrolet.com",
        "description": "Mid-engine American supercar with flat-plane crank V8.",
        "specs": {
            "Powertrain": "5.5L Naturally Aspirated V8",
            "Horsepower": "670 hp",
            "0-100 km/h": "2.6 sec",
            "Top Speed": "315 km/h",
            "Transmission": "8-speed Dual Clutch",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "670 hp flat-plane V8",
            "Mid-engine layout",
            "315 km/h top speed",
            "Dual clutch transmission",
            "American supercar",
        ],
    },
    {
        "id": 69,
        "name": "Rolls-Royce Phantom",
        "brand": "Rolls-Royce",
        "category": "Luxury Sedan",
        "price": "₹9,50,00,000",
        "image": "/static/images/cars/rolls-royce-phantom.webp",
        "official_website": "https://www.rolls-royce.com",
        "description": "The ultimate luxury sedan with handcrafted craftsmanship and V12 power.",
        "specs": {
            "Powertrain": "6.75L Twin-Turbo V12",
            "Horsepower": "563 hp",
            "0-100 km/h": "5.4 sec",
            "Top Speed": "250 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "Handcrafted luxury",
            "563 hp V12 engine",
            "Starlight headliner",
            "Rear seating suite",
            "Silent ride",
        ],
    },
    {
        "id": 70,
        "name": "Bentley Flying Spur",
        "brand": "Bentley",
        "category": "Luxury Sedan",
        "price": "₹3,80,00,000",
        "image": "/static/images/cars/bentley-flying-spur.webp",
        "official_website": "https://www.bentleymotors.com",
        "description": "British luxury grand tourer with W12 power and opulent interior.",
        "specs": {
            "Powertrain": "6.0L Twin-Turbo W12",
            "Horsepower": "626 hp",
            "0-100 km/h": "3.7 sec",
            "Top Speed": "333 km/h",
            "Transmission": "8-speed Dual Clutch",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "626 hp W12 engine",
            "Handcrafted interior",
            "333 km/h top speed",
            "AWD performance",
            "British luxury",
        ],
    },
    {
        "id": 71,
        "name": "Mercedes-Maybach S-Class",
        "brand": "Mercedes-Benz",
        "category": "Luxury Sedan",
        "price": "₹2,80,00,000",
        "image": "/static/images/cars/mercedes-maybach-s-class.webp",
        "official_website": "https://www.mercedes-benz.com",
        "description": "Ultra-luxury sedan with executive rear seating and V8 power.",
        "specs": {
            "Powertrain": "4.0L Twin-Turbo V8",
            "Horsepower": "496 hp",
            "0-100 km/h": "4.8 sec",
            "Top Speed": "250 km/h",
            "Transmission": "9-speed Automatic",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "496 hp V8 engine",
            "Executive rear seats",
            "Maybach luxury",
            "AIRMATIC suspension",
            "Burmeister sound",
        ],
    },
    {
        "id": 72,
        "name": "BMW 7 Series",
        "brand": "BMW",
        "category": "Luxury Sedan",
        "price": "₹2,10,00,000",
        "image": "/static/images/cars/bmw-7-series.webp",
        "official_website": "https://www.bmw.com",
        "description": "BMW's flagship luxury sedan with hybrid tech and executive comfort.",
        "specs": {
            "Powertrain": "3.0L Turbo Inline-6 + Electric",
            "Horsepower": "381 hp",
            "0-100 km/h": "5.3 sec",
            "Top Speed": "250 km/h",
            "Transmission": "8-speed Steptronic",
            "Drivetrain": "xDrive AWD",
        },
        "highlights": [
            "381 hp hybrid powertrain",
            "BMW iDrive system",
            "Executive lounge seating",
            "Crystal glassware",
            "BMW luxury",
        ],
    },
    {
        "id": 73,
        "name": "Audi A8 L",
        "brand": "Audi",
        "category": "Luxury Sedan",
        "price": "₹1,70,00,000",
        "image": "/static/images/cars/audi-a8-l.webp",
        "official_website": "https://www.audi.com",
        "description": "Audi's flagship luxury sedan with quattro AWD and advanced tech.",
        "specs": {
            "Powertrain": "3.0L Turbo V6 + Electric",
            "Horsepower": "340 hp",
            "0-100 km/h": "5.6 sec",
            "Top Speed": "250 km/h",
            "Transmission": "8-speed Tiptronic",
            "Drivetrain": "quattro AWD",
        },
        "highlights": [
            "quattro AWD system",
            "Virtual cockpit",
            "MMI touch response",
            "Adaptive air suspension",
            "Audi luxury",
        ],
    },
    {
        "id": 74,
        "name": "Lexus LS 500h",
        "brand": "Lexus",
        "category": "Luxury Sedan",
        "price": "₹2,00,00,000",
        "image": "/static/images/cars/lexus-ls-500h.webp",
        "official_website": "https://www.lexus.com",
        "description": "Japanese luxury hybrid sedan with exceptional craftsmanship.",
        "specs": {
            "Powertrain": "3.5L V6 Hybrid",
            "Horsepower": "354 hp",
            "0-100 km/h": "5.4 sec",
            "Top Speed": "250 km/h",
            "Transmission": "Multi-Stage Hybrid",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "354 hp hybrid system",
            "Takumi craftsmanship",
            "Mark Levinson audio",
            "Adaptive suspension",
            "Lexus reliability",
        ],
    },
    {
        "id": 75,
        "name": "Tesla Model X Plaid",
        "brand": "Tesla",
        "category": "Electric SUV",
        "price": "₹1,90,00,000",
        "image": "/static/images/cars/tesla-model-x-plaid.webp",
        "official_website": "https://www.tesla.com",
        "description": "Electric SUV with falcon-wing doors and tri-motor performance.",
        "specs": {
            "Powertrain": "Tri-motor AWD Electric",
            "Horsepower": "1,020 hp",
            "0-100 km/h": "2.6 sec",
            "Top Speed": "262 km/h",
            "Range": "547 km",
            "Battery": "100 kWh",
        },
        "highlights": [
            "1,020 hp tri-motor",
            "Falcon-wing doors",
            "547 km range",
            "Autopilot capability",
            "7-seater option",
        ],
    },
    {
        "id": 76,
        "name": "Mercedes-Benz EQS SUV",
        "brand": "Mercedes-Benz",
        "category": "Electric SUV",
        "price": "₹1,60,00,000",
        "image": "/static/images/cars/mercedes-benz-eqs-suv.webp",
        "official_website": "https://www.mercedes-benz.com",
        "description": "Luxury electric SUV with MBUX Hyperscreen and long range.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "536 hp",
            "0-100 km/h": "4.6 sec",
            "Top Speed": "210 km/h",
            "Range": "600 km",
            "Battery": "107.8 kWh",
        },
        "highlights": [
            "536 hp electric powertrain",
            "MBUX Hyperscreen",
            "600 km range",
            "7-seater layout",
            "Mercedes luxury",
        ],
    },
    {
        "id": 77,
        "name": "BMW i7",
        "brand": "BMW",
        "category": "Electric Sedan",
        "price": "₹1,90,00,000",
        "image": "/static/images/cars/bmw-i7.webp",
        "official_website": "https://www.bmw.com",
        "description": "BMW's flagship electric luxury sedan with BMW iDrive and luxury features.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "544 hp",
            "0-100 km/h": "4.7 sec",
            "Top Speed": "240 km/h",
            "Range": "625 km",
            "Battery": "101.7 kWh",
        },
        "highlights": [
            "544 hp electric powertrain",
            "BMW iDrive 8.5",
            "625 km range",
            "31-inch theater screen",
            "BMW luxury",
        ],
    },
    {
        "id": 78,
        "name": "Lucid Air Sapphire",
        "brand": "Lucid",
        "category": "Electric Sedan",
        "price": "₹2,50,00,000",
        "image": "/static/images/cars/lucid-air-sapphire.webp",
        "official_website": "https://lucidmotors.com",
        "description": "American electric sedan with 1,200+ hp and record-setting range.",
        "specs": {
            "Powertrain": "Tri-motor AWD Electric",
            "Horsepower": "1,234 hp",
            "0-100 km/h": "1.9 sec",
            "Top Speed": "327 km/h",
            "Range": "687 km",
            "Battery": "118 kWh",
        },
        "highlights": [
            "1,234 hp tri-motor",
            "687 km range",
            "1.9 sec 0-100 km/h",
            "Lucid technology",
            "American EV",
        ],
    },
    {
        "id": 79,
        "name": "Porsche Taycan Turbo S",
        "brand": "Porsche",
        "category": "Electric Sedan",
        "price": "₹2,30,00,000",
        "image": "/static/images/cars/porsche-taycan-turbo-s.webp",
        "official_website": "https://www.porsche.com",
        "description": "Porsche's first electric sports sedan with 800V architecture.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "761 hp",
            "0-100 km/h": "2.8 sec",
            "Top Speed": "290 km/h",
            "Range": "450 km",
            "Battery": "93.4 kWh",
        },
        "highlights": [
            "761 hp electric powertrain",
            "800V architecture",
            "Porsche performance",
            "AWD traction",
            "Electric sports sedan",
        ],
    },
    {
        "id": 80,
        "name": "BMW M3 Competition",
        "brand": "BMW",
        "category": "Sports Coupe",
        "price": "₹1,80,00,000",
        "image": "/static/images/cars/bmw-m3-competition.webp",
        "official_website": "https://www.bmw.com",
        "description": "BMW's ultimate M3 with twin-turbo inline-six and M xDrive.",
        "specs": {
            "Powertrain": "3.0L Twin-Turbo Inline-6",
            "Horsepower": "510 hp",
            "0-100 km/h": "3.5 sec",
            "Top Speed": "290 km/h",
            "Transmission": "8-speed M Steptronic",
            "Drivetrain": "M xDrive AWD",
        },
        "highlights": [
            "510 hp inline-six",
            "M xDrive AWD",
            "290 km/h top speed",
            "M Sport suspension",
            "Iconic M3",
        ],
    },
    {
        "id": 81,
        "name": "Mercedes-AMG C63 S",
        "brand": "Mercedes-Benz",
        "category": "Sports Coupe",
        "price": "₹1,40,00,000",
        "image": "/static/images/cars/mercedes-amg-c63-s.webp",
        "official_website": "https://www.mercedes-benz.com",
        "description": "AMG's compact performance sedan with hybrid V4 power.",
        "specs": {
            "Powertrain": "2.0L Turbo Inline-4 + Electric",
            "Horsepower": "680 hp",
            "0-100 km/h": "3.4 sec",
            "Top Speed": "280 km/h",
            "Transmission": "9-speed AMG Speedshift",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "680 hp hybrid powertrain",
            "AMG performance",
            "280 km/h top speed",
            "AWD system",
            "Compact luxury",
        ],
    },
    {
        "id": 82,
        "name": "Audi RS5",
        "brand": "Audi",
        "category": "Sports Coupe",
        "price": "₹1,20,00,000",
        "image": "/static/images/cars/audi-rs5.webp",
        "official_website": "https://www.audi.com",
        "description": "Audi's performance coupe with twin-turbo V6 and quattro AWD.",
        "specs": {
            "Powertrain": "2.9L Twin-Turbo V6",
            "Horsepower": "450 hp",
            "0-100 km/h": "3.9 sec",
            "Top Speed": "280 km/h",
            "Transmission": "8-speed Tiptronic",
            "Drivetrain": "quattro AWD",
        },
        "highlights": [
            "450 hp twin-turbo V6",
            "quattro AWD system",
            "Virtual cockpit",
            "Sport exhaust",
            "Audi Sport",
        ],
    },
    {
        "id": 83,
        "name": "Ford Mustang Shelby GT500",
        "brand": "Ford",
        "category": "Muscle Coupe",
        "price": "₹1,50,00,000",
        "image": "/static/images/cars/ford-mustang-shelby-gt500.webp",
        "official_website": "https://www.ford.com",
        "description": "Ultimate Mustang with supercharged V8 and track performance.",
        "specs": {
            "Powertrain": "5.2L Supercharged V8",
            "Horsepower": "760 hp",
            "0-100 km/h": "3.5 sec",
            "Top Speed": "290 km/h",
            "Transmission": "7-speed Dual Clutch",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "760 hp supercharged V8",
            "7-speed dual clutch",
            "290 km/h top speed",
            "Track performance",
            "American muscle",
        ],
    },
    {
        "id": 84,
        "name": "Dodge Challenger SRT Hellcat",
        "brand": "Dodge",
        "category": "Muscle Coupe",
        "price": "₹1,10,00,000",
        "image": "/static/images/cars/dodge-challenger-srt-hellcat.webp",
        "official_website": "https://www.dodge.com",
        "description": "American muscle with supercharged HEMI V8 and raw power.",
        "specs": {
            "Powertrain": "6.2L Supercharged V8",
            "Horsepower": "717 hp",
            "0-100 km/h": "3.6 sec",
            "Top Speed": "325 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "717 hp HEMI V8",
            "American muscle",
            "325 km/h top speed",
            "Supercharged power",
            "Iconic design",
        ],
    },
    {
        "id": 85,
        "name": "Lamborghini Urus",
        "brand": "Lamborghini",
        "category": "Luxury SUV",
        "price": "₹4,50,00,000",
        "image": "/static/images/cars/lamborghini-urus.webp",
        "official_website": "https://www.lamborghini.com",
        "description": "Lamborghini's super SUV with V8 power and exotic styling.",
        "specs": {
            "Powertrain": "4.0L Twin-Turbo V8",
            "Horsepower": "657 hp",
            "0-100 km/h": "3.6 sec",
            "Top Speed": "305 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "657 hp twin-turbo V8",
            "305 km/h top speed",
            "Lamborghini styling",
            "AWD performance",
            "Super SUV",
        ],
    },
    {
        "id": 86,
        "name": "Aston Martin DB12",
        "brand": "Aston Martin",
        "category": "Sports Coupe",
        "price": "₹4,80,00,000",
        "image": "/static/images/cars/aston-martin-db12.webp",
        "official_website": "https://www.astonmartin.com",
        "description": "British grand tourer with twin-turbo V8 and timeless design.",
        "specs": {
            "Powertrain": "4.0L Twin-Turbo V8",
            "Horsepower": "680 hp",
            "0-100 km/h": "3.5 sec",
            "Top Speed": "325 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "680 hp twin-turbo V8",
            "325 km/h top speed",
            "British craftsmanship",
            "Grand tourer",
            "Aston Martin",
        ],
    },
    {
        "id": 87,
        "name": "Maserati MC20",
        "brand": "Maserati",
        "category": "Supercar",
        "price": "₹3,80,00,000",
        "image": "/static/images/cars/maserati-mc20.webp",
        "official_website": "https://www.maserati.com",
        "description": "Maserati's modern supercar with Nettuno V6 and carbon fiber tub.",
        "specs": {
            "Powertrain": "3.0L Twin-Turbo V6",
            "Horsepower": "630 hp",
            "0-100 km/h": "2.9 sec",
            "Top Speed": "325 km/h",
            "Transmission": "8-speed Dual Clutch",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "630 hp V6 engine",
            "Carbon fiber tub",
            "325 km/h top speed",
            "Maserati heritage",
            "Italian supercar",
        ],
    },
    {
        "id": 88,
        "name": "Jaguar F-Type R",
        "brand": "Jaguar",
        "category": "Sports Coupe",
        "price": "₹1,10,00,000",
        "image": "/static/images/cars/jaguar-f-type-r.webp",
        "official_website": "https://www.jaguar.com",
        "description": "British sports car with supercharged V8 and agile handling.",
        "specs": {
            "Powertrain": "5.0L Supercharged V8",
            "Horsepower": "575 hp",
            "0-100 km/h": "3.7 sec",
            "Top Speed": "300 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "575 hp supercharged V8",
            "300 km/h top speed",
            "Jaguar design",
            "AWD system",
            "British sports car",
        ],
    },
    {
        "id": 89,
        "name": "Hyundai Ioniq 5 N",
        "brand": "Hyundai",
        "category": "Electric Crossover",
        "price": "₹45,00,000",
        "image": "/static/images/cars/hyundai-ioniq-5-n.webp",
        "official_website": "https://www.hyundai.com",
        "description": "Hyundai's performance electric crossover with 601 hp and track mode.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "601 hp",
            "0-100 km/h": "3.5 sec",
            "Top Speed": "260 km/h",
            "Range": "448 km",
            "Battery": "84 kWh",
        },
        "highlights": [
            "601 hp electric powertrain",
            "Track mode",
            "448 km range",
            "N performance",
            "Electric crossover",
        ],
    },
    {
        "id": 90,
        "name": "Kia EV6 GT",
        "brand": "Kia",
        "category": "Electric Crossover",
        "price": "₹65,00,000",
        "image": "/static/images/cars/kia-ev6-gt.webp",
        "official_website": "https://www.kia.com",
        "description": "Kia's performance electric crossover with dual-motor AWD.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "585 hp",
            "0-100 km/h": "3.5 sec",
            "Top Speed": "260 km/h",
            "Range": "424 km",
            "Battery": "77.4 kWh",
        },
        "highlights": [
            "585 hp electric powertrain",
            "GT performance",
            "424 km range",
            "800V charging",
            "Kia EV6 GT",
        ],
    },
    {
        "id": 91,
        "name": "MG Cyberster",
        "brand": "MG",
        "category": "Electric Crossover",
        "price": "₹60,00,000",
        "image": "/static/images/cars/mg-cyberster.webp",
        "official_website": "https://www.mgmotor.co.in",
        "description": "MG's electric roadster with retro-futuristic design and performance.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "475 hp",
            "0-100 km/h": "3.2 sec",
            "Top Speed": "200 km/h",
            "Range": "520 km",
            "Battery": "77 kWh",
        },
        "highlights": [
            "475 hp electric powertrain",
            "Electric roadster",
            "520 km range",
            "Retro-futuristic design",
            "MG performance",
        ],
    },
    {
        "id": 92,
        "name": "Tata Curvv EV",
        "brand": "Tata",
        "category": "Electric SUV",
        "price": "₹18,00,000",
        "image": "/static/images/cars/tata-curvv-ev.webp",
        "official_website": "https://www.tatamotors.com",
        "description": "Tata's electric coupe SUV with modern design and long range.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "300 hp",
            "0-100 km/h": "5.9 sec",
            "Top Speed": "180 km/h",
            "Range": "500 km",
            "Battery": "55 kWh",
        },
        "highlights": [
            "300 hp electric powertrain",
            "500 km range",
            "Coupe SUV styling",
            "Tata EV technology",
            "Indian EV",
        ],
    },
    {
        "id": 93,
        "name": "Mahindra XUV.e8",
        "brand": "Mahindra",
        "category": "Electric SUV",
        "price": "₹25,00,000",
        "image": "/static/images/cars/bmw-ix.webp",
        "official_website": "https://www.mahindra.com",
        "description": "Mahindra's electric SUV with modern design and Indian capability.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "250 hp",
            "0-100 km/h": "6.5 sec",
            "Top Speed": "160 km/h",
            "Range": "450 km",
            "Battery": "60 kWh",
        },
        "highlights": [
            "250 hp electric powertrain",
            "450 km range",
            "Mahindra EV",
            "Indian capability",
            "Modern SUV",
        ],
    },
    {
        "id": 94,
        "name": "Toyota Land Cruiser 300",
        "brand": "Toyota",
        "category": "SUV",
        "price": "₹2,20,00,000",
        "image": "/static/images/cars/toyota-land-cruiser-300.webp",
        "official_website": "https://www.toyota.com",
        "description": "Toyota's legendary off-road SUV with V6 twin-turbo power.",
        "specs": {
            "Powertrain": "3.5L Twin-Turbo V6",
            "Horsepower": "415 hp",
            "0-100 km/h": "6.0 sec",
            "Top Speed": "210 km/h",
            "Transmission": "10-speed Automatic",
            "Drivetrain": "4WD",
        },
        "highlights": [
            "415 hp twin-turbo V6",
            "4WD off-road",
            "Legendary reliability",
            "10-speed auto",
            "Toyota Land Cruiser",
        ],
    },
    {
        "id": 95,
        "name": "Jeep Wrangler Rubicon",
        "brand": "Jeep",
        "category": "Off-roader",
        "price": "₹65,00,000",
        "image": "/static/images/cars/jeep-wrangler-rubicon.webp",
        "official_website": "https://www.jeep.com",
        "description": "Iconic off-roader with rock-trac 4WD and removable doors.",
        "specs": {
            "Powertrain": "2.0L Turbo Petrol / 3.6L V6",
            "Horsepower": "270 hp",
            "0-100 km/h": "6.5 sec",
            "Top Speed": "160 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "4WD",
        },
        "highlights": [
            "Rock-trac 4WD",
            "Removable doors",
            "Off-road capability",
            "Jeep heritage",
            "Rubicon trim",
        ],
    },
    {
        "id": 96,
        "name": "Force Gurkha",
        "brand": "Force",
        "category": "Off-roader",
        "price": "₹15,00,000",
        "image": "/static/images/cars/force-gurkha.webp",
        "official_website": "https://www.forcemotors.com",
        "description": "Indian off-roader with genuine 4x4 and rugged design.",
        "specs": {
            "Powertrain": "2.6L Diesel",
            "Horsepower": "85 hp",
            "0-100 km/h": "14.0 sec",
            "Top Speed": "120 km/h",
            "Transmission": "5-speed Manual",
            "Drivetrain": "4WD",
        },
        "highlights": [
            "Genuine 4x4",
            "Indian off-roader",
            "Rugged design",
            "Force Motors",
            "Off-road ready",
        ],
    },
    {
        "id": 97,
        "name": "Isuzu V-Cross",
        "brand": "Isuzu",
        "category": "Off-roader",
        "price": "₹22,00,000",
        "image": "/static/images/cars/isuzu-v-cross.webp",
        "official_website": "https://www.isuzu.com",
        "description": "Lifestyle pickup with off-road capability and Isuzu diesel.",
        "specs": {
            "Powertrain": "1.9L Turbo Diesel",
            "Horsepower": "163 hp",
            "0-100 km/h": "11.0 sec",
            "Top Speed": "150 km/h",
            "Transmission": "6-speed Manual / Auto",
            "Drivetrain": "4WD / RWD",
        },
        "highlights": [
            "1.9L turbo diesel",
            "Pickup truck",
            "4WD capability",
            "Isuzu reliability",
            "Lifestyle utility",
        ],
    },
    {
        "id": 98,
        "name": "Porsche Cayenne Turbo GT",
        "brand": "Porsche",
        "category": "Luxury SUV",
        "price": "₹2,70,00,000",
        "image": "/static/images/cars/porsche-cayenne-turbo-gt.webp",
        "official_website": "https://www.porsche.com",
        "description": "Porsche's high-performance SUV with twin-turbo V8.",
        "specs": {
            "Powertrain": "4.0L Twin-Turbo V8",
            "Horsepower": "640 hp",
            "0-100 km/h": "3.3 sec",
            "Top Speed": "300 km/h",
            "Transmission": "8-speed Tiptronic",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "640 hp twin-turbo V8",
            "300 km/h top speed",
            "Porsche performance SUV",
            "AWD system",
            "Cayenne GT",
        ],
    },
    {
        "id": 99,
        "name": "BMW X7 M60i",
        "brand": "BMW",
        "category": "Luxury SUV",
        "price": "₹1,50,00,000",
        "image": "/static/images/cars/bmw-x7-m60i.webp",
        "official_website": "https://www.bmw.com",
        "description": "BMW's flagship 7-seater luxury SUV with V8 power.",
        "specs": {
            "Powertrain": "4.4L Twin-Turbo V8",
            "Horsepower": "530 hp",
            "0-100 km/h": "4.5 sec",
            "Top Speed": "250 km/h",
            "Transmission": "8-speed Steptronic",
            "Drivetrain": "xDrive AWD",
        },
        "highlights": [
            "530 hp twin-turbo V8",
            "7-seater luxury",
            "BMW iDrive",
            "xDrive AWD",
            "X7 flagship",
        ],
    },
    {
        "id": 100,
        "name": "Range Rover SV",
        "brand": "Land Rover",
        "category": "Luxury SUV",
        "price": "₹2,50,00,000",
        "image": "/static/images/cars/range-rover-sv.webp",
        "official_website": "https://www.landrover.com",
        "description": "Land Rover's ultimate luxury SUV with SV craftsmanship and off-road ability.",
        "specs": {
            "Powertrain": "4.4L Twin-Turbo V8",
            "Horsepower": "530 hp",
            "0-100 km/h": "4.6 sec",
            "Top Speed": "250 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "530 hp twin-turbo V8",
            "SV craftsmanship",
            "Land Rover off-road",
            "Luxury SUV",
            "British luxury",
        ],
    },
    {
        "id": 101,
        "name": "Tesla Model 3",
        "brand": "Tesla",
        "category": "Electric Sedan",
        "price": "₹60,00,000",
        "image": "/static/images/cars/tesla-model-s-plaid.webp",
        "official_website": "https://www.tesla.com",
        "description": "Tesla's volume electric sedan with minimalist cabin, over-the-air updates, and long range.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "498 hp",
            "0-100 km/h": "4.4 sec",
            "Top Speed": "250 km/h",
            "Range": "629 km",
            "Battery": "82 kWh",
        },
        "highlights": [
            "629 km range",
            "15-inch central touchscreen",
            "Over-the-air software updates",
            "Supercharger network access",
            "Minimalist interior",
        ],
    },
    {
        "id": 102,
        "name": "Hyundai Ioniq 6",
        "brand": "Hyundai",
        "category": "Electric Sedan",
        "price": "₹58,00,000",
        "image": "/static/images/cars/audi-q7.webp",
        "official_website": "https://www.hyundai.com",
        "description": "Streamlined electric streamliner with 800V charging and exceptional aerodynamics.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "320 hp",
            "0-100 km/h": "5.5 sec",
            "Top Speed": "185 km/h",
            "Range": "614 km",
            "Battery": "77.4 kWh",
        },
        "highlights": [
            "800V ultra-fast charging",
            "614 km WLTP range",
            "0.21 drag coefficient",
            "Vehicle-to-load power",
            "Pixel lighting",
        ],
    },
    {
        "id": 103,
        "name": "Hyundai Kona Electric",
        "brand": "Hyundai",
        "category": "Electric Crossover",
        "price": "₹46,00,000",
        "image": "/static/images/cars/hyundai-kona-electric.webp",
        "official_website": "https://www.hyundai.com",
        "description": "Compact electric SUV with a long-range battery pack and sharp, modern styling.",
        "specs": {
            "Powertrain": "Single-motor FWD Electric",
            "Horsepower": "201 hp",
            "0-100 km/h": "7.7 sec",
            "Top Speed": "185 km/h",
            "Range": "484 km",
            "Battery": "65.4 kWh",
        },
        "highlights": [
            "484 km range",
            "10.25-inch touchscreen",
            "Highway driving assist",
            "Wireless charging pad",
            "Compact footprint",
        ],
    },
    {
        "id": 104,
        "name": "MG ZS EV",
        "brand": "MG",
        "category": "Electric Crossover",
        "price": "₹28,00,000",
        "image": "/static/images/cars/mg-zs-ev.webp",
        "official_website": "https://www.mgmotor.co.in",
        "description": "Affordable electric crossover with connected tech and practical family packaging.",
        "specs": {
            "Powertrain": "Single-motor FWD Electric",
            "Horsepower": "174 hp",
            "0-100 km/h": "8.6 sec",
            "Top Speed": "175 km/h",
            "Range": "461 km",
            "Battery": "50.3 kWh",
        },
        "highlights": [
            "461 km range",
            "i-SMART connected tech",
            "Panoramic sunroof",
            "6-way powered driver seat",
            "Electronic parking brake",
        ],
    },
    {
        "id": 105,
        "name": "Chevrolet Camaro SS",
        "brand": "Chevrolet",
        "category": "Muscle Coupe",
        "price": "₹95,00,000",
        "image": "/static/images/cars/chevrolet-camaro-ss.webp",
        "official_website": "https://www.chevrolet.com",
        "description": "American pony car with a 6.2-litre V8 and track-capable chassis.",
        "specs": {
            "Powertrain": "6.2L Naturally Aspirated V8",
            "Horsepower": "455 hp",
            "0-100 km/h": "4.0 sec",
            "Top Speed": "290 km/h",
            "Transmission": "10-speed Automatic",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "455 hp LT1 V8",
            "Magnetic ride control",
            "Brembo performance brakes",
            "Performance data recorder",
            "Iconic pony-car stance",
        ],
    },
    {
        "id": 106,
        "name": "Dodge Challenger R/T",
        "brand": "Dodge",
        "category": "Muscle Coupe",
        "price": "₹1,05,00,000",
        "image": "/static/images/cars/dodge-challenger-r-t.webp",
        "official_website": "https://www.dodge.com",
        "description": "Classic American muscle with a HEMI V8 and unmistakable wide-body presence.",
        "specs": {
            "Powertrain": "5.7L HEMI V8",
            "Horsepower": "375 hp",
            "0-100 km/h": "4.8 sec",
            "Top Speed": "270 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "HEMI V8 soundtrack",
            "Wide-body stance",
            "Launch control",
            "Sport-tuned suspension",
            "Retro-modern design",
        ],
    },
    {
        "id": 107,
        "name": "Kia Carnival",
        "brand": "Kia",
        "category": "MPV",
        "price": "₹45,00,000",
        "image": "/static/images/cars/kia-carnival.webp",
        "official_website": "https://www.kia.com",
        "description": "Premium people-mover with lounge-like seating, flexible space, and diesel power.",
        "specs": {
            "Powertrain": "2.2L Turbo Diesel",
            "Horsepower": "197 hp",
            "0-100 km/h": "10.0 sec",
            "Top Speed": "190 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Captain-seat lounge layout",
            "Dual sunroof",
            "Rear passenger screen",
            "Powered sliding doors",
            "7-seat flexibility",
        ],
    },
    {
        "id": 108,
        "name": "Toyota Vellfire",
        "brand": "Toyota",
        "category": "MPV",
        "price": "₹1,20,00,000",
        "image": "/static/images/cars/toyota-vellfire.webp",
        "official_website": "https://www.toyota.com",
        "description": "Luxury MPV chauffeur favourite with hybrid power and executive rear cabin.",
        "specs": {
            "Powertrain": "2.5L Strong Hybrid",
            "Horsepower": "250 hp",
            "0-100 km/h": "7.5 sec",
            "Top Speed": "200 km/h",
            "Transmission": "e-CVT",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "Executive lounge rear seats",
            "Ottoman leg rests",
            "JBL premium audio",
            "Strong hybrid efficiency",
            "Whisper-quiet cabin",
        ],
    },
    {
        "id": 109,
        "name": "BYD Seal",
        "brand": "BYD",
        "category": "Electric Sedan",
        "price": "₹45,00,000",
        "image": "/static/images/cars/byd-seal.webp",
        "official_website": "https://www.byd.com",
        "description": "Blade Battery electric sedan with 700 km range and 530 hp dual-motor drive.",
        "specs": {
            "Powertrain": "Dual-motor AWD Electric",
            "Horsepower": "530 hp",
            "0-100 km/h": "3.8 sec",
            "Top Speed": "180 km/h",
            "Range": "700 km",
            "Battery": "82.5 kWh",
        },
        "highlights": [
            "Blade Battery technology",
            "700 km CLTC range",
            "800V charging",
            "Rotating 15.6-inch screen",
            "CTB body integration",
        ],
    },
    {
        "id": 110,
        "name": "BYD Atto 3",
        "brand": "BYD",
        "category": "Electric SUV",
        "price": "₹33,00,000",
        "image": "/static/images/cars/kia-ev6.webp",
        "official_website": "https://www.byd.com",
        "description": "Compact electric SUV with a 480 km range and 201 hp single motor.",
        "specs": {
            "Powertrain": "Single-motor FWD Electric",
            "Horsepower": "201 hp",
            "0-100 km/h": "7.3 sec",
            "Top Speed": "160 km/h",
            "Range": "480 km",
            "Battery": "60.5 kWh",
        },
        "highlights": [
            "480 km range",
            "Blade Battery safety",
            "Vehicle-to-load 3.3 kW",
            "Rotating display",
            "Panoramic sunroof",
        ],
    },
    {
        "id": 111,
        "name": "Citroen C5 Aircross",
        "brand": "Citroen",
        "category": "SUV",
        "price": "₹32,00,000",
        "image": "/static/images/cars/citroen-c5-aircross.webp",
        "official_website": "https://www.citroen.com",
        "description": "Comfort-focused SUV with Advanced Comfort suspension and a turbo diesel.",
        "specs": {
            "Powertrain": "2.0L Turbo Diesel",
            "Horsepower": "177 hp",
            "0-100 km/h": "9.0 sec",
            "Top Speed": "195 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Progressive Hydraulic Cushions",
            "Advanced Comfort seats",
            "20-inch wheels",
            "3D rear lighting",
            "10-inch touchscreen",
        ],
    },
    {
        "id": 112,
        "name": "Peugeot 3008",
        "brand": "Peugeot",
        "category": "SUV",
        "price": "₹38,00,000",
        "image": "/static/images/cars/peugeot-3008.webp",
        "official_website": "https://www.peugeot.com",
        "description": "i-Cockpit SUV with a 1.6-litre turbo and a plug-in hybrid option.",
        "specs": {
            "Powertrain": "1.6L Turbo Petrol",
            "Horsepower": "181 hp",
            "0-100 km/h": "8.3 sec",
            "Top Speed": "220 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "FWD",
        },
        "highlights": [
            "Peugeot i-Cockpit",
            "3D digital cluster",
            "Plug-in hybrid option",
            "Adaptive cruise control",
            "Signature LED claws",
        ],
    },
    {
        "id": 113,
        "name": "Genesis GV80",
        "brand": "Genesis",
        "category": "Luxury SUV",
        "price": "₹95,00,000",
        "image": "/static/images/cars/genesis-gv80.webp",
        "official_website": "https://www.genesis.com",
        "description": "Korean luxury SUV with a twin-turbo V6 and Nappa leather cabin.",
        "specs": {
            "Powertrain": "3.5L Twin-Turbo V6",
            "Horsepower": "380 hp",
            "0-100 km/h": "5.5 sec",
            "Top Speed": "240 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "AWD",
        },
        "highlights": [
            "Nappa leather interior",
            "Road Preview suspension",
            "Bang & Olufsen audio",
            "Rear executive package",
            "Genesis Digital Key",
        ],
    },
    {
        "id": 114,
        "name": "Genesis G90",
        "brand": "Genesis",
        "category": "Luxury Sedan",
        "price": "₹1,20,00,000",
        "image": "/static/images/cars/genesis-g90.webp",
        "official_website": "https://www.genesis.com",
        "description": "Flagship rear-drive luxury sedan with executive rear seats.",
        "specs": {
            "Powertrain": "3.5L Twin-Turbo V6",
            "Horsepower": "409 hp",
            "0-100 km/h": "5.0 sec",
            "Top Speed": "250 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "RWD / AWD",
        },
        "highlights": [
            "Executive rear lounge",
            "Active noise cancellation",
            "21-speaker audio",
            "Rear seat entertainment",
            "Soft-close doors",
        ],
    },
    {
        "id": 115,
        "name": "Nissan Z",
        "brand": "Nissan",
        "category": "Sports Coupe",
        "price": "₹85,00,000",
        "image": "/static/images/cars/nissan-z.webp",
        "official_website": "https://www.nissan.com",
        "description": "Retro-modern sports coupe with a twin-turbo V6 and manual option.",
        "specs": {
            "Powertrain": "3.0L Twin-Turbo V6",
            "Horsepower": "400 hp",
            "0-100 km/h": "4.5 sec",
            "Top Speed": "250 km/h",
            "Transmission": "6-speed Manual / 9-speed Auto",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "400 hp twin-turbo V6",
            "Heritage Z silhouette",
            "Manual transmission option",
            "Electronic limited-slip diff",
            "Bose audio",
        ],
    },
    {
        "id": 116,
        "name": "Toyota GR Supra",
        "brand": "Toyota",
        "category": "Sports Coupe",
        "price": "₹72,00,000",
        "image": "/static/images/cars/toyota-gr-supra.webp",
        "official_website": "https://www.toyota.com",
        "description": "Front-engine rear-drive sports car with a 382 hp turbo straight-six.",
        "specs": {
            "Powertrain": "3.0L Turbo Inline-6",
            "Horsepower": "382 hp",
            "0-100 km/h": "4.3 sec",
            "Top Speed": "270 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "RWD",
        },
        "highlights": [
            "382 hp turbo straight-six",
            "50:50 weight balance",
            "Adaptive suspension",
            "Active rear differential",
            "GR badged details",
        ],
    },
    {
        "id": 117,
        "name": "Jeep Grand Cherokee",
        "brand": "Jeep",
        "category": "Luxury SUV",
        "price": "₹78,00,000",
        "image": "/static/images/cars/jeep-grand-cherokee.webp",
        "official_website": "https://www.jeep.com",
        "description": "Refined American SUV with air suspension and off-road hardware.",
        "specs": {
            "Powertrain": "3.6L V6 / 2.0L Turbo PHEV",
            "Horsepower": "286 hp",
            "0-100 km/h": "7.5 sec",
            "Top Speed": "210 km/h",
            "Transmission": "8-speed Automatic",
            "Drivetrain": "4x4",
        },
        "highlights": [
            "Quadra-Lift air suspension",
            "Selec-Terrain modes",
            "Panoramic sunroof",
            "Premium audio",
            "Trail-rated capability",
        ],
    },
    {
        "id": 118,
        "name": "Ford Bronco",
        "brand": "Ford",
        "category": "Off-roader",
        "price": "₹68,00,000",
        "image": "/static/images/cars/ford-bronco.webp",
        "official_website": "https://www.ford.com",
        "description": "Iconic 4x4 with removable roof and doors, built for serious trails.",
        "specs": {
            "Powertrain": "2.3L EcoBoost Turbo / 2.7L V6",
            "Horsepower": "330 hp",
            "0-100 km/h": "6.5 sec",
            "Top Speed": "180 km/h",
            "Transmission": "10-speed Automatic",
            "Drivetrain": "4x4",
        },
        "highlights": [
            "Removable roof and doors",
            "Trail drive modes",
            "All-terrain tyres",
            "Trail Turn Assist",
            "Water-fording capability",
        ],
    },
]


BIKES = [
    {
        "id": 1,
        "name": "Ducati Panigale V4",
        "brand": "Ducati",
        "category": "Superbike",
        "price": "₹1,10,00,000",
        "image": "/static/images/bikes/ducati-panigale-v4.webp",
        "official_website": "https://www.ducati.com",
        "description": "Desmosedici Stradale V4 power in a track weapon with winglets and race-bred electronics.",
        "specs": {
            "Engine": "1,103 cc Desmosedici Stradale V4",
            "Power": "216 hp",
            "Torque": "120 Nm",
            "0-100 km/h": "2.6 sec",
            "Top Speed": "299 km/h",
            "Kerb Weight": "198 kg",
        },
        "highlights": [
            "216 hp V4 engine",
            "Aerodynamic winglets",
            "Race eCBS cornering ABS",
            "6-axis IMU",
            "Track-focused chassis",
        ],
    },
    {
        "id": 2,
        "name": "Ducati Panigale V2",
        "brand": "Ducati",
        "category": "Superbike",
        "price": "₹42,00,000",
        "image": "/static/images/bikes/ducati-panigale-v2.webp",
        "official_website": "https://www.ducati.com",
        "description": "Lightweight superbike with a 890 cc V2, built to be flickable and forgiving.",
        "specs": {
            "Engine": "890 cc Superquadro V2",
            "Power": "120 hp",
            "Torque": "100 Nm",
            "0-100 km/h": "3.4 sec",
            "Top Speed": "240 km/h",
            "Kerb Weight": "176 kg",
        },
        "highlights": [
            "176 kg kerb weight",
            "120 hp V2 engine",
            "Cornering ABS evo",
            "Quickshifter up/down",
            "Aluminium monocoque frame",
        ],
    },
    {
        "id": 3,
        "name": "KTM 1390 Super Duke R",
        "brand": "KTM",
        "category": "Superbike",
        "price": "₹38,00,000",
        "image": "/static/images/bikes/ktm-1390-super-duke-r.webp",
        "official_website": "https://www.ktm.com",
        "description": "The Beast: 1,350 cc V-twin hyper naked with 190 hp and savage torque.",
        "specs": {
            "Engine": "1,350 cc LC8 V-twin",
            "Power": "190 hp",
            "Torque": "145 Nm",
            "0-100 km/h": "3.0 sec",
            "Top Speed": "280 km/h",
            "Kerb Weight": "200 kg",
        },
        "highlights": [
            "190 hp V-twin",
            "145 Nm of torque",
            "Semi-active WP suspension",
            "Track mode",
            "Launch control",
        ],
    },
    {
        "id": 4,
        "name": "BMW M 1000 RR",
        "brand": "BMW",
        "category": "Superbike",
        "price": "₹52,00,000",
        "image": "/static/images/bikes/bmw-m-1000-rr.webp",
        "official_website": "https://www.bmw.com",
        "description": "Homologation special with carbon wheels and 212 hp inline-four.",
        "specs": {
            "Engine": "999 cc Inline-4",
            "Power": "212 hp",
            "Torque": "113 Nm",
            "0-100 km/h": "2.7 sec",
            "Top Speed": "314 km/h",
            "Kerb Weight": "192 kg",
        },
        "highlights": [
            "212 hp inline-four",
            "Carbon wheels",
            "M winglets",
            "Dynamic damping control",
            "Race ABS Pro",
        ],
    },
    {
        "id": 5,
        "name": "Kawasaki Ninja ZX-10R",
        "brand": "Kawasaki",
        "category": "Superbike",
        "price": "₹32,00,000",
        "image": "/static/images/bikes/kawasaki-ninja-zx-10r.webp",
        "official_website": "https://www.kawasaki.com",
        "description": "WSBK-derived litre bike with a ram-air intake and razor-sharp front end.",
        "specs": {
            "Engine": "998 cc Inline-4",
            "Power": "203 hp",
            "Torque": "114 Nm",
            "0-100 km/h": "2.8 sec",
            "Top Speed": "299 km/h",
            "Kerb Weight": "207 kg",
        },
        "highlights": [
            "203 hp with ram air",
            "Showa SFF-BP fork",
            "Kawasaki Traction Control",
            "Integrated riding modes",
            "Track-ready ergonomics",
        ],
    },
    {
        "id": 6,
        "name": "Yamaha YZF-R1",
        "brand": "Yamaha",
        "category": "Superbike",
        "price": "₹30,00,000",
        "image": "/static/images/bikes/yamaha-yzf-r1.webp",
        "official_website": "https://www.yamaha-motor.com",
        "description": "Crossplane-crank inline-four with MotoGP-derived electronics.",
        "specs": {
            "Engine": "998 cc Crossplane Inline-4",
            "Power": "200 hp",
            "Torque": "112 Nm",
            "0-100 km/h": "2.9 sec",
            "Top Speed": "299 km/h",
            "Kerb Weight": "201 kg",
        },
        "highlights": [
            "Crossplane crankshaft",
            "MotoGP electronics package",
            "Quickshifter",
            "Slide control system",
            "Magnesium subframe",
        ],
    },
    {
        "id": 7,
        "name": "Honda CBR1000RR-R Fireblade",
        "brand": "Honda",
        "category": "Superbike",
        "price": "₹28,00,000",
        "image": "/static/images/bikes/honda-cbr1000rr-r-fireblade.webp",
        "official_website": "https://www.honda.com",
        "description": "Pure litre-class supersport with a 217 hp inline-four and aero winglets.",
        "specs": {
            "Engine": "999 cc Inline-4",
            "Power": "217 hp",
            "Torque": "113 Nm",
            "0-100 km/h": "2.8 sec",
            "Top Speed": "305 km/h",
            "Kerb Weight": "201 kg",
        },
        "highlights": [
            "217 hp peak power",
            "Aerodynamic winglets",
            "Brembo Stylema brakes",
            "Öhlins NPX front fork",
            "HSTC traction control",
        ],
    },
    {
        "id": 8,
        "name": "Aprilia RSV4 Factory",
        "brand": "Aprilia",
        "category": "Superbike",
        "price": "₹45,00,000",
        "image": "/static/images/bikes/aprilia-rsv4-factory.webp",
        "official_website": "https://www.aprilia.com",
        "description": "V4 litre bike with a race-derived chassis and six ride modes.",
        "specs": {
            "Engine": "1,099 cc V4",
            "Power": "217 hp",
            "Torque": "125 Nm",
            "0-100 km/h": "2.7 sec",
            "Top Speed": "305 km/h",
            "Kerb Weight": "202 kg",
        },
        "highlights": [
            "217 hp V4",
            "Öhlins Smart EC 2.0",
            "Aprilia Race Pack",
            "Six ride modes",
            "Aluminium twin-spar frame",
        ],
    },
    {
        "id": 9,
        "name": "Suzuki Hayabusa",
        "brand": "Suzuki",
        "category": "Superbike",
        "price": "₹20,00,000",
        "image": "/static/images/bikes/suzuki-hayabusa.webp",
        "official_website": "https://www.suzukimotorcycle.com",
        "description": "The legendary hyper sport tourer with 190 hp and effortless top-end.",
        "specs": {
            "Engine": "1,340 cc Inline-4",
            "Power": "190 hp",
            "Torque": "150 Nm",
            "0-100 km/h": "3.0 sec",
            "Top Speed": "299 km/h",
            "Kerb Weight": "264 kg",
        },
        "highlights": [
            "190 hp inline-four",
            "150 Nm torque",
            "Ride-by-wire throttle",
            "Hill start assist",
            "Iconic silhouette",
        ],
    },
    {
        "id": 10,
        "name": "KTM 390 Duke",
        "brand": "KTM",
        "category": "Street",
        "price": "₹3,20,000",
        "image": "/static/images/bikes/ktm-390-duke.webp",
        "official_website": "https://www.ktm.com",
        "description": "The corner rocket: 399 cc single with aggressive streetfighter styling.",
        "specs": {
            "Engine": "399 cc LC4 single",
            "Power": "46 hp",
            "Torque": "39 Nm",
            "0-100 km/h": "5.4 sec",
            "Top Speed": "167 km/h",
            "Kerb Weight": "165 kg",
        },
        "highlights": [
            "46 hp single-cylinder",
            "Quickshifter",
            "Cornering ABS",
            "Traction control",
            "Aggressive ergonomics",
        ],
    },
    {
        "id": 11,
        "name": "KTM 250 Duke",
        "brand": "KTM",
        "category": "Street",
        "price": "₹2,60,000",
        "image": "/static/images/bikes/ktm-250-duke.webp",
        "official_website": "https://www.ktm.com",
        "description": "Lightweight street bike with a punchy 250 cc engine and sharp handling.",
        "specs": {
            "Engine": "249 cc LC4 single",
            "Power": "31 hp",
            "Torque": "25 Nm",
            "0-100 km/h": "7.8 sec",
            "Top Speed": "147 km/h",
            "Kerb Weight": "156 kg",
        },
        "highlights": [
            "31 hp punchy single",
            "156 kg kerb weight",
            "ByBre brakes",
            "WP suspension",
            "Streetfighter stance",
        ],
    },
    {
        "id": 12,
        "name": "Bajaj Pulsar N250",
        "brand": "Bajaj",
        "category": "Street",
        "price": "₹1,50,000",
        "image": "/static/images/bikes/bajaj-pulsar-n250.webp",
        "official_website": "https://www.bajajauto.com",
        "description": "Affordable streetfighter with USD forks and a torquey 250 cc engine.",
        "specs": {
            "Engine": "249 cc Oil-cooled single",
            "Power": "24.5 hp",
            "Torque": "21.5 Nm",
            "0-100 km/h": "9.5 sec",
            "Top Speed": "132 km/h",
            "Kerb Weight": "156 kg",
        },
        "highlights": [
            "USD front forks",
            "Perimeter frame",
            "LED lighting",
            "Digital cluster",
            "Great value",
        ],
    },
    {
        "id": 13,
        "name": "TVS Apache RTR 310",
        "brand": "TVS",
        "category": "Street",
        "price": "₹2,70,000",
        "image": "/static/images/bikes/tvs-apache-rtr-310.webp",
        "official_website": "https://www.tvsmotor.com",
        "description": "Race-tuned 312 cc street bike with adjustable suspension and ride modes.",
        "specs": {
            "Engine": "312 cc Reverse-cylinder single",
            "Power": "34 hp",
            "Torque": "28.7 Nm",
            "0-100 km/h": "7.2 sec",
            "Top Speed": "161 km/h",
            "Kerb Weight": "162 kg",
        },
        "highlights": [
            "Adjustable USD forks",
            "Race and rain modes",
            "Cornering ABS",
            "Reverse-cylinder engine",
            "Track-tuned chassis",
        ],
    },
    {
        "id": 14,
        "name": "Yamaha MT-15 V2",
        "brand": "Yamaha",
        "category": "Street",
        "price": "₹1,80,000",
        "image": "/static/images/bikes/yamaha-mt-15-v2.webp",
        "official_website": "https://www.yamaha-motor.com",
        "description": "Hyper naked with a 155 cc VVA engine and sharp LED styling.",
        "specs": {
            "Engine": "155 cc Blue Core VVA",
            "Power": "18.4 hp",
            "Torque": "14.2 Nm",
            "0-100 km/h": "12.0 sec",
            "Top Speed": "120 km/h",
            "Kerb Weight": "144 kg",
        },
        "highlights": [
            "Variable Valves Actuation",
            "LED projector headlight",
            "Traction control",
            "Assist and slipper clutch",
            "Lightweight 144 kg",
        ],
    },
    {
        "id": 15,
        "name": "Royal Enfield Classic 350",
        "brand": "Royal Enfield",
        "category": "Cruiser",
        "price": "₹2,20,000",
        "image": "/static/images/bikes/royal-enfield-classic-350.webp",
        "official_website": "https://www.royalenfield.com",
        "description": "Timeless post-war styling with the torquey J-series 350 engine.",
        "specs": {
            "Engine": "349 cc J-series single",
            "Power": "20.2 hp",
            "Torque": "27 Nm",
            "0-100 km/h": "15.0 sec",
            "Top Speed": "114 km/h",
            "Kerb Weight": "205 kg",
        },
        "highlights": [
            "Classic post-war design",
            "27 Nm low-end torque",
            "Tripper navigation pod",
            "Dual-channel ABS",
            "Thumping exhaust note",
        ],
    },
    {
        "id": 16,
        "name": "Royal Enfield Hunter 350",
        "brand": "Royal Enfield",
        "category": "Cruiser",
        "price": "₹1,95,000",
        "image": "/static/images/bikes/royal-enfield-hunter-350.webp",
        "official_website": "https://www.royalenfield.com",
        "description": "Lightest modern Royal Enfield, built for city streets and quick flicks.",
        "specs": {
            "Engine": "349 cc J-series single",
            "Power": "20.2 hp",
            "Torque": "27 Nm",
            "0-100 km/h": "14.5 sec",
            "Top Speed": "114 km/h",
            "Kerb Weight": "181 kg",
        },
        "highlights": [
            "181 kg lightweight build",
            "Retro-modern styling",
            "Slipper clutch",
            "Tripper navigation",
            "City-friendly ergonomics",
        ],
    },
    {
        "id": 17,
        "name": "Harley-Davidson X440",
        "brand": "Harley-Davidson",
        "category": "Cruiser",
        "price": "₹2,80,000",
        "image": "/static/images/bikes/harley-davidson-x440.webp",
        "official_website": "https://www.harley-davidson.com",
        "description": "India-made 440 cc cruiser with V-twin character and modern tech.",
        "specs": {
            "Engine": "440 cc Revolution Max single",
            "Power": "25 hp",
            "Torque": "35 Nm",
            "0-100 km/h": "10.5 sec",
            "Top Speed": "132 km/h",
            "Kerb Weight": "190 kg",
        },
        "highlights": [
            "35 Nm strong torque",
            "Cruiser ergonomics",
            "Digital console",
            "Turn-by-turn navigation",
            "Harley character",
        ],
    },
    {
        "id": 18,
        "name": "Triumph Speed 400",
        "brand": "Triumph",
        "category": "Cruiser",
        "price": "₹2,40,000",
        "image": "/static/images/bikes/triumph-speed-400.webp",
        "official_website": "https://www.triumphmotorcycles.com",
        "description": "British roadster with a 400 cc engine and timeless naked styling.",
        "specs": {
            "Engine": "398 cc Liquid-cooled single",
            "Power": "40 hp",
            "Torque": "37.5 Nm",
            "0-100 km/h": "6.5 sec",
            "Top Speed": "145 km/h",
            "Kerb Weight": "176 kg",
        },
        "highlights": [
            "40 hp liquid-cooled",
            "176 kg kerb weight",
            "Ride-by-wire",
            "Slip-assist clutch",
            "British roadster styling",
        ],
    },
    {
        "id": 19,
        "name": "Hero Xtreme 250R",
        "brand": "Hero",
        "category": "Street",
        "price": "₹1,80,000",
        "image": "/static/images/bikes/hero-xtreme-250r.webp",
        "official_website": "https://www.heromotocorp.com",
        "description": "Sharp faired 250 sportbike with USD forks and a refined engine.",
        "specs": {
            "Engine": "249 cc Oil-cooled single",
            "Power": "29.5 hp",
            "Torque": "26 Nm",
            "0-100 km/h": "8.5 sec",
            "Top Speed": "142 km/h",
            "Kerb Weight": "157 kg",
        },
        "highlights": [
            "Full fairing design",
            "USD front forks",
            "Dual-channel ABS",
            "LED headlamp",
            "157 kg light weight",
        ],
    },
    {
        "id": 20,
        "name": "Honda SP 125",
        "brand": "Honda",
        "category": "Commuter",
        "price": "₹1,25,000",
        "image": "/static/images/bikes/honda-sp-125.webp",
        "official_website": "https://www.honda.com",
        "description": "India's favourite 125 cc commuter with class-leading mileage.",
        "specs": {
            "Engine": "124 cc eSP single",
            "Power": "10.8 hp",
            "Torque": "10.9 Nm",
            "0-100 km/h": "22.0 sec",
            "Top Speed": "95 km/h",
            "Kerb Weight": "121 kg",
        },
        "highlights": [
            "Class-leading mileage",
            "eSP low-friction engine",
            "Silent starter",
            "LED headlamp",
            "121 kg light kerb weight",
        ],
    },
    {
        "id": 21,
        "name": "KTM 390 Adventure",
        "brand": "KTM",
        "category": "Adventure",
        "price": "₹4,20,000",
        "image": "/static/images/bikes/ktm-390-adventure.webp",
        "official_website": "https://www.ktm.com",
        "description": "Lightweight adventure bike with 200 mm ground clearance and cornering ABS.",
        "specs": {
            "Engine": "399 cc LC4 single",
            "Power": "46 hp",
            "Torque": "39 Nm",
            "0-100 km/h": "5.6 sec",
            "Top Speed": "170 km/h",
            "Kerb Weight": "177 kg",
        },
        "highlights": [
            "200 mm ground clearance",
            "Cornering ABS off-road mode",
            "Adjustable windscreen",
            "Spoke wheels with tube tyres",
            "177 kg adventure-ready",
        ],
    },
    {
        "id": 22,
        "name": "Royal Enfield Himalayan 450",
        "brand": "Royal Enfield",
        "category": "Adventure",
        "price": "₹3,20,000",
        "image": "/static/images/bikes/royal-enfield-himalayan-450.webp",
        "official_website": "https://www.royalenfield.com",
        "description": "India's go-to adventure tourer with a modern 450 cc liquid-cooled engine.",
        "specs": {
            "Engine": "452 cc Sherpa 450",
            "Power": "40 hp",
            "Torque": "40 Nm",
            "0-100 km/h": "8.0 sec",
            "Top Speed": "150 km/h",
            "Kerb Weight": "196 kg",
        },
        "highlights": [
            "40 hp liquid-cooled Sherpa",
            "6.5-inch Tripper display",
            "Switchable ABS modes",
            "Adjustable suspension",
            "Long-travel suspension",
        ],
    },
    {
        "id": 23,
        "name": "BMW F 900 GS",
        "brand": "BMW",
        "category": "Adventure",
        "price": "₹18,50,000",
        "image": "/static/images/bikes/bmw-f-900-gs.webp",
        "official_website": "https://www.bmw.com",
        "description": "Middleweight adventure machine with a 895 cc parallel twin and TFT dash.",
        "specs": {
            "Engine": "895 cc Parallel Twin",
            "Power": "99 hp",
            "Torque": "100 Nm",
            "0-100 km/h": "4.5 sec",
            "Top Speed": "210 km/h",
            "Kerb Weight": "219 kg",
        },
        "highlights": [
            "99 hp parallel twin",
            "6.5-inch TFT display",
            "Dynamic traction control",
            "Keyless ride",
            "Engine guard rails",
        ],
    },
    {
        "id": 24,
        "name": "Triumph Speed Twin 900",
        "brand": "Triumph",
        "category": "Roadster",
        "price": "₹9,50,000",
        "image": "/static/images/bikes/triumph-speed-twin-900.webp",
        "official_website": "https://www.triumphmotorcycles.com",
        "description": "Modern-classic roadster with a high-torque 900 cc parallel twin.",
        "specs": {
            "Engine": "900 cc Parallel Twin",
            "Power": "65 hp",
            "Torque": "80 Nm",
            "0-100 km/h": "5.5 sec",
            "Top Speed": "200 km/h",
            "Kerb Weight": "216 kg",
        },
        "highlights": [
            "80 Nm of torque",
            "Slip-assist clutch",
            "Two riding modes",
            "LED lighting",
            "Modern-classic styling",
        ],
    },
    {
        "id": 25,
        "name": "Royal Enfield Interceptor 650",
        "brand": "Royal Enfield",
        "category": "Roadster",
        "price": "₹3,80,000",
        "image": "/static/images/bikes/royal-enfield-interceptor-650.webp",
        "official_website": "https://www.royalenfield.com",
        "description": "Air-oil cooled 650 twin in a timeless roadster silhouette.",
        "specs": {
            "Engine": "648 cc Parallel Twin",
            "Power": "47 hp",
            "Torque": "52 Nm",
            "0-100 km/h": "6.0 sec",
            "Top Speed": "170 km/h",
            "Kerb Weight": "202 kg",
        },
        "highlights": [
            "47 hp air-oil cooled twin",
            "52 Nm strong midrange",
            "Classic roadster stance",
            "Dual-channel ABS",
            "Tripper navigation ready",
        ],
    },
    {
        "id": 26,
        "name": "Honda CB350",
        "brand": "Honda",
        "category": "Roadster",
        "price": "₹2,60,000",
        "image": "/static/images/bikes/honda-cb350.webp",
        "official_website": "https://www.honda.com",
        "description": "Refined 350 cc roadster with the smooth eSP+ engine and assist clutch.",
        "specs": {
            "Engine": "348 cc eSP+ single",
            "Power": "21 hp",
            "Torque": "30 Nm",
            "0-100 km/h": "9.5 sec",
            "Top Speed": "145 km/h",
            "Kerb Weight": "181 kg",
        },
        "highlights": [
            "Smooth eSP+ engine",
            "Assist and slipper clutch",
            "Honda RoadSync",
            "LED lighting",
            "Low seat height",
        ],
    },
    {
        "id": 27,
        "name": "Ultraviolette F77",
        "brand": "Ultraviolette",
        "category": "Electric",
        "price": "₹3,80,000",
        "image": "/static/images/bikes/ultraviolette-f77.webp",
        "official_website": "https://www.ultraviolette.com",
        "description": "High-performance electric sportbike with 207 km range and 155 km/h top speed.",
        "specs": {
            "Engine": "Dual-battery EV powertrain",
            "Power": "40 hp",
            "Torque": "100 Nm",
            "0-100 km/h": "3.5 sec",
            "Top Speed": "155 km/h",
            "Range": "207 km",
        },
        "highlights": [
            "207 km certified range",
            "100 Nm instant torque",
            "9-inch touchscreen dash",
            "Over-the-air updates",
            "Three ride modes",
        ],
    },
    {
        "id": 28,
        "name": "Revolt RV400",
        "brand": "Revolt",
        "category": "Electric",
        "price": "₹1,80,000",
        "image": "/static/images/bikes/revolt-rv400.webp",
        "official_website": "https://www.revoltmotors.com",
        "description": "AI-enabled electric motorcycle with swappable battery and customisable sound.",
        "specs": {
            "Engine": "Mid-drive BLDC motor",
            "Power": "25 hp",
            "Torque": "55 Nm",
            "0-100 km/h": "8.5 sec",
            "Top Speed": "90 km/h",
            "Range": "150 km",
        },
        "highlights": [
            "Swappable battery option",
            "AI-based ride analytics",
            "Custom exhaust sound",
            "Three riding modes",
            "Mobile app connectivity",
        ],
    },
    {
        "id": 29,
        "name": "Tork Kratos R",
        "brand": "Tork",
        "category": "Electric",
        "price": "₹2,60,000",
        "image": "/static/images/bikes/tork-kratos-r.webp",
        "official_website": "https://www.torkmotors.com",
        "description": "India's first electric superbike with a carbon-fibre shell and 45 kW peak.",
        "specs": {
            "Engine": "Axial flux BLDC",
            "Power": "52 hp",
            "Torque": "55 Nm",
            "0-100 km/h": "4.0 sec",
            "Top Speed": "124 km/h",
            "Range": "180 km",
        },
        "highlights": [
            "52 hp electric motor",
            "Carbon fibre body panels",
            "Fast DC charging",
            "Touchscreen console",
            "Regenerative braking",
        ],
    },
    {
        "id": 30,
        "name": "Kawasaki Ninja H2",
        "brand": "Kawasaki",
        "category": "Superbike",
        "price": "₹1,20,00,000",
        "image": "/static/images/bikes/kawasaki-ninja-h2.webp",
        "official_website": "https://www.kawasaki.com",
        "description": "Supercharged hyperbike, the closest thing to a street-legal race machine.",
        "specs": {
            "Engine": "998 cc Supercharged Inline-4",
            "Power": "231 hp",
            "Torque": "140 Nm",
            "0-100 km/h": "2.5 sec",
            "Top Speed": "332 km/h",
            "Kerb Weight": "216 kg",
        },
        "highlights": [
            "Supercharged 231 hp",
            "332 km/h top speed",
            "Aero winglets",
            "Launch control",
            "Carbon fibre bodywork",
        ],
    },
    {
        "id": 31,
        "name": "Honda Shine 125",
        "brand": "Honda",
        "category": "Commuter",
        "price": "₹85,000",
        "image": "/static/images/bikes/honda-shine-125.webp",
        "official_website": "https://www.honda.com",
        "description": "Everyday 125 cc commuter with superb mileage and low running costs.",
        "specs": {
            "Engine": "124 cc eSP single",
            "Power": "10.7 hp",
            "Torque": "11 Nm",
            "0-100 km/h": "24.0 sec",
            "Top Speed": "92 km/h",
            "Kerb Weight": "114 kg",
        },
        "highlights": [
            "Excellent fuel economy",
            "114 kg light weight",
            "Combined braking system",
            "LED headlamp",
            "Low maintenance",
        ],
    },
    {
        "id": 32,
        "name": "Royal Enfield Super Meteor 650",
        "brand": "Royal Enfield",
        "category": "Cruiser",
        "price": "₹4,20,000",
        "image": "/static/images/bikes/royal-enfield-super-meteor-650.webp",
        "official_website": "https://www.royalenfield.com",
        "description": "Heavyweight cruiser with the 650 twin, stretched stance and tourer comfort.",
        "specs": {
            "Engine": "648 cc Parallel Twin",
            "Power": "47 hp",
            "Torque": "52.3 Nm",
            "0-100 km/h": "6.5 sec",
            "Top Speed": "170 km/h",
            "Kerb Weight": "236 kg",
        },
        "highlights": [
            "47 hp cruiser twin",
            "Stretched highway stance",
            "Tripper navigation pod",
            "Dual-channel ABS",
            "Touring-ready ergonomics",
        ],
    },
    {
        "id": 33,
        "name": "Bajaj Pulsar NS200",
        "brand": "Bajaj",
        "category": "Street",
        "price": "₹1,45,000",
        "image": "/static/images/bikes/bajaj-pulsar-ns200.webp",
        "official_website": "https://www.bajajauto.com",
        "description": "Aggressive 200 cc streetfighter with perimeter frame and USD forks.",
        "specs": {
            "Engine": "199 cc Triple-spark DTS-i",
            "Power": "24.5 hp",
            "Torque": "18.7 Nm",
            "0-100 km/h": "9.8 sec",
            "Top Speed": "136 km/h",
            "Kerb Weight": "158 kg",
        },
        "highlights": [
            "Triple-spark engine",
            "USD front forks",
            "Perimeter frame",
            "Projector headlamp",
            "Muscular tank shrouds",
        ],
    },
    {
        "id": 34,
        "name": "TVS Apache RTR 200 4V",
        "brand": "TVS",
        "category": "Street",
        "price": "₹1,70,000",
        "image": "/static/images/bikes/tvs-apache-rtr-200-4v.webp",
        "official_website": "https://www.tvsmotor.com",
        "description": "Race-tuned 200 cc with adjustable suspension and five ride modes.",
        "specs": {
            "Engine": "197 cc Race-tuned single",
            "Power": "25 hp",
            "Torque": "17.8 Nm",
            "0-100 km/h": "9.2 sec",
            "Top Speed": "142 km/h",
            "Kerb Weight": "159 kg",
        },
        "highlights": [
            "Adjustable front preload",
            "Five ride modes",
            "Dual-channel ABS",
            "Race instrument cluster",
            "Slipper clutch",
        ],
    },
    {
        "id": 35,
        "name": "Honda Hornet 2.0",
        "brand": "Honda",
        "category": "Street",
        "price": "₹1,75,000",
        "image": "/static/images/bikes/honda-hornet-2-0.webp",
        "official_website": "https://www.honda.com",
        "description": "184 cc naked with aggressive styling and Honda's refined eSP+ engine.",
        "specs": {
            "Engine": "184 cc eSP+ single",
            "Power": "17.4 hp",
            "Torque": "15.9 Nm",
            "0-100 km/h": "10.5 sec",
            "Top Speed": "130 km/h",
            "Kerb Weight": "158 kg",
        },
        "highlights": [
            "17.4 hp eSP+ engine",
            "LED projector headlight",
            "Stepped seat profile",
            "Assist slipper clutch",
            "Honda RoadSync",
        ],
    },
    {
        "id": 36,
        "name": "Suzuki Gixxer 250",
        "brand": "Suzuki",
        "category": "Street",
        "price": "₹2,10,000",
        "image": "/static/images/bikes/suzuki-gixxer-250.webp",
        "official_website": "https://www.suzukimotorcycle.com",
        "description": "Oil-cooled 250 with a torquey engine and fully-faired SF variant.",
        "specs": {
            "Engine": "249 cc Oil-cooled single",
            "Power": "26.5 hp",
            "Torque": "22.2 Nm",
            "0-100 km/h": "9.0 sec",
            "Top Speed": "148 km/h",
            "Kerb Weight": "161 kg",
        },
        "highlights": [
            "Oil-cooled 250 engine",
            "Suzuki FI fuel injection",
            "LED headlamp",
            "Fully faired option",
            "Comfortable ergonomics",
        ],
    },
    {
        "id": 37,
        "name": "Royal Enfield Bullet 350",
        "brand": "Royal Enfield",
        "category": "Cruiser",
        "price": "₹2,10,000",
        "image": "/static/images/bikes/royal-enfield-bullet-350.webp",
        "official_website": "https://www.royalenfield.com",
        "description": "The original long-stroke thumper, in continuous production since 1932.",
        "specs": {
            "Engine": "349 cc J-series single",
            "Power": "20.2 hp",
            "Torque": "27 Nm",
            "0-100 km/h": "15.5 sec",
            "Top Speed": "114 km/h",
            "Kerb Weight": "208 kg",
        },
        "highlights": [
            "Legendary thumping single",
            "Long-stroke architecture",
            "Classic chrome details",
            "Dual-channel ABS",
            "Tripper navigation ready",
        ],
    },
    {
        "id": 38,
        "name": "Royal Enfield Meteor 350",
        "brand": "Royal Enfield",
        "category": "Cruiser",
        "price": "₹2,25,000",
        "image": "/static/images/bikes/royal-enfield-meteor-350.webp",
        "official_website": "https://www.royalenfield.com",
        "description": "Relaxed cruiser with a low seat, wide bars and highway-friendly stance.",
        "specs": {
            "Engine": "349 cc J-series single",
            "Power": "20.2 hp",
            "Torque": "27 Nm",
            "0-100 km/h": "15.0 sec",
            "Top Speed": "114 km/h",
            "Kerb Weight": "203 kg",
        },
        "highlights": [
            "Low 765 mm seat height",
            "Cruiser riding triangle",
            "Tripper navigation pod",
            "Dual-channel ABS",
            "Touring windscreen option",
        ],
    },
    {
        "id": 39,
        "name": "Harley-Davidson Iron 883",
        "brand": "Harley-Davidson",
        "category": "Cruiser",
        "price": "₹9,50,000",
        "image": "/static/images/bikes/harley-davidson-iron-883.webp",
        "official_website": "https://www.harley-davidson.com",
        "description": "Dark custom cruiser with the air-cooled Evolution V-twin.",
        "specs": {
            "Engine": "883 cc Evolution V-twin",
            "Power": "53 hp",
            "Torque": "70 Nm",
            "0-100 km/h": "6.5 sec",
            "Top Speed": "170 km/h",
            "Kerb Weight": "247 kg",
        },
        "highlights": [
            "Air-cooled V-twin",
            "Dark custom styling",
            "Cast aluminium wheels",
            "Low-slung stance",
            "Iconic Harley sound",
        ],
    },
    {
        "id": 40,
        "name": "Bajaj Avenger 220",
        "brand": "Bajaj",
        "category": "Cruiser",
        "price": "₹1,40,000",
        "image": "/static/images/bikes/bajaj-avenger-220.webp",
        "official_website": "https://www.bajajauto.com",
        "description": "Relaxed Indian cruiser with a forward-set footboard and wide bars.",
        "specs": {
            "Engine": "220 cc DTS-i single",
            "Power": "19 hp",
            "Torque": "17.5 Nm",
            "0-100 km/h": "11.5 sec",
            "Top Speed": "125 km/h",
            "Kerb Weight": "154 kg",
        },
        "highlights": [
            "Forward footboard",
            "Wide cruiser bars",
            "Low seat height",
            "Tubeless tyres",
            "Highway comfort",
        ],
    },
    {
        "id": 41,
        "name": "Honda Rebel 500",
        "brand": "Honda",
        "category": "Cruiser",
        "price": "₹5,20,000",
        "image": "/static/images/bikes/honda-rebel-500.webp",
        "official_website": "https://www.honda.com",
        "description": "Modern bobber with a 471 cc parallel twin and low-slung stance.",
        "specs": {
            "Engine": "471 cc Parallel Twin",
            "Power": "47 hp",
            "Torque": "43 Nm",
            "0-100 km/h": "5.5 sec",
            "Top Speed": "180 km/h",
            "Kerb Weight": "191 kg",
        },
        "highlights": [
            "47 hp parallel twin",
            "Bobber styling",
            "Low 690 mm seat",
            "LED lighting",
            "Slip-assist clutch",
        ],
    },
    {
        "id": 42,
        "name": "Royal Enfield Guerrilla 450",
        "brand": "Royal Enfield",
        "category": "Adventure",
        "price": "₹3,10,000",
        "image": "/static/images/bikes/royal-enfield-guerrilla-450.webp",
        "official_website": "https://www.royalenfield.com",
        "description": "Street-focused 450 with the Himalayan engine and a lighter attitude.",
        "specs": {
            "Engine": "452 cc Sherpa 450",
            "Power": "40 hp",
            "Torque": "40 Nm",
            "0-100 km/h": "7.8 sec",
            "Top Speed": "155 km/h",
            "Kerb Weight": "185 kg",
        },
        "highlights": [
            "40 hp Sherpa engine",
            "185 kg light kerb weight",
            "Three ride modes",
            "6.5-inch Tripper display",
            "Street scrambler stance",
        ],
    },
    {
        "id": 43,
        "name": "KTM 250 Adventure",
        "brand": "KTM",
        "category": "Adventure",
        "price": "₹3,10,000",
        "image": "/static/images/bikes/ktm-250-adventure.webp",
        "official_website": "https://www.ktm.com",
        "description": "Compact adventure bike with 200 mm clearance and a 250 cc single.",
        "specs": {
            "Engine": "249 cc LC4 single",
            "Power": "31 hp",
            "Torque": "26 Nm",
            "0-100 km/h": "8.5 sec",
            "Top Speed": "150 km/h",
            "Kerb Weight": "163 kg",
        },
        "highlights": [
            "200 mm ground clearance",
            "163 kg kerb weight",
            "Cornering ABS",
            "Adjustable windscreen",
            "Off-road ABS mode",
        ],
    },
    {
        "id": 44,
        "name": "Suzuki V-Strom 250 SX",
        "brand": "Suzuki",
        "category": "Adventure",
        "price": "₹2,90,000",
        "image": "/static/images/bikes/suzuki-v-strom-250-sx.webp",
        "official_website": "https://www.suzukimotorcycle.com",
        "description": "Lightweight sport-touring adventure with a smooth 250 engine.",
        "specs": {
            "Engine": "249 cc Oil-cooled single",
            "Power": "26.5 hp",
            "Torque": "22.2 Nm",
            "0-100 km/h": "9.2 sec",
            "Top Speed": "145 km/h",
            "Kerb Weight": "167 kg",
        },
        "highlights": [
            "Sport-touring ergonomics",
            "Fairing with windscreen",
            "Suzuki traction control",
            "LED lighting",
            "Light 167 kg build",
        ],
    },
    {
        "id": 45,
        "name": "BMW F 850 GS",
        "brand": "BMW",
        "category": "Adventure",
        "price": "₹16,50,000",
        "image": "/static/images/bikes/bmw-f-850-gs.webp",
        "official_website": "https://www.bmw.com",
        "description": "850 cc parallel-twin adventure bike with electronic suspension options.",
        "specs": {
            "Engine": "853 cc Parallel Twin",
            "Power": "90 hp",
            "Torque": "86 Nm",
            "0-100 km/h": "4.0 sec",
            "Top Speed": "205 km/h",
            "Kerb Weight": "229 kg",
        },
        "highlights": [
            "90 hp parallel twin",
            "Dynamic ESA suspension",
            "Rain and road modes",
            " TFT 6.5-inch dash",
            "Keyless ride",
        ],
    },
    {
        "id": 46,
        "name": "Kawasaki Versys 650",
        "brand": "Kawasaki",
        "category": "Adventure",
        "price": "₹8,50,000",
        "image": "/static/images/bikes/kawasaki-versys-650.webp",
        "official_website": "https://www.kawasaki.com",
        "description": "Middleweight all-rounder built to swallow miles in comfort.",
        "specs": {
            "Engine": "649 cc Parallel Twin",
            "Power": "66 hp",
            "Torque": "61 Nm",
            "0-100 km/h": "5.0 sec",
            "Top Speed": "200 km/h",
            "Kerb Weight": "218 kg",
        },
        "highlights": [
            "66 hp torque-rich twin",
            "Tall touring screen",
            "Comfortable upright riding",
            "Kawasaki traction control",
            "Long-haul capability",
        ],
    },
    {
        "id": 47,
        "name": "Yamaha Ténéré 700",
        "brand": "Yamaha",
        "category": "Adventure",
        "price": "₹14,50,000",
        "image": "/static/images/bikes/yamaha-t-n-r-700.webp",
        "official_website": "https://www.yamaha-motor.com",
        "description": "Rally-bred 690 cc parallel twin built for true off-road exploration.",
        "specs": {
            "Engine": "689 cc CP2 Parallel Twin",
            "Power": "72 hp",
            "Torque": "68 Nm",
            "0-100 km/h": "4.5 sec",
            "Top Speed": "205 km/h",
            "Kerb Weight": "204 kg",
        },
        "highlights": [
            "72 hp CP2 twin",
            "Long-travel 21/18-inch wheels",
            "Two ride modes",
            "Rally-style cockpit",
            "True off-road geometry",
        ],
    },
    {
        "id": 48,
        "name": "Hero Xpulse 200",
        "brand": "Hero",
        "category": "Adventure",
        "price": "₹1,60,000",
        "image": "/static/images/bikes/hero-xpulse-200.webp",
        "official_website": "https://www.heromotocorp.com",
        "description": "Affordable scrambler-adventure with long travel suspension.",
        "specs": {
            "Engine": "199 cc Oil-cooled single",
            "Power": "18.4 hp",
            "Torque": "17.3 Nm",
            "0-100 km/h": "11.5 sec",
            "Top Speed": "125 km/h",
            "Kerb Weight": "157 kg",
        },
        "highlights": [
            "200 mm front travel",
            "Spoke wheels",
            "Semi-knobby tyres",
            "High ground clearance",
            "Great value adventure",
        ],
    },
    {
        "id": 49,
        "name": "Triumph Trident 660",
        "brand": "Triumph",
        "category": "Roadster",
        "price": "₹8,50,000",
        "image": "/static/images/bikes/triumph-trident-660.webp",
        "official_website": "https://www.triumphmotorcycles.com",
        "description": "Middleweight naked with an 81 hp triple and premium components.",
        "specs": {
            "Engine": "660 cc Inline-3",
            "Power": "81 hp",
            "Torque": "64 Nm",
            "0-100 km/h": "4.2 sec",
            "Top Speed": "210 km/h",
            "Kerb Weight": "189 kg",
        },
        "highlights": [
            "81 hp triple engine",
            "Nissin brakes",
            "Showa front fork",
            "Two riding modes",
            "189 kg kerb weight",
        ],
    },
    {
        "id": 50,
        "name": "Yamaha MT-07",
        "brand": "Yamaha",
        "category": "Roadster",
        "price": "₹7,50,000",
        "image": "/static/images/bikes/yamaha-mt-07.webp",
        "official_website": "https://www.yamaha-motor.com",
        "description": "Hyper naked with a torquey 689 cc CP2 twin and lightweight chassis.",
        "specs": {
            "Engine": "689 cc CP2 Parallel Twin",
            "Power": "73 hp",
            "Torque": "68 Nm",
            "0-100 km/h": "4.3 sec",
            "Top Speed": "215 km/h",
            "Kerb Weight": "184 kg",
        },
        "highlights": [
            "73 hp CP2 twin",
            "68 Nm strong torque",
            "Deltabox frame",
            "Assist and slipper clutch",
            "Hyper naked stance",
        ],
    },
    {
        "id": 51,
        "name": "Kawasaki Z650",
        "brand": "Kawasaki",
        "category": "Roadster",
        "price": "₹7,20,000",
        "image": "/static/images/bikes/kawasaki-z650.webp",
        "official_website": "https://www.kawasaki.com",
        "description": "Sugomi-styled middleweight naked with a friendly parallel twin.",
        "specs": {
            "Engine": "649 cc Parallel Twin",
            "Power": "67 hp",
            "Torque": "64 Nm",
            "0-100 km/h": "4.6 sec",
            "Top Speed": "205 km/h",
            "Kerb Weight": "188 kg",
        },
        "highlights": [
            "67 hp parallel twin",
            "Sugomi design language",
            "Horizontal back-link rear",
            "Assist clutch",
            "LED headlamp",
        ],
    },
    {
        "id": 52,
        "name": "Suzuki SV 650",
        "brand": "Suzuki",
        "category": "Roadster",
        "price": "₹7,00,000",
        "image": "/static/images/bikes/suzuki-sv-650.webp",
        "official_website": "https://www.suzukimotorcycle.com",
        "description": "V-twin naked with a broad torque curve and low maintenance costs.",
        "specs": {
            "Engine": "645 cc 90-degree V-twin",
            "Power": "75 hp",
            "Torque": "64 Nm",
            "0-100 km/h": "4.2 sec",
            "Top Speed": "210 km/h",
            "Kerb Weight": "197 kg",
        },
        "highlights": [
            "75 hp V-twin",
            "Low seat height 785 mm",
            "Assist and slipper clutch",
            "Suzuki traction control",
            "Easy serviceability",
        ],
    },
    {
        "id": 53,
        "name": "Honda CB500 Hornet",
        "brand": "Honda",
        "category": "Roadster",
        "price": "₹6,20,000",
        "image": "/static/images/bikes/honda-cb500-hornet.webp",
        "official_website": "https://www.honda.com",
        "description": "Street-focused 471 cc twin with aggressive hornet styling.",
        "specs": {
            "Engine": "471 cc Parallel Twin",
            "Power": "47 hp",
            "Torque": "43 Nm",
            "0-100 km/h": "5.2 sec",
            "Top Speed": "190 km/h",
            "Kerb Weight": "188 kg",
        },
        "highlights": [
            "47 hp parallel twin",
            "Aggressive street styling",
            "Showa SFF-BP fork",
            "Assist slipper clutch",
            "Honda select torque control",
        ],
    },
    {
        "id": 54,
        "name": "KTM 790 Duke",
        "brand": "KTM",
        "category": "Roadster",
        "price": "₹10,50,000",
        "image": "/static/images/bikes/ktm-790-duke.webp",
        "official_website": "https://www.ktm.com",
        "description": "Savage 799 cc parallel twin with cornering ABS and quickshifter.",
        "specs": {
            "Engine": "799 cc LC8c Parallel Twin",
            "Power": "103 hp",
            "Torque": "87 Nm",
            "0-100 km/h": "3.4 sec",
            "Top Speed": "240 km/h",
            "Kerb Weight": "187 kg",
        },
        "highlights": [
            "103 hp LC8c twin",
            "Quickshifter up and down",
            "Cornering ABS",
            "Track and street modes",
            "187 kg kerb weight",
        ],
    },
    {
        "id": 55,
        "name": "Bajaj Dominar 400",
        "brand": "Bajaj",
        "category": "Roadster",
        "price": "₹2,40,000",
        "image": "/static/images/bikes/bajaj-dominar-400.webp",
        "official_website": "https://www.bajajauto.com",
        "description": "Power cruiser-tourer with a liquid-cooled 373 cc triple-spark engine.",
        "specs": {
            "Engine": "373 cc Liquid-cooled single",
            "Power": "40 hp",
            "Torque": "35 Nm",
            "0-100 km/h": "6.5 sec",
            "Top Speed": "165 km/h",
            "Kerb Weight": "193 kg",
        },
        "highlights": [
            "40 hp liquid-cooled",
            "35 Nm strong torque",
            "Touring windscreen",
            "LED lighting",
            "Highway-friendly gearing",
        ],
    },
    {
        "id": 56,
        "name": "Ola S1 Pro",
        "brand": "Ola",
        "category": "Electric",
        "price": "₹1,45,000",
        "image": "/static/images/bikes/ola-s1-pro.webp",
        "official_website": "https://www.olaelectric.com",
        "description": "Software-defined electric scooter with 195 km range and app control.",
        "specs": {
            "Engine": "Hub motor EV",
            "Power": "11 hp",
            "Torque": "58 Nm",
            "0-100 km/h": "7.0 sec",
            "Top Speed": "120 km/h",
            "Range": "195 km",
        },
        "highlights": [
            "195 km certified range",
            "Hyper mode 120 km/h",
            "7-inch touchscreen",
            "Over-the-air updates",
            "App-based diagnostics",
        ],
    },
    {
        "id": 57,
        "name": "Ather 450X",
        "brand": "Ather",
        "category": "Electric",
        "price": "₹1,75,000",
        "image": "/static/images/bikes/ather-450x.webp",
        "official_website": "https://www.atherenergy.com",
        "description": "Premium electric scooter with fast charging and connected features.",
        "specs": {
            "Engine": "BLDC hub motor",
            "Power": "8 hp",
            "Torque": "26 Nm",
            "0-100 km/h": "6.5 sec",
            "Top Speed": "90 km/h",
            "Range": "150 km",
        },
        "highlights": [
            "150 km IDC range",
            "Fast charging option",
            "7-inch colour display",
            "Atherstack navigation",
            "Regenerative braking",
        ],
    },
    {
        "id": 58,
        "name": "TVS iQube",
        "brand": "TVS",
        "category": "Electric",
        "price": "₹1,40,000",
        "image": "/static/images/bikes/tvs-iqube.webp",
        "official_website": "https://www.tvsmotor.com",
        "description": "Practical family electric scooter with 100 km range and smart features.",
        "specs": {
            "Engine": "BLDC hub motor",
            "Power": "7 hp",
            "Torque": "33 Nm",
            "0-100 km/h": "8.5 sec",
            "Top Speed": "75 km/h",
            "Range": "100 km",
        },
        "highlights": [
            "100 km range",
            "SmartXonnect app",
            "LED lighting",
            "Park assist",
            "Low running cost",
        ],
    },
    {
        "id": 59,
        "name": "Bajaj Chetak",
        "brand": "Bajaj",
        "category": "Electric",
        "price": "₹1,35,000",
        "image": "/static/images/bikes/bajaj-chetak.webp",
        "official_website": "https://www.bajajauto.com",
        "description": "Retro-styled electric scooter with a metal body and 90 km range.",
        "specs": {
            "Engine": "Hub motor EV",
            "Power": "6 hp",
            "Torque": "26 Nm",
            "0-100 km/h": "9.5 sec",
            "Top Speed": "73 km/h",
            "Range": "90 km",
        },
        "highlights": [
            "All-metal body",
            "Retro-modern styling",
            "90 km certified range",
            "Connected app features",
            "IP67 rated battery",
        ],
    },
    {
        "id": 60,
        "name": "Vida V1",
        "brand": "Vida",
        "category": "Electric",
        "price": "₹1,30,000",
        "image": "/static/images/bikes/vida-v1.webp",
        "official_website": "https://www.vidaauto.com",
        "description": "Modular electric motorcycle with removable batteries.",
        "specs": {
            "Engine": "Hub motor EV",
            "Power": "7 hp",
            "Torque": "48 Nm",
            "0-100 km/h": "8.0 sec",
            "Top Speed": "80 km/h",
            "Range": "110 km",
        },
        "highlights": [
            "Removable battery pack",
            "110 km range",
            "Cruise control",
            "App connectivity",
            "Three ride modes",
        ],
    },
    {
        "id": 61,
        "name": "Simple One",
        "brand": "Simple",
        "category": "Electric",
        "price": "₹1,60,000",
        "image": "/static/images/bikes/simple-one.webp",
        "official_website": "https://www.simpleenergy.in",
        "description": "High-range electric scooter with a 300 km claimed range.",
        "specs": {
            "Engine": "Hub motor EV",
            "Power": "9 hp",
            "Torque": "72 Nm",
            "0-100 km/h": "5.5 sec",
            "Top Speed": "105 km/h",
            "Range": "300 km",
        },
        "highlights": [
            "300 km claimed range",
            "72 Nm instant torque",
            "Battery swap ready",
            "Fast charging",
            "Connected dashboard",
        ],
    },
    {
        "id": 62,
        "name": "Matter Aera",
        "brand": "Matter",
        "category": "Electric",
        "price": "₹1,90,000",
        "image": "/static/images/bikes/matter-aera.webp",
        "official_website": "https://www.matter.in",
        "description": "Electric hyper-scooter with a 4-speed manual gearbox.",
        "specs": {
            "Engine": "AC induction motor",
            "Power": "15 hp",
            "Torque": "52 Nm",
            "0-100 km/h": "6.0 sec",
            "Top Speed": "100 km/h",
            "Range": "240 km",
        },
        "highlights": [
            "4-speed manual gearbox",
            "240 km certified range",
            "Liquid-cooled motor",
            "Fast DC charging",
            "Riding modes",
        ],
    },
    {
        "id": 63,
        "name": "Bajaj Pulsar 150",
        "brand": "Bajaj",
        "category": "Commuter",
        "price": "₹1,10,000",
        "image": "/static/images/bikes/bajaj-pulsar-150.webp",
        "official_website": "https://www.bajajauto.com",
        "description": "India's benchmark 150 commuter with a punchy DTS-i engine.",
        "specs": {
            "Engine": "149 cc DTS-i single",
            "Power": "13.9 hp",
            "Torque": "13.5 Nm",
            "0-100 km/h": "12.5 sec",
            "Top Speed": "115 km/h",
            "Kerb Weight": "148 kg",
        },
        "highlights": [
            "13.9 hp DTS-i engine",
            "Good fuel economy",
            "Projector headlamp",
            "Tubeless tyres",
            "Low maintenance",
        ],
    },
    {
        "id": 64,
        "name": "TVS Radeon 125",
        "brand": "TVS",
        "category": "Commuter",
        "price": "₹85,000",
        "image": "/static/images/bikes/tvs-radeon-125.webp",
        "official_website": "https://www.tvsmotor.com",
        "description": "Comfortable 125 commuter with the largest seat in its segment.",
        "specs": {
            "Engine": "124 cc DuraLife single",
            "Power": "11 hp",
            "Torque": "10.8 Nm",
            "0-100 km/h": "20.0 sec",
            "Top Speed": "95 km/h",
            "Kerb Weight": "122 kg",
        },
        "highlights": [
            "Longest seat in segment",
            "DuraLife engine",
            "External fuel filler",
            "LED headlamp",
            "High fuel efficiency",
        ],
    },
    {
        "id": 65,
        "name": "Hero Splendor Plus",
        "brand": "Hero",
        "category": "Commuter",
        "price": "₹80,000",
        "image": "/static/images/bikes/hero-splendor-plus.webp",
        "official_website": "https://www.heromotocorp.com",
        "description": "India's best-selling motorcycle, refined over decades.",
        "specs": {
            "Engine": "97 cc i3S single",
            "Power": "8 hp",
            "Torque": "8.9 Nm",
            "0-100 km/h": "26.0 sec",
            "Top Speed": "85 km/h",
            "Kerb Weight": "112 kg",
        },
        "highlights": [
            "Best-selling motorcycle",
            "i3S start-stop tech",
            "112 kg light weight",
            "Legendary reliability",
            "Very low running cost",
        ],
    },
    {
        "id": 66,
        "name": "Honda Livo",
        "brand": "Honda",
        "category": "Commuter",
        "price": "₹90,000",
        "image": "/static/images/bikes/honda-livo.webp",
        "official_website": "https://www.honda.com",
        "description": "Stylish 110 commuter with class-leading refinement and mileage.",
        "specs": {
            "Engine": "109 cc eSP single",
            "Power": "8.6 hp",
            "Torque": "9.3 Nm",
            "0-100 km/h": "24.0 sec",
            "Top Speed": "88 km/h",
            "Kerb Weight": "114 kg",
        },
        "highlights": [
            "Refined eSP engine",
            "Excellent mileage",
            "LED headlamp",
            "Combined braking",
            "Comfortable seat",
        ],
    },
    {
        "id": 67,
        "name": "Suzuki Access 125",
        "brand": "Suzuki",
        "category": "Commuter",
        "price": "₹95,000",
        "image": "/static/images/bikes/suzuki-access-125.webp",
        "official_website": "https://www.suzukimotorcycle.com",
        "description": "Premium 125 scooter with a wide floorboard and telescopic suspension.",
        "specs": {
            "Engine": "124 cc SEP-125 single",
            "Power": "8.7 hp",
            "Torque": "10 Nm",
            "0-100 km/h": "22.0 sec",
            "Top Speed": "90 km/h",
            "Kerb Weight": "106 kg",
        },
        "highlights": [
            "Wide floorboard",
            "Telescopic front suspension",
            "External fuel cap",
            "Mobile charging socket",
            "106 kg light kerb weight",
        ],
    },
    {
        "id": 68,
        "name": "Yamaha Fascino 125",
        "brand": "Yamaha",
        "category": "Commuter",
        "price": "₹92,000",
        "image": "/static/images/bikes/yamaha-fascino-125.webp",
        "official_website": "https://www.yamaha-motor.com",
        "description": "Retro-styled 125 scooter with Blue Core efficiency.",
        "specs": {
            "Engine": "125 cc Blue Core single",
            "Power": "8.2 hp",
            "Torque": "10.1 Nm",
            "0-100 km/h": "22.5 sec",
            "Top Speed": "88 km/h",
            "Kerb Weight": "99 kg",
        },
        "highlights": [
            "Blue Core efficient engine",
            "Retro-modern design",
            "99 kg very light",
            "LED position lamp",
            "Smart key option",
        ],
    },
    {
        "id": 69,
        "name": "Honda Activa 6G",
        "brand": "Honda",
        "category": "Commuter",
        "price": "₹88,000",
        "image": "/static/images/bikes/honda-activa-6g.webp",
        "official_website": "https://www.honda.com",
        "description": "India's highest-selling scooter with silent start and refined ride.",
        "specs": {
            "Engine": "109 cc eSP single",
            "Power": "8 hp",
            "Torque": "9 Nm",
            "0-100 km/h": "23.0 sec",
            "Top Speed": "85 km/h",
            "Kerb Weight": "108 kg",
        },
        "highlights": [
            "Silent engine start",
            "Best-selling scooter",
            "Combined braking system",
            "External fuel filler",
            "Proven reliability",
        ],
    },
    {
        "id": 70,
        "name": "TVS Jupiter",
        "brand": "TVS",
        "category": "Commuter",
        "price": "₹85,000",
        "image": "/static/images/bikes/tvs-jupiter.webp",
        "official_website": "https://www.tvsmotor.com",
        "description": "Family scooter with a large seat, step-in design and good space.",
        "specs": {
            "Engine": "109 cc CVTi single",
            "Power": "8 hp",
            "Torque": "8.4 Nm",
            "0-100 km/h": "23.5 sec",
            "Top Speed": "85 km/h",
            "Kerb Weight": "104 kg",
        },
        "highlights": [
            "Large comfortable seat",
            "Step-in floorboard",
            "Mobile charging point",
            "External fuel cap",
            "Low seat height",
        ],
    },
    {
        "id": 71,
        "name": "Ather 450 Apex",
        "brand": "Ather",
        "category": "Electric",
        "price": "₹2,10,000",
        "image": "/static/images/bikes/ather-450-apex.webp",
        "official_website": "https://www.atherenergy.com",
        "description": "Performance electric scooter with 0-40 km/h in 3.3 seconds.",
        "specs": {
            "Engine": "BLDC hub motor",
            "Power": "12 hp",
            "Torque": "52 Nm",
            "0-100 km/h": "6.0 sec",
            "Top Speed": "90 km/h",
            "Range": "150 km",
        },
        "highlights": [
            "0-40 km/h in 3.3 sec",
            "150 km IDC range",
            "Atherstack 7-inch display",
            "Fast charging",
            "Performance ride mode",
        ],
    },
    {
        "id": 72,
        "name": "Vespa GTS 300",
        "brand": "Vespa",
        "category": "Cruiser",
        "price": "₹6,50,000",
        "image": "/static/images/bikes/vespa-gts-300.webp",
        "official_website": "https://www.vespa.com",
        "description": "Italian icon with a 300 cc engine and steel monocoque body.",
        "specs": {
            "Engine": "278 cc Single",
            "Power": "24 hp",
            "Torque": "26 Nm",
            "0-100 km/h": "9.5 sec",
            "Top Speed": "130 km/h",
            "Kerb Weight": "158 kg",
        },
        "highlights": [
            "Steel monocoque frame",
            "Italian craftsmanship",
            "12-inch alloy wheels",
            "ABS and traction control",
            "Classic Vespa styling",
        ],
    },
    {
        "id": 73,
        "name": "Aprilia Tuono 660",
        "brand": "Aprilia",
        "category": "Street",
        "price": "₹18,50,000",
        "image": "/static/images/bikes/aprilia-tuono-660.webp",
        "official_website": "https://www.aprilia.com",
        "description": "Naked middleweight with a 659 cc parallel twin and race electronics.",
        "specs": {
            "Engine": "659 cc Parallel Twin",
            "Power": "95 hp",
            "Torque": "70 Nm",
            "0-100 km/h": "3.8 sec",
            "Top Speed": "230 km/h",
            "Kerb Weight": "183 kg",
        },
        "highlights": [
            "95 hp parallel twin",
            "Aprilia APRC electronics",
            "Six ride modes",
            "Adjustable suspension",
            "Lightweight 183 kg",
        ],
    },
    {
        "id": 74,
        "name": "Moto Guzzi V100 Mandello",
        "brand": "Moto Guzzi",
        "category": "Roadster",
        "price": "₹16,50,000",
        "image": "/static/images/bikes/moto-guzzi-v100-mandello.webp",
        "official_website": "https://www.motoguzzi.com",
        "description": "Italian sport-touring roadster with a 1,042 cc transverse V-twin.",
        "specs": {
            "Engine": "1,042 cc Transverse V-twin",
            "Power": "115 hp",
            "Torque": "105 Nm",
            "0-100 km/h": "3.9 sec",
            "Top Speed": "220 km/h",
            "Kerb Weight": "218 kg",
        },
        "highlights": [
            "115 hp transverse V-twin",
            "Semi-active suspension",
            "Night Dragon tyres",
            "Five ride modes",
            "Italian touring comfort",
        ],
    },
    {
        "id": 75,
        "name": "Ducati Streetfighter V4",
        "brand": "Ducati",
        "category": "Street",
        "price": "₹28,50,000",
        "image": "/static/images/bikes/ducati-streetfighter-v4.webp",
        "official_website": "https://www.ducati.com",
        "description": "208 hp naked superbike with the Desmosedici Stradale V4 engine.",
        "specs": {
            "Engine": "1,103 cc Desmosedici Stradale V4",
            "Power": "208 hp",
            "Torque": "123 Nm",
            "0-100 km/h": "2.7 sec",
            "Top Speed": "280 km/h",
            "Kerb Weight": "201 kg",
        },
        "highlights": [
            "208 hp V4 engine",
            "Biplane winglets",
            "6-axis IMU electronics",
            "Quickshifter up/down",
            "Ducati Wing System",
        ],
    },
    {
        "id": 76,
        "name": "Kawasaki Versys 1000",
        "brand": "Kawasaki",
        "category": "Adventure",
        "price": "₹14,50,000",
        "image": "/static/images/bikes/kawasaki-versys-1000.webp",
        "official_website": "https://www.kawasaki.com",
        "description": "Long-legged sport tourer with a 1,043 cc parallel twin.",
        "specs": {
            "Engine": "1,043 cc Parallel Twin",
            "Power": "120 hp",
            "Torque": "102 Nm",
            "0-100 km/h": "3.6 sec",
            "Top Speed": "230 km/h",
            "Kerb Weight": "254 kg",
        },
        "highlights": [
            "120 hp torque-rich twin",
            "Electronic cruise control",
            "Tall touring windscreen",
            "Cornering ABS",
            "Long-haul ergonomics",
        ],
    },
    {
        "id": 77,
        "name": "Suzuki Hayate 110",
        "brand": "Suzuki",
        "category": "Commuter",
        "price": "₹80,000",
        "image": "/static/images/bikes/suzuki-hayate-110.webp",
        "official_website": "https://www.suzukimotorcycle.com",
        "description": "Lightweight 110 commuter with class-leading fuel efficiency.",
        "specs": {
            "Engine": "113 cc Single",
            "Power": "8.3 hp",
            "Torque": "9.6 Nm",
            "0-100 km/h": "24.0 sec",
            "Top Speed": "90 km/h",
            "Kerb Weight": "106 kg",
        },
        "highlights": [
            "106 kg light weight",
            "Excellent mileage",
            "Tall front apron",
            "Tubeless tyres",
            "Low maintenance",
        ],
    },
    {
        "id": 78,
        "name": "Yamaha YZF-R3",
        "brand": "Yamaha",
        "category": "Superbike",
        "price": "₹4,50,000",
        "image": "/static/images/bikes/yamaha-yzf-r3.webp",
        "official_website": "https://www.yamaha-motor.com",
        "description": "Lightweight 321 cc supersport with a twin-cylinder engine.",
        "specs": {
            "Engine": "321 cc Parallel Twin",
            "Power": "42 hp",
            "Torque": "29.5 Nm",
            "0-100 km/h": "5.8 sec",
            "Top Speed": "180 km/h",
            "Kerb Weight": "169 kg",
        },
        "highlights": [
            "42 hp parallel twin",
            "169 kg kerb weight",
            "Assist and slipper clutch",
            "Full fairing bodywork",
            "Track-capable chassis",
        ],
    },
    {
        "id": 79,
        "name": "Triumph Bonneville T120",
        "brand": "Triumph",
        "category": "Cruiser",
        "price": "₹12,50,000",
        "image": "/static/images/bikes/triumph-bonneville-t120.webp",
        "official_website": "https://www.triumphmotorcycles.com",
        "description": "Modern classic with a 1,200 cc high-torque parallel twin.",
        "specs": {
            "Engine": "1,200 cc Parallel Twin",
            "Power": "80 hp",
            "Torque": "105 Nm",
            "0-100 km/h": "5.0 sec",
            "Top Speed": "210 km/h",
            "Kerb Weight": "236 kg",
        },
        "highlights": [
            "80 hp high-torque twin",
            "Classic British styling",
            "Two riding modes",
            "Slipper clutch",
            "Spoked wheels",
        ],
    },
    {
        "id": 80,
        "name": "Honda Gold Wing",
        "brand": "Honda",
        "category": "Cruiser",
        "price": "₹28,50,000",
        "image": "/static/images/bikes/honda-gold-wing.webp",
        "official_website": "https://www.honda.com",
        "description": "Flagship luxury tourer with a flat-six engine and touring suite.",
        "specs": {
            "Engine": "1,833 cc Flat-six",
            "Power": "126 hp",
            "Torque": "170 Nm",
            "0-100 km/h": "4.5 sec",
            "Top Speed": "210 km/h",
            "Kerb Weight": "390 kg",
        },
        "highlights": [
            "126 hp flat-six engine",
            "7-speed DCT automatic",
            "Airbag and rider assists",
            "Heated seats and grips",
            "Luxury touring suite",
        ],
    },
]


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
    public = {"login", "register", "auth_google", "static"}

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
        identifier = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        remember = request.form.get("remember")
        row = find_user_by_login(identifier)

        if row and check_password_hash(row["password_hash"], password):
            session.permanent = bool(remember)
            login_user(row)
            log_login_attempt(row["username"], "Success", row["id"])
            flash(f"Welcome back, {row['full_name'] or row['username']}.", "success")
            target = request.args.get("next") or (
                url_for("management") if row["role"] == "Admin" else url_for("home")
            )
            return redirect(target)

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


if __name__ == "__main__":
    app.run(debug=True)
