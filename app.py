import os
import io
import re
import csv
import hmac
import json
import math
import time
import pickle
import hashlib
import logging
import secrets
import sqlite3
import warnings
from functools import wraps
from datetime import datetime, timedelta
from urllib.parse import urlparse
import pandas as pd
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, jsonify, Response, send_from_directory, abort, make_response
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from itsdangerous import URLSafeSerializer

warnings.filterwarnings("ignore")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "diabetes_model.pkl")
INFO_PATH = os.path.join(BASE_DIR, "model_info.json")
DB_PATH = os.path.join(BASE_DIR, "diabetes_app.db")
CLINIC_DB_PATH = os.path.join(BASE_DIR, "clinic.db")
DOCTOR_PIN = os.environ.get("DOCTOR_PIN", "").strip() or secrets.token_urlsafe(12)
MAINTENANCE_BYPASS_TOKEN = os.environ.get("MAINTENANCE_BYPASS_TOKEN", "").strip()
ADMIN_PATH = re.sub(r"[^a-zA-Z0-9_-]", "", os.environ.get("ADMIN_PATH", "").strip().strip("/")) or "admin"
ADMIN_PREFIX = f"/{ADMIN_PATH}"


def _load_secret_key():
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    key_file = os.path.join(BASE_DIR, ".secret_key")
    if os.path.exists(key_file):
        with open(key_file, "r", encoding="utf-8") as kf:
            val = kf.read().strip()
            if val:
                return val
    val = secrets.token_hex(32)
    with open(key_file, "w", encoding="utf-8") as kf:
        kf.write(val)
    return val


app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.secret_key = _load_secret_key()
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=45)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(
    os.environ.get("PYTHONANYWHERE_DOMAIN") or os.environ.get("FORCE_HTTPS") == "1"
)

AUDIT_LOG_PATH = os.path.join(BASE_DIR, "security_audit.log")
_audit_logger = logging.getLogger("m7_security_audit")
if not _audit_logger.handlers:
    _audit_logger.setLevel(logging.INFO)
    _fh = logging.FileHandler(AUDIT_LOG_PATH, encoding="utf-8")
    _fh.setFormatter(logging.Formatter("%(asctime)s | %(message)s", "%Y-%m-%d %H:%M:%S"))
    _audit_logger.addHandler(_fh)


def _client_ip() -> str:
    return (request.remote_addr or "unknown")[:45]


def _audit_event(event: str, detail: str = ""):
    try:
        _audit_logger.info(
            "event=%s ip=%s method=%s path=%s detail=%s",
            event,
            _client_ip(),
            request.method,
            request.path,
            detail[:160],
        )
    except Exception:
        pass


def _rotate_session(updates: dict):
    session.clear()
    session.permanent = True
    session["_csrf_token"] = secrets.token_urlsafe(32)
    for k, v in updates.items():
        session[k] = v


def _check_rate_limit(scope: str, limit: int, window_seconds: int):
    now = time.time()
    bucket = f"{scope}:{_client_ip()}"
    conn = get_db()
    row = conn.execute("SELECT attempts, reset_at FROM rate_limits WHERE bucket = ?", (bucket,)).fetchone()
    if row is None or now > row["reset_at"]:
        conn.execute(
            "INSERT OR REPLACE INTO rate_limits (bucket, attempts, reset_at) VALUES (?, 1, ?)",
            (bucket, now + window_seconds),
        )
        conn.commit()
        conn.close()
        return True, 0
    if row["attempts"] >= limit:
        retry_after = max(1, int(row["reset_at"] - now))
        conn.close()
        _audit_event("RATE_LIMIT", f"scope={scope}")
        return False, retry_after
    conn.execute("UPDATE rate_limits SET attempts = attempts + 1 WHERE bucket = ?", (bucket,))
    conn.commit()
    conn.close()
    return True, 0


def _rate_limited_response(retry_after: int):
    if request.path.startswith("/api/"):
        resp = jsonify({"error": "Too many requests. Please try again later."})
        resp.status_code = 429
    else:
        resp = make_response("Too many requests. Please wait a moment and try again.", 429)
    resp.headers["Retry-After"] = str(retry_after)
    return resp


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            _audit_event("UNAUTHORIZED_ACCESS", "role=patient")
            if request.path.startswith("/api/"):
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


def doctor_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("doctor_auth"):
            _audit_event("UNAUTHORIZED_ACCESS", "role=doctor")
            if request.path.startswith("/api/"):
                return jsonify({"error": "Unauthorized"}), 401
            return redirect(url_for("doctor"))
        return f(*args, **kwargs)
    return wrapper


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "admin_id" not in session:
            _audit_event("UNAUTHORIZED_ACCESS", "role=admin")
            return redirect(url_for("admin"))
        return f(*args, **kwargs)
    return wrapper


def get_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_urlsafe(32)
    return session["_csrf_token"]


@app.context_processor
def inject_csrf():
    return {"csrf_token": get_csrf_token}


def _maint_bypass_serializer():
    return URLSafeSerializer(app.secret_key, salt="m7-maint-bypass")


def _make_maint_bypass_cookie() -> str:
    return _maint_bypass_serializer().dumps({"bypass": True})


def _has_valid_maint_bypass_cookie() -> bool:
    raw = request.cookies.get("m7_maint_bypass", "")
    if not raw:
        return False
    try:
        data = _maint_bypass_serializer().loads(raw)
        return isinstance(data, dict) and data.get("bypass") is True
    except Exception:
        return False


def _is_maintenance_active() -> bool:
    if os.environ.get("MAINTENANCE_MODE", "").strip() == "1":
        return True
    try:
        conn = get_db()
        row = conn.execute("SELECT value FROM site_settings WHERE key = 'maintenance_mode'").fetchone()
        conn.close()
        return bool(row and row["value"] == "1")
    except Exception:
        return False


@app.before_request
def maintenance_gate():
    if not _is_maintenance_active():
        return None
    path = request.path or "/"
    if (
        path.startswith(("/static/", "/m7-access/", ADMIN_PREFIX, "/.well-known/"))
        or path in ("/favicon.ico", "/sw.js", "/manifest.json")
    ):
        return None
    if session.get("admin_id") or _has_valid_maint_bypass_cookie():
        return None
    if path.startswith("/api/"):
        resp = jsonify({"error": "Service temporarily unavailable for maintenance."})
        resp.status_code = 503
    else:
        resp = make_response(render_template("503.html"), 503)
    resp.headers["Retry-After"] = "300"
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    resp.headers["Pragma"] = "no-cache"
    return resp


@app.before_request
def csrf_protect():
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        token = session.get("_csrf_token")
        submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
        if not token or not submitted or not hmac.compare_digest(str(token), str(submitted)):
            _audit_event("CSRF_FAILED")
            if request.path.startswith("/api/"):
                return jsonify({"error": "Invalid CSRF token"}), 403
            abort(403)


@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data:; "
        "connect-src 'self' https://ipwho.is https://cdn.jsdelivr.net/npm/chart.js@4.4.4/dist/chart.umd.min.js; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    if request.is_secure or os.environ.get("PYTHONANYWHERE_DOMAIN") or os.environ.get("FORCE_HTTPS") == "1":
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.path.startswith(("/doctor", ADMIN_PREFIX, "/my-readings", "/api/")):
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        resp.headers["Pragma"] = "no-cache"
    _record_page_visit(resp)
    return resp


def _detect_device_type(ua: str) -> str:
    low = (ua or "").strip().lower()
    if not low or any(b in low for b in (
        "bot", "crawler", "spider", "curl/", "python-urllib", "python-requests",
        "wget", "headless", "lighthouse", "pagespeed", "pingdom", "uptime",
        "facebookexternalhit", "whatsapp", "telegram", "slackbot", "discordbot",
        "preview", "java/", "go-http-client", "axios", "node-fetch", "okhttp"
    )):
        return "Bot"
    if any(t in low for t in ("ipad", "tablet", "kindle")):
        return "Tablet"
    if any(m in low for m in ("mobi", "android", "iphone", "ipod")):
        return "Mobile"
    return "Desktop"


def _parse_visitor_meta(ua: str):
    low = ua.lower()
    if "android" in low:
        os_name = "Android"
    elif any(x in low for x in ("iphone", "ipad", "ipod")):
        os_name = "iOS"
    elif "windows" in low:
        os_name = "Windows"
    elif "mac os" in low or "macintosh" in low:
        os_name = "macOS"
    elif "linux" in low:
        os_name = "Linux"
    else:
        os_name = "أخرى"

    if "samsungbrowser" in low:
        browser = "Samsung"
    elif "edg" in low:
        browser = "Edge"
    elif "opr/" in low or "opera" in low:
        browser = "Opera"
    elif "firefox" in low or "fxios" in low:
        browser = "Firefox"
    elif "chrome" in low or "crios" in low:
        browser = "Chrome (App)" if "; wv)" in low else "Chrome"
    elif "safari" in low:
        browser = "Safari"
    else:
        browser = "أخرى"
    return os_name, browser


def _owner_ignore_serializer():
    return URLSafeSerializer(app.secret_key, salt="m7-owner-ignore")


def _make_owner_ignore_cookie() -> str:
    return _owner_ignore_serializer().dumps({"ignore": True})


def _has_valid_owner_ignore_cookie() -> bool:
    raw = request.cookies.get("m7_owner_ignore", "")
    if not raw:
        return False
    try:
        data = _owner_ignore_serializer().loads(raw)
        return isinstance(data, dict) and data.get("ignore") is True
    except Exception:
        return False


def _record_page_visit(resp):
    if request.method != "GET" or resp.status_code >= 400:
        return
    if session.get("admin_id") or _has_valid_owner_ignore_cookie():
        return
    path = request.path or "/"
    if (
        path.startswith(("/static/", "/api/", ADMIN_PREFIX, "/.well-known/", "/m7-access/"))
        or path in ("/sw.js", "/manifest.json", "/favicon.ico", "/robots.txt")
    ):
        return
    ua = request.headers.get("User-Agent", "")
    device = _detect_device_type(ua)
    if device == "Bot":
        return
    try:
        client_ip = _client_ip()
        os_name, browser = _parse_visitor_meta(ua)
        if os_name == "أخرى" or browser == "أخرى":
            return
        visitor_hash = hashlib.sha256(f"{client_ip}|{ua}".encode("utf-8")).hexdigest()[:16]
        lang_hdr = request.headers.get("Accept-Language", "")
        lang = lang_hdr.split(",")[0].split(";")[0].strip()[:20] if lang_hdr else ""
        now = datetime.now()
        ref = request.headers.get("Referer", "")
        ref_host = urlparse(ref).netloc if ref else ""
        if ref_host == request.host:
            ref_host = "داخلي"
        conn = get_db()
        if client_ip and conn.execute("SELECT 1 FROM ignored_ips WHERE ip_address = ?", (client_ip[:45],)).fetchone():
            conn.close()
            return
        conn.execute(
            """
            INSERT INTO page_visits (
                visited_at, visit_date, path, visitor_hash, device_type,
                user_id, referrer, ip_address, os_name, browser, language
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now.strftime("%Y-%m-%d %H:%M:%S"),
                now.strftime("%Y-%m-%d"),
                path[:120],
                visitor_hash,
                device,
                session.get("user_id"),
                ref_host[:120],
                client_ip[:45],
                os_name,
                browser,
                lang,
            ),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass


@app.errorhandler(400)
def handle_400(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Bad request"}), 400
    return "Bad request.", 400


@app.errorhandler(403)
def handle_403(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Forbidden"}), 403
    return "Access forbidden.", 403


@app.errorhandler(404)
def handle_404(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Not found"}), 404
    return "Page not found.", 404


@app.errorhandler(429)
def handle_429(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Too many requests"}), 429
    return "Too many requests. Please try again later.", 429


@app.errorhandler(500)
def handle_500(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Internal server error"}), 500
    return "An unexpected error occurred.", 500


def verify_and_upgrade_password(conn, table, row_id, stored_hash, password):
    if table not in ("users", "admins"):
        raise ValueError("Invalid auth table")
    if stored_hash.startswith(("scrypt:", "pbkdf2:")):
        return check_password_hash(stored_hash, password)
    if hmac.compare_digest(stored_hash, password):
        new_hash = generate_password_hash(password)
        conn.execute(f"UPDATE {table} SET password_hash = ? WHERE id = ?", (new_hash, row_id))
        conn.commit()
        return True
    return False

with open(MODEL_PATH, "rb") as f:
    model = pickle.load(f)

with open(INFO_PATH, "r") as f:
    model_info = json.load(f)

FEATURE_ORDER = model_info["feature_order"]

FIELD_META = {
    "Pregnancies":              {"label": "Pregnancies",       "unit": "",       "icon": "baby",     "hint": "0-17",             "min": 0,  "max": 20,  "step": "1"},
    "Glucose":                  {"label": "Glucose",           "unit": "mg/dL",  "icon": "droplet",  "hint": "70-99 normal",     "min": 0,  "max": 500, "step": "1"},
    "BloodPressure":            {"label": "Blood Pressure",    "unit": "mmHg",   "icon": "heart",    "hint": "60-80 normal",     "min": 0,  "max": 200, "step": "1"},
    "SkinThickness":            {"label": "Skin Thickness",    "unit": "mm",     "icon": "skin",     "hint": "10-50 typical",    "min": 0,  "max": 100, "step": "1"},
    "Insulin":                  {"label": "Insulin",           "unit": "\u00b5U/mL", "icon": "syringe", "hint": "15-276 typical", "min": 0,  "max": 900, "step": "1"},
    "BMI":                      {"label": "BMI",               "unit": "",       "icon": "scale",    "hint": "18.5-24.9 normal", "min": 0,  "max": 70,  "step": "0.1"},
    "DiabetesPedigreeFunction": {"label": "Diabetes Pedigree", "unit": "",       "icon": "dna",      "hint": "genetic history",  "min": 0,  "max": 3,   "step": "0.001"},
    "Age":                      {"label": "Age",               "unit": "years",  "icon": "calendar", "hint": "",                 "min": 1,  "max": 120, "step": "1"},
}

NORMAL_RANGES = {
    "Pregnancies":              (0, 6),
    "Glucose":                  (70, 140),
    "BloodPressure":            (60, 80),
    "SkinThickness":            (10, 50),
    "Insulin":                  (16, 166),
    "BMI":                      (18.5, 24.9),
    "DiabetesPedigreeFunction": (0.08, 1.2),
    "Age":                      (21, 60),
}


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS assessments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            pregnancies REAL NOT NULL,
            glucose REAL NOT NULL,
            blood_pressure REAL NOT NULL,
            skin_thickness REAL NOT NULL,
            insulin REAL NOT NULL,
            bmi REAL NOT NULL,
            dpf REAL NOT NULL,
            age REAL NOT NULL,
            probability REAL NOT NULL,
            risk_level TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'admin',
            created_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS page_visits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            visited_at TEXT NOT NULL,
            visit_date TEXT NOT NULL,
            path TEXT NOT NULL,
            visitor_hash TEXT NOT NULL,
            device_type TEXT NOT NULL,
            user_id INTEGER,
            referrer TEXT,
            ip_address TEXT,
            os_name TEXT,
            browser TEXT,
            language TEXT
        )
    """)
    for col_def in ("ip_address TEXT", "os_name TEXT", "browser TEXT", "language TEXT"):
        try:
            conn.execute(f"ALTER TABLE page_visits ADD COLUMN {col_def}")
        except sqlite3.OperationalError:
            pass
    conn.execute("CREATE INDEX IF NOT EXISTS idx_visits_date ON page_visits (visit_date)")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ignored_ips (
            ip_address TEXT PRIMARY KEY,
            created_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS rate_limits (
            bucket TEXT PRIMARY KEY,
            attempts INTEGER NOT NULL,
            reset_at REAL NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS site_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)
    has_admin = conn.execute("SELECT COUNT(*) AS c FROM admins").fetchone()["c"]
    if has_admin == 0:
        default_user = os.environ.get("ADMIN_USER", "").strip() or "admin"
        default_pass = os.environ.get("ADMIN_PASS", "").strip() or secrets.token_urlsafe(12)
        conn.execute(
            "INSERT INTO admins (username, password_hash, role, created_at) VALUES (?, ?, 'super', ?)",
            (default_user, generate_password_hash(default_pass), datetime.now().strftime("%Y-%m-%d %H:%M")),
        )
    conn.commit()
    conn.close()


init_db()


DEFAULT_FEATURES = {
    "SkinThickness": 29.0,
    "DiabetesPedigreeFunction": 0.3725,
    "Insulin": 80.0,
}
VISIBLE_FEATURES = [f for f in FEATURE_ORDER if f not in ("SkinThickness", "DiabetesPedigreeFunction")]
_PHONE_RE = re.compile(r"^[0-9+\-\s()]{7,20}$")


def _validate_ml_feature(feat: str, val: float) -> float:
    if not math.isfinite(val):
        raise ValueError(f"Invalid non-finite value for {feat}")
    meta = FIELD_META[feat]
    if val < meta["min"] or val > meta["max"]:
        raise ValueError(f"{feat} out of bounds ({meta['min']}-{meta['max']})")
    return val


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    form_values = {}
    error = None

    if request.method == "POST":
        ok_rl, retry_after = _check_rate_limit("ml_predict", 30, 60)
        if not ok_rl:
            return _rate_limited_response(retry_after)
        try:
            values = []
            for feat in FEATURE_ORDER:
                raw = request.form.get(feat, "").strip()
                if not raw and feat in DEFAULT_FEATURES:
                    val = DEFAULT_FEATURES[feat]
                else:
                    val = _validate_ml_feature(feat, float(raw))
                values.append(val)
                form_values[feat] = val
        except (KeyError, ValueError):
            _audit_event("INVALID_INPUT", "route=/")
            error = "Please fill in all fields with valid physiological numbers."

        if not error:
            arr = pd.DataFrame([values], columns=FEATURE_ORDER)
            proba = model.predict_proba(arr)[0][1] * 100

            if proba < 40:
                risk_level = "Low Risk"
                risk_key = "low"
                risk_color = "#10B981"
                risk_badge_bg = "#ECFDF5"
                risk_badge_color = "#065F46"
                summary = "Based on the provided metrics, this patient has a low probability of diabetes. Maintain healthy lifestyle habits."
            elif proba < 70:
                risk_level = "Moderate Risk"
                risk_key = "mod"
                risk_color = "#F59E0B"
                risk_badge_bg = "#FFFBEB"
                risk_badge_color = "#92400E"
                summary = "Based on the provided metrics, this patient has a moderate probability of diabetes. Consider lifestyle changes and regular monitoring."
            else:
                risk_level = "High Risk"
                risk_key = "high"
                risk_color = "#EF4444"
                risk_badge_bg = "#FEF2F2"
                risk_badge_color = "#991B1B"
                summary = "Based on the provided metrics, this patient has a high probability of diabetes. Medical consultation is strongly recommended."

            prob_rounded = round(proba, 1)

            if "user_id" in session:
                conn = get_db()
                conn.execute(
                    """
                    INSERT INTO assessments (
                        user_id, created_at, pregnancies, glucose, blood_pressure,
                        skin_thickness, insulin, bmi, dpf, age, probability, risk_level
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session["user_id"],
                        datetime.now().strftime("%Y-%m-%d %H:%M"),
                        form_values["Pregnancies"],
                        form_values["Glucose"],
                        form_values["BloodPressure"],
                        form_values["SkinThickness"],
                        form_values["Insulin"],
                        form_values["BMI"],
                        form_values["DiabetesPedigreeFunction"],
                        form_values["Age"],
                        prob_rounded,
                        risk_level,
                    ),
                )
                conn.commit()
                conn.close()

            comparisons = []
            for feat in FEATURE_ORDER:
                val = form_values[feat]
                lo, hi = NORMAL_RANGES[feat]
                status = "Normal" if lo <= val <= hi else "Elevated"
                comparisons.append({
                    "feature": FIELD_META[feat]["label"],
                    "value": val,
                    "unit": FIELD_META[feat]["unit"],
                    "range": f"{lo} - {hi}",
                    "status": status,
                })

            result = {
                "probability": prob_rounded,
                "risk_level": risk_level,
                "risk_key": risk_key,
                "risk_color": risk_color,
                "risk_badge_bg": risk_badge_bg,
                "risk_badge_color": risk_badge_color,
                "summary": summary,
                "comparisons": comparisons,
            }

    history = []
    if "user_id" in session:
        conn = get_db()
        history = conn.execute(
            "SELECT * FROM assessments WHERE user_id = ? ORDER BY id DESC",
            (session["user_id"],),
        ).fetchall()
        conn.close()

    return render_template(
        "index.html",
        feature_order=VISIBLE_FEATURES,
        field_meta=FIELD_META,
        model_info=model_info,
        result=result,
        form_values=form_values,
        error=error,
        history=history,
        active_tab=request.args.get("tab", "assessment"),
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    success = "Account created successfully. Please log in." if request.args.get("registered") else None

    if request.method == "POST":
        ok_rl, retry_after = _check_rate_limit("patient_login", 10, 300)
        if not ok_rl:
            return _rate_limited_response(retry_after)
        username = request.form.get("username", "").strip()[:60]
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        ok = bool(user and verify_and_upgrade_password(conn, "users", user["id"], user["password_hash"], password))
        conn.close()

        if ok:
            _rotate_session({"user_id": user["id"], "username": user["username"]})
            _audit_event("LOGIN_SUCCESS", f"role=patient user={username}")
            return redirect(url_for("index"))
        _audit_event("LOGIN_FAILED", f"role=patient user={username}")
        error = "Invalid username or password."

    return render_template("login.html", error=error, success=success)


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None

    if request.method == "POST":
        ok_rl, retry_after = _check_rate_limit("patient_register", 10, 600)
        if not ok_rl:
            return _rate_limited_response(retry_after)
        username = request.form.get("username", "").strip()[:60]
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not username or not password:
            error = "Username and password are required."
        elif len(username) < 3:
            error = "Username must be at least 3 characters."
        elif len(password) < 6:
            error = "Password must be at least 6 characters."
        elif password != confirm:
            error = "Passwords do not match."
        else:
            conn = get_db()
            existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            if existing:
                conn.close()
                error = "Username is already taken."
            else:
                conn.execute(
                    "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                    (username, generate_password_hash(password), datetime.now().strftime("%Y-%m-%d %H:%M")),
                )
                conn.commit()
                conn.close()
                return redirect(url_for("login", registered=1))

    return render_template("register.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/delete_assessment/<int:assessment_id>", methods=["POST"])
@login_required
def delete_assessment(assessment_id):
    conn = get_db()
    conn.execute(
        "DELETE FROM assessments WHERE id = ? AND user_id = ?",
        (assessment_id, session["user_id"]),
    )
    conn.commit()
    conn.close()
    return redirect(url_for("index", tab="history"))


# ================= CLINIC TRIAGE SYSTEM =================
CLINICAL_RULES = [
    ("Glucose",                  140,  "ارتفاع سكر الدم (أعلى من 140 mg/dL)"),
    ("BMI",                      30,   "ارتفاع مؤشر كتلة الجسم (أعلى من 30)"),
    ("BloodPressure",            90,   "ارتفاع ضغط الدم (أعلى من 90 mmHg)"),
    ("Age",                      45,   "تقدم العمر (أكبر من 45 سنة)"),
    ("DiabetesPedigreeFunction", 0.5,  "ارتفاع معامل الوراثة العائلي (أعلى من 0.5)"),
    ("Insulin",                  166,  "ارتفاع مستوى الإنسولين (أعلى من 166 µU/mL)"),
    ("Pregnancies",              4,    "تعدد مرات الحمل (أكثر من 4)"),
    ("SkinThickness",            35,   "زيادة سماكة الجلد (أعلى من 35 mm)"),
]


def get_clinic_db():
    conn = sqlite3.connect(CLINIC_DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_clinic_db():
    conn = get_clinic_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS patients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_code INTEGER,
            name TEXT NOT NULL,
            phone TEXT NOT NULL,
            age REAL NOT NULL,
            pregnancies REAL NOT NULL,
            glucose REAL NOT NULL,
            blood_pressure REAL NOT NULL,
            skin_thickness REAL NOT NULL,
            insulin REAL NOT NULL,
            bmi REAL NOT NULL,
            dpf REAL NOT NULL,
            risk_score REAL NOT NULL,
            priority TEXT NOT NULL,
            top_reasons TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Waiting',
            created_at TEXT NOT NULL
        )
    """)
    cols = [r["name"] for r in conn.execute("PRAGMA table_info(patients)").fetchall()]
    if "patient_code" not in cols:
        conn.execute("ALTER TABLE patients ADD COLUMN patient_code INTEGER")
    missing = conn.execute("SELECT id, phone FROM patients WHERE patient_code IS NULL ORDER BY id ASC").fetchall()
    if missing:
        max_row = conn.execute("SELECT COALESCE(MAX(patient_code), 1199) AS m FROM patients").fetchone()
        next_code = max_row["m"] + 1
        phone_map = {}
        for row in missing:
            p_phone = row["phone"]
            if p_phone not in phone_map:
                existing = conn.execute(
                    "SELECT patient_code FROM patients WHERE phone = ? AND patient_code IS NOT NULL LIMIT 1",
                    (p_phone,),
                ).fetchone()
                if existing:
                    phone_map[p_phone] = existing["patient_code"]
                else:
                    phone_map[p_phone] = next_code
                    next_code += 1
            conn.execute("UPDATE patients SET patient_code = ? WHERE id = ?", (phone_map[p_phone], row["id"]))
    conn.execute("""
        CREATE TABLE IF NOT EXISTS home_readings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            patient_code INTEGER,
            glucose_value REAL NOT NULL,
            reading_type TEXT NOT NULL,
            notes TEXT,
            recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()


init_clinic_db()


def compute_top_reasons(inputs):
    importances = dict(zip(FEATURE_ORDER, model.feature_importances_))
    triggered = []
    for feat, threshold, label in CLINICAL_RULES:
        val = inputs[feat]
        if val > threshold:
            weight = importances.get(feat, 0.1) * (val / threshold)
            triggered.append((weight, label))
    triggered.sort(key=lambda x: x[0], reverse=True)
    reasons = [item[1] for item in triggered[:3]]
    return reasons if reasons else ["جميع المؤشرات الحيوية ضمن النطاق الطبيعي"]


def determine_priority(risk_score, glucose):
    if risk_score >= 70 or glucose >= 180:
        return "High"
    if risk_score >= 40:
        return "Moderate"
    return "Low"


@app.route("/checkin", methods=["GET", "POST"])
def checkin():
    confirmation = None
    error = None

    if request.method == "POST":
        ok_rl, retry_after = _check_rate_limit("checkin_submit", 30, 60)
        if not ok_rl:
            return _rate_limited_response(retry_after)
        try:
            name = request.form.get("name", "").strip()
            phone = request.form.get("phone", "").strip()
            if not name or len(name) > 80 or not _PHONE_RE.match(phone):
                raise ValueError("Invalid name or phone")

            weight = request.form.get("weight", "").strip()
            height = request.form.get("height", "").strip()
            bmi_raw = request.form.get("BMI", "").strip()

            if weight and height and float(height) > 0:
                w_val = float(weight)
                h_val = float(height)
                if not (math.isfinite(w_val) and math.isfinite(h_val) and 10 <= w_val <= 350 and 50 <= h_val <= 250):
                    raise ValueError("Invalid weight/height")
                h_m = h_val / 100.0
                bmi_val = round(w_val / (h_m * h_m), 1)
            elif bmi_raw:
                bmi_val = float(bmi_raw)
            else:
                raise ValueError("Missing BMI")

            skin_raw = request.form.get("SkinThickness", "").strip()
            ins_raw = request.form.get("Insulin", "").strip()
            dpf_raw = request.form.get("DiabetesPedigreeFunction", "").strip()

            inputs = {
                "Pregnancies": _validate_ml_feature("Pregnancies", float(request.form["Pregnancies"])),
                "Glucose": _validate_ml_feature("Glucose", float(request.form["Glucose"])),
                "BloodPressure": _validate_ml_feature("BloodPressure", float(request.form["BloodPressure"])),
                "SkinThickness": _validate_ml_feature("SkinThickness", float(skin_raw)) if skin_raw else DEFAULT_FEATURES["SkinThickness"],
                "Insulin": _validate_ml_feature("Insulin", float(ins_raw)) if ins_raw else DEFAULT_FEATURES["Insulin"],
                "BMI": _validate_ml_feature("BMI", bmi_val),
                "DiabetesPedigreeFunction": _validate_ml_feature("DiabetesPedigreeFunction", float(dpf_raw)) if dpf_raw else DEFAULT_FEATURES["DiabetesPedigreeFunction"],
                "Age": _validate_ml_feature("Age", float(request.form["Age"])),
            }
        except (KeyError, ValueError):
            _audit_event("INVALID_INPUT", "route=/checkin")
            error = "يرجى إدخال جميع البيانات الطبية ورقم الهاتف بشكل صحيح."
            return render_template("checkin.html", confirmation=None, error=error)

        df = pd.DataFrame([[inputs[f] for f in FEATURE_ORDER]], columns=FEATURE_ORDER)
        risk_score = round(float(model.predict_proba(df)[0][1] * 100), 1)
        priority = determine_priority(risk_score, inputs["Glucose"])
        top_reasons = compute_top_reasons(inputs)
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        conn = get_clinic_db()
        existing = conn.execute(
            "SELECT patient_code FROM patients WHERE phone = ? AND patient_code IS NOT NULL ORDER BY id ASC LIMIT 1",
            (phone,),
        ).fetchone()
        if existing:
            patient_code = existing["patient_code"]
        else:
            max_row = conn.execute("SELECT COALESCE(MAX(patient_code), 1199) AS m FROM patients").fetchone()
            patient_code = max_row["m"] + 1

        cur = conn.execute(
            """
            INSERT INTO patients (
                patient_code, name, phone, age, pregnancies, glucose, blood_pressure,
                skin_thickness, insulin, bmi, dpf, risk_score, priority,
                top_reasons, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Waiting', ?)
            """,
            (
                patient_code, name, phone, inputs["Age"], inputs["Pregnancies"], inputs["Glucose"],
                inputs["BloodPressure"], inputs["SkinThickness"], inputs["Insulin"],
                inputs["BMI"], inputs["DiabetesPedigreeFunction"], risk_score, priority,
                json.dumps(top_reasons, ensure_ascii=False), now_str,
            ),
        )
        patient_id = cur.lastrowid
        conn.commit()
        conn.close()

        confirmation = {
            "queue_number": patient_id,
            "patient_code": patient_code,
            "name": name,
            "priority": priority,
            "risk_score": risk_score,
            "bmi": inputs["BMI"],
        }

    return render_template("checkin.html", confirmation=confirmation, error=error)


@app.route("/doctor", methods=["GET", "POST"])
def doctor():
    error = None
    if request.method == "POST":
        ok_rl, retry_after = _check_rate_limit("doctor_login", 8, 300)
        if not ok_rl:
            return _rate_limited_response(retry_after)
        pin = request.form.get("pin", "").strip()
        if hmac.compare_digest(pin, DOCTOR_PIN):
            _rotate_session({"doctor_auth": True})
            _audit_event("LOGIN_SUCCESS", "role=doctor")
            return redirect(url_for("doctor"))
        _audit_event("LOGIN_FAILED", "role=doctor")
        error = "رمز الدخول غير صحيح. حاول مرة أخرى."

    return render_template("doctor.html", authenticated=session.get("doctor_auth", False), error=error)


@app.route("/doctor/logout")
def doctor_logout():
    session.clear()
    return redirect(url_for("doctor"))


@app.route("/api/queue", methods=["GET"])
@doctor_required
def api_queue():

    today_prefix = datetime.now().strftime("%Y-%m-%d")
    conn = get_clinic_db()
    rows = conn.execute(
        """
        SELECT * FROM patients
        WHERE created_at LIKE ?
        ORDER BY
            CASE priority
                WHEN 'High' THEN 1
                WHEN 'Moderate' THEN 2
                ELSE 3
            END ASC,
            created_at ASC
        """,
        (f"{today_prefix}%",),
    ).fetchall()
    conn.close()

    patients = []
    high_risk = 0
    waiting = 0
    conn = get_clinic_db()
    for r in rows:
        if r["priority"] == "High":
            high_risk += 1
        if r["status"] == "Waiting":
            waiting += 1

        prev_row = None
        if r["patient_code"] is not None:
            prev_row = conn.execute(
                """
                SELECT glucose, blood_pressure, bmi, risk_score, created_at
                FROM patients
                WHERE patient_code = ? AND id < ?
                ORDER BY id DESC LIMIT 1
                """,
                (r["patient_code"], r["id"]),
            ).fetchone()

        prev_visit = dict(prev_row) if prev_row else None

        patients.append({
            "id": r["id"],
            "patient_code": r["patient_code"],
            "name": r["name"],
            "phone": r["phone"],
            "age": r["age"],
            "pregnancies": r["pregnancies"],
            "glucose": r["glucose"],
            "blood_pressure": r["blood_pressure"],
            "skin_thickness": r["skin_thickness"],
            "insulin": r["insulin"],
            "bmi": r["bmi"],
            "dpf": r["dpf"],
            "risk_score": r["risk_score"],
            "priority": r["priority"],
            "top_reasons": json.loads(r["top_reasons"]),
            "status": r["status"],
            "created_at": r["created_at"],
            "previous_visit": prev_visit,
        })
    conn.close()

    return jsonify({
        "counts": {
            "total": len(patients),
            "high_risk": high_risk,
            "waiting": waiting,
        },
        "patients": patients,
    })


@app.route("/api/doctor/patient/<int:patient_code>", methods=["GET"])
@doctor_required
def api_doctor_patient(patient_code):
    ok_rl, retry_after = _check_rate_limit("doctor_lookup", 60, 60)
    if not ok_rl:
        return _rate_limited_response(retry_after)

    conn = get_clinic_db()
    rows = conn.execute(
        "SELECT * FROM patients WHERE patient_code = ? ORDER BY created_at DESC, id DESC",
        (patient_code,),
    ).fetchall()

    if not rows:
        conn.close()
        return jsonify({"error": "Not found"}), 404

    hr_rows = conn.execute(
        """
        SELECT id, user_id, patient_code, glucose_value, reading_type, notes, recorded_at
        FROM home_readings
        WHERE patient_code = ?
           OR user_id IN (SELECT DISTINCT user_id FROM home_readings WHERE patient_code = ?)
        ORDER BY recorded_at DESC, id DESC
        LIMIT 30
        """,
        (patient_code, patient_code),
    ).fetchall()
    conn.close()

    visits = []
    for r in rows:
        visits.append({
            "id": r["id"],
            "patient_code": r["patient_code"],
            "name": r["name"],
            "phone": r["phone"],
            "age": r["age"],
            "glucose": r["glucose"],
            "blood_pressure": r["blood_pressure"],
            "bmi": r["bmi"],
            "insulin": r["insulin"],
            "risk_score": r["risk_score"],
            "priority": r["priority"],
            "top_reasons": json.loads(r["top_reasons"]),
            "status": r["status"],
            "created_at": r["created_at"],
        })

    latest = visits[0]
    prev_visit = None
    if len(visits) > 1:
        p = visits[1]
        prev_visit = {
            "glucose": p["glucose"],
            "blood_pressure": p["blood_pressure"],
            "bmi": p["bmi"],
            "risk_score": p["risk_score"],
            "created_at": p["created_at"],
        }

    home_readings = []
    for hr in hr_rows:
        st = classify_home_glucose(hr["glucose_value"], hr["reading_type"])
        home_readings.append({
            "id": hr["id"],
            "glucose_value": hr["glucose_value"],
            "reading_type": hr["reading_type"],
            "notes": hr["notes"] or "",
            "recorded_at": hr["recorded_at"],
            "status": st,
        })

    fasting_vals = [x["glucose_value"] for x in home_readings if x["reading_type"] == "صائم"]
    post_vals = [x["glucose_value"] for x in home_readings if x["reading_type"] == "فاطر"]
    all_vals = [x["glucose_value"] for x in home_readings]
    critical_list = [x for x in home_readings if x["status"]["is_critical"]]
    latest_critical = None
    if critical_list:
        lc = critical_list[0]
        latest_critical = {
            "glucose_value": lc["glucose_value"],
            "reading_type": lc["reading_type"],
            "recorded_at": lc["recorded_at"],
            "badge": lc["status"]["badge"],
            "level": lc["status"]["level"],
        }

    home_summary = {
        "avg_fasting": round(sum(fasting_vals) / len(fasting_vals), 1) if fasting_vals else None,
        "avg_post_meal": round(sum(post_vals) / len(post_vals), 1) if post_vals else None,
        "min_val": min(all_vals) if all_vals else None,
        "max_val": max(all_vals) if all_vals else None,
        "total_count": len(all_vals),
        "critical_count": len(critical_list),
        "latest_critical": latest_critical,
    }

    return jsonify({
        "patient_code": patient_code,
        "profile": {
            "name": latest["name"],
            "phone": latest["phone"],
            "age": latest["age"],
            "total_visits": len(visits),
        },
        "latest": latest,
        "previous_visit": prev_visit,
        "visits": visits,
        "home_readings": home_readings,
        "home_summary": home_summary,
    })


def classify_home_glucose(glucose_value, reading_type="عشوائي"):
    val = float(glucose_value)
    if val < 54:
        return {
            "level": "critical_low",
            "is_critical": True,
            "badge": "هبوط حرج جدًا",
            "title": "تنبيه طارئ: هبوط حاد جدًا في سكر الدم",
            "guidance": "القراءة أقل من 54 mg/dL. تناول فورًا 15 جم سكر سريع الامتصاص (نصف كوب عصير أو 3 ملاعق سكر في ماء)، وأعد القياس بعد 15 دقيقة. تواصل مع الطوارئ أو الطبيب فورًا إذا استمرت الأعراض.",
        }
    if val < 70:
        return {
            "level": "critical_low",
            "is_critical": True,
            "badge": "هبوط حاد",
            "title": "تنبيه طبي: هبوط في سكر الدم",
            "guidance": "القراءة أقل من 70 mg/dL. يُنصح باتباع قاعدة 15-15 (تناول 15 جم سكر سريع الامتصاص وإعادة القياس بعد 15 دقيقة)، والتواصل مع الطبيب إذا تكرر الهبوط.",
        }
    if val >= 300:
        return {
            "level": "critical_high",
            "is_critical": True,
            "badge": "ارتفاع حرج جدًا",
            "title": "تنبيه طارئ: ارتفاع شديد جدًا في سكر الدم",
            "guidance": "القراءة 300 mg/dL أو أكثر. اشرب كمية كافية من الماء، تجنب المجهود البدني العنيف، وافحص الأسيتون إن أمكن. تواصل مع الطبيب أو الطوارئ فورًا خاصة مع وجود غثيان أو دوخة أو ضيق تنفس.",
        }
    if val >= 250:
        return {
            "level": "critical_high",
            "is_critical": True,
            "badge": "ارتفاع حاد",
            "title": "تنبيه طبي: ارتفاع حاد في سكر الدم",
            "guidance": "القراءة 250 mg/dL أو أكثر. يُنصح بشرب الماء، تجنب المجهود العنيف، ومراجعة الطبيب لتعديل الخطة العلاجية، خاصة إذا ظهرت أعراض مثل العطش الشديد أو الغثيان.",
        }
    is_fasting = (reading_type == "صائم")
    normal_max = 99 if is_fasting else 139
    if val <= normal_max:
        return {
            "level": "normal",
            "is_critical": False,
            "badge": "طبيعي",
            "title": "",
            "guidance": "",
        }
    return {
        "level": "elevated",
        "is_critical": False,
        "badge": "مرتفع",
        "title": "",
        "guidance": "",
    }


@app.route("/my-readings", methods=["GET"])
@login_required
def my_readings():

    conn = get_clinic_db()
    rows = conn.execute(
        """
        SELECT id, patient_code, glucose_value, reading_type, notes, recorded_at
        FROM home_readings
        WHERE user_id = ?
        ORDER BY recorded_at DESC, id DESC
        LIMIT 30
        """,
        (session["user_id"],),
    ).fetchall()
    linked = conn.execute(
        "SELECT patient_code FROM home_readings WHERE user_id = ? AND patient_code IS NOT NULL ORDER BY id DESC LIMIT 1",
        (session["user_id"],),
    ).fetchone()
    conn.close()

    enriched = []
    for r in rows:
        item = dict(r)
        item["status"] = classify_home_glucose(item["glucose_value"], item["reading_type"])
        enriched.append(item)

    return render_template(
        "my_readings.html",
        readings=enriched,
        linked_code=linked["patient_code"] if linked else "",
    )


@app.route("/api/home-log", methods=["POST"])
@login_required
def api_home_log():
    data = request.get_json(silent=True) or request.form
    try:
        glucose_value = float(data.get("glucose_value", ""))
        if not math.isfinite(glucose_value) or glucose_value < 20 or glucose_value > 600:
            raise ValueError("Out of range")
    except (TypeError, ValueError):
        return jsonify({"error": "يرجى إدخال قراءة سكر صحيحة (20 - 600 mg/dL)"}), 400

    reading_type = str(data.get("reading_type", "عشوائي")).strip()
    if reading_type not in ("صائم", "فاطر", "عشوائي"):
        reading_type = "عشوائي"

    notes = str(data.get("notes", "")).strip()[:200]
    raw_code = str(data.get("patient_code", "")).strip()

    conn = get_clinic_db()
    patient_code = None
    if raw_code.isdigit():
        patient_code = int(raw_code)
    else:
        prev = conn.execute(
            "SELECT patient_code FROM home_readings WHERE user_id = ? AND patient_code IS NOT NULL ORDER BY id DESC LIMIT 1",
            (session["user_id"],),
        ).fetchone()
        if prev:
            patient_code = prev["patient_code"]

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    conn.execute(
        """
        INSERT INTO home_readings (user_id, patient_code, glucose_value, reading_type, notes, recorded_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (session["user_id"], patient_code, glucose_value, reading_type, notes, now_str),
    )
    conn.commit()

    rows = conn.execute(
        """
        SELECT id, patient_code, glucose_value, reading_type, notes, recorded_at
        FROM home_readings
        WHERE user_id = ?
        ORDER BY recorded_at DESC, id DESC
        LIMIT 30
        """,
        (session["user_id"],),
    ).fetchall()
    conn.close()

    current_status = classify_home_glucose(glucose_value, reading_type)
    enriched_rows = []
    for r in rows:
        item = dict(r)
        item["status"] = classify_home_glucose(item["glucose_value"], item["reading_type"])
        enriched_rows.append(item)

    return jsonify({
        "ok": True,
        "alert": current_status if current_status["is_critical"] else None,
        "status": current_status,
        "readings": enriched_rows,
    })


@app.route("/api/patient/<int:patient_id>/status", methods=["POST"])
@doctor_required
def update_patient_status(patient_id):
    data = request.get_json(silent=True) or {}
    new_status = data.get("status")
    if new_status not in ("Waiting", "In-Consultation", "Done"):
        return jsonify({"error": "Invalid status"}), 400

    conn = get_clinic_db()
    conn.execute("UPDATE patients SET status = ? WHERE id = ?", (new_status, patient_id))
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "id": patient_id, "status": new_status})


@app.route("/api/doctor/patient/<int:patient_id>/phone", methods=["POST"])
@doctor_required
def update_patient_phone(patient_id):
    data = request.get_json(silent=True) or {}
    phone = str(data.get("phone", "")).strip()
    if not _PHONE_RE.match(phone):
        return jsonify({"error": "Invalid phone"}), 400

    conn = get_clinic_db()
    row = conn.execute("SELECT patient_code FROM patients WHERE id = ?", (patient_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"error": "Not found"}), 404

    if row["patient_code"] is not None:
        conn.execute("UPDATE patients SET phone = ? WHERE patient_code = ?", (phone, row["patient_code"]))
    else:
        conn.execute("UPDATE patients SET phone = ? WHERE id = ?", (phone, patient_id))
    conn.commit()
    conn.close()
    return jsonify({"status": "ok", "phone": phone})


# ================= ADMIN PANEL =================
@app.route(ADMIN_PREFIX, methods=["GET", "POST"])
def admin():
    error = None
    if request.method == "POST":
        ok_rl, retry_after = _check_rate_limit("admin_login", 8, 300)
        if not ok_rl:
            return _rate_limited_response(retry_after)
        username = request.form.get("username", "").strip()[:60]
        password = request.form.get("password", "")
        conn = get_db()
        adm = conn.execute("SELECT * FROM admins WHERE username = ?", (username,)).fetchone()
        ok = bool(adm and verify_and_upgrade_password(conn, "admins", adm["id"], adm["password_hash"], password))
        conn.close()
        if ok:
            _rotate_session({
                "admin_id": adm["id"],
                "admin_user": adm["username"],
                "admin_role": adm["role"],
            })
            _audit_event("LOGIN_SUCCESS", f"role=admin user={username}")
            return redirect(url_for("admin"))
        _audit_event("LOGIN_FAILED", f"role=admin user={username}")
        error = "بيانات الدخول غير صحيحة."

    if "admin_id" not in session:
        return render_template("admin.html", authenticated=False, error=error)

    c_main = get_db()
    users = c_main.execute("""
        SELECT u.id, u.username, u.created_at, COUNT(a.id) AS assess_count
        FROM users u
        LEFT JOIN assessments a ON a.user_id = u.id
        GROUP BY u.id
        ORDER BY u.id DESC
    """).fetchall()
    assessments = c_main.execute("""
        SELECT a.*, u.username
        FROM assessments a
        LEFT JOIN users u ON u.id = a.user_id
        ORDER BY a.id DESC LIMIT 100
    """).fetchall()
    admins_list = c_main.execute("SELECT id, username, role, created_at FROM admins ORDER BY id ASC").fetchall()

    today_str = datetime.now().strftime("%Y-%m-%d")
    week_ago_str = (datetime.now() - timedelta(days=6)).strftime("%Y-%m-%d")
    human_where = "COALESCE(browser, '') != 'أخرى' AND COALESCE(os_name, '') != 'أخرى'"
    v_totals = c_main.execute(
        f"SELECT COUNT(*) AS total_visits, COUNT(DISTINCT COALESCE(NULLIF(ip_address, ''), visitor_hash)) AS unique_visitors FROM page_visits WHERE {human_where}"
    ).fetchone()
    v_today = c_main.execute(
        f"SELECT COUNT(*) AS today_visits, COUNT(DISTINCT COALESCE(NULLIF(ip_address, ''), visitor_hash)) AS today_unique FROM page_visits WHERE visit_date = ? AND {human_where}",
        (today_str,),
    ).fetchone()
    daily_rows = c_main.execute(
        f"""
        SELECT visit_date, COUNT(*) AS visits, COUNT(DISTINCT COALESCE(NULLIF(ip_address, ''), visitor_hash)) AS uniques
        FROM page_visits
        WHERE visit_date >= ? AND {human_where}
        GROUP BY visit_date
        ORDER BY visit_date ASC
        """,
        (week_ago_str,),
    ).fetchall()
    daily_map = {r["visit_date"]: r for r in daily_rows}
    daily_visits = []
    max_daily = 1
    for offset in range(6, -1, -1):
        d = (datetime.now() - timedelta(days=offset)).strftime("%Y-%m-%d")
        row = daily_map.get(d)
        cnt = row["visits"] if row else 0
        uniq = row["uniques"] if row else 0
        if cnt > max_daily:
            max_daily = cnt
        daily_visits.append({"date": d[5:], "full_date": d, "visits": cnt, "uniques": uniq})

    top_pages = c_main.execute(
        f"""
        SELECT path, COUNT(*) AS visits, COUNT(DISTINCT COALESCE(NULLIF(ip_address, ''), visitor_hash)) AS uniques
        FROM page_visits
        WHERE {human_where}
        GROUP BY path
        ORDER BY visits DESC
        LIMIT 10
        """
    ).fetchall()
    device_stats = c_main.execute(
        f"""
        SELECT device_type, COUNT(*) AS visits
        FROM page_visits
        WHERE {human_where}
        GROUP BY device_type
        ORDER BY visits DESC
        """
    ).fetchall()
    grouped_visitors = c_main.execute(
        f"""
        SELECT
            COALESCE(NULLIF(pv.ip_address, ''), pv.visitor_hash) AS visitor_key,
            MAX(pv.ip_address) AS ip_address,
            MAX(pv.visitor_hash) AS visitor_hash,
            MAX(pv.visited_at) AS last_seen,
            MIN(pv.visited_at) AS first_seen,
            COUNT(*) AS page_views,
            GROUP_CONCAT(DISTINCT pv.path) AS pages_list,
            MAX(pv.device_type) AS device_type,
            MAX(pv.os_name) AS os_name,
            MAX(pv.browser) AS browser,
            MAX(pv.language) AS language,
            MAX(u.username) AS username,
            MAX(CASE WHEN pv.referrer LIKE '%m7health.twa%' THEN 1 ELSE 0 END) AS is_app
        FROM page_visits pv
        LEFT JOIN users u ON u.id = pv.user_id
        WHERE {human_where}
        GROUP BY visitor_key
        ORDER BY last_seen DESC
        LIMIT 50
        """
    ).fetchall()
    recent_visits = c_main.execute(
        f"""
        SELECT pv.visited_at, pv.path, pv.device_type, pv.visitor_hash, pv.referrer,
               pv.ip_address, pv.os_name, pv.browser, pv.language, u.username
        FROM page_visits pv
        LEFT JOIN users u ON u.id = pv.user_id
        WHERE {human_where}
        ORDER BY pv.id DESC
        LIMIT 50
        """
    ).fetchall()
    c_main.close()

    c_clinic = get_clinic_db()
    patients = c_clinic.execute("SELECT * FROM patients ORDER BY id DESC LIMIT 150").fetchall()
    readings = c_clinic.execute("SELECT * FROM home_readings ORDER BY id DESC LIMIT 150").fetchall()
    c_clinic.close()

    stats = {
        "users": len(users),
        "assessments": len(assessments),
        "patients": len(patients),
        "readings": len(readings),
        "total_visits": v_totals["total_visits"] or 0,
        "unique_visitors": v_totals["unique_visitors"] or 0,
        "today_visits": v_today["today_visits"] or 0,
        "today_unique": v_today["today_unique"] or 0,
        "week_visits": sum(d["visits"] for d in daily_visits),
        "max_daily": max_daily,
    }

    return render_template(
        "admin.html",
        authenticated=True,
        stats=stats,
        users=users,
        assessments=assessments,
        patients=patients,
        readings=readings,
        admins_list=admins_list,
        daily_visits=daily_visits,
        top_pages=top_pages,
        device_stats=device_stats,
        grouped_visitors=grouped_visitors,
        recent_visits=recent_visits,
        device_ignored=_has_valid_owner_ignore_cookie(),
        maintenance_active=_is_maintenance_active(),
        active_tab=request.args.get("tab", "visits"),
        msg=request.args.get("msg"),
        err=request.args.get("err"),
    )


@app.route("/m7-access/<token>", methods=["GET"])
def maintenance_unlock(token):
    ok_rl, retry_after = _check_rate_limit("maint_unlock", 10, 300)
    if not ok_rl:
        return _rate_limited_response(retry_after)
    expected = os.environ.get("MAINTENANCE_BYPASS_TOKEN", "").strip() or MAINTENANCE_BYPASS_TOKEN
    if not expected or not hmac.compare_digest(str(token), str(expected)):
        _audit_event("MAINT_UNLOCK_FAILED")
        abort(404)
    _audit_event("MAINT_UNLOCK_SUCCESS")
    resp = make_response(redirect(url_for("index")))
    resp.set_cookie(
        "m7_maint_bypass",
        _make_maint_bypass_cookie(),
        max_age=86400 * 7,
        httponly=True,
        samesite="Lax",
        secure=request.is_secure or bool(os.environ.get("PYTHONANYWHERE_DOMAIN") or os.environ.get("FORCE_HTTPS") == "1"),
    )
    return resp


@app.route(f"{ADMIN_PREFIX}/toggle_maintenance", methods=["POST"])
@admin_required
def admin_toggle_maintenance():
    env_forced = os.environ.get("MAINTENANCE_MODE", "").strip() == "1"
    if env_forced:
        return redirect(url_for("admin", tab="visits", err="وضع الصيانة مفعّل عبر متغير البيئة MAINTENANCE_MODE في السيرفر."))
    conn = get_db()
    row = conn.execute("SELECT value FROM site_settings WHERE key = 'maintenance_mode'").fetchone()
    new_val = "0" if (row and row["value"] == "1") else "1"
    conn.execute(
        "INSERT OR REPLACE INTO site_settings (key, value) VALUES ('maintenance_mode', ?)",
        (new_val,),
    )
    conn.commit()
    conn.close()
    _audit_event("MAINTENANCE_TOGGLE", f"active={new_val}")
    msg = "تم تفعيل وضع الصيانة (503) للزوار." if new_val == "1" else "تم إيقاف وضع الصيانة وعودة الموقع للعمل."
    return redirect(url_for("admin", tab="visits", msg=msg))


@app.route(f"{ADMIN_PREFIX}/toggle_ignore_device", methods=["POST"])
@admin_required
def admin_toggle_ignore_device():
    currently_ignored = _has_valid_owner_ignore_cookie()
    if currently_ignored:
        resp = make_response(redirect(url_for("admin", tab="visits", msg="تم إلغاء استثناء هذا الجهاز.")))
        resp.delete_cookie("m7_owner_ignore", samesite="Lax")
        return resp

    ip = _client_ip()
    if ip and ip != "unknown":
        conn = get_db()
        conn.execute("DELETE FROM page_visits WHERE ip_address = ?", (ip,))
        conn.commit()
        conn.close()

    resp = make_response(redirect(url_for("admin", tab="visits", msg="تم استثناء هذا الجهاز وحذف زياراته السابقة.")))
    resp.set_cookie(
        "m7_owner_ignore",
        _make_owner_ignore_cookie(),
        max_age=31536000,
        httponly=True,
        samesite="Lax",
        secure=request.is_secure,
    )
    return resp


@app.route(f"{ADMIN_PREFIX}/clear_visits", methods=["POST"])
@admin_required
def admin_clear_visits():
    conn = get_db()
    conn.execute("DELETE FROM page_visits")
    conn.commit()
    conn.close()
    return redirect(url_for("admin", tab="visits", msg="تم تصفير سجل الزيارات."))


@app.route(f"{ADMIN_PREFIX}/ignore_ip", methods=["POST"])
@admin_required
def admin_ignore_ip():
    ip = request.form.get("ip_address", "").strip()[:45]
    if ip:
        conn = get_db()
        conn.execute(
            "INSERT OR IGNORE INTO ignored_ips (ip_address, created_at) VALUES (?, ?)",
            (ip, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )
        conn.execute("DELETE FROM page_visits WHERE ip_address = ?", (ip,))
        conn.commit()
        conn.close()
    return redirect(url_for("admin", tab="visits", msg=f"تم تجاهل وحذف زيارات {ip}."))


@app.route(f"{ADMIN_PREFIX}/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin"))


@app.route(f"{ADMIN_PREFIX}/add_admin", methods=["POST"])
def admin_add():
    if session.get("admin_role") != "super":
        return redirect(url_for("admin", tab="admins", err="هذه الصلاحية للمشرف الرئيسي فقط."))

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if not username or len(password) < 4:
        return redirect(url_for("admin", tab="admins", err="أدخل اسم مستخدم وكلمة مرور (4 أحرف على الأقل)."))

    conn = get_db()
    exists = conn.execute("SELECT id FROM admins WHERE username = ?", (username,)).fetchone()
    if exists:
        conn.close()
        return redirect(url_for("admin", tab="admins", err="اسم المشرف مستخدم بالفعل."))

    conn.execute(
        "INSERT INTO admins (username, password_hash, role, created_at) VALUES (?, ?, 'admin', ?)",
        (username, generate_password_hash(password), datetime.now().strftime("%Y-%m-%d %H:%M")),
    )
    conn.commit()
    conn.close()
    return redirect(url_for("admin", tab="admins", msg="تمت إضافة المشرف بنجاح."))


@app.route(f"{ADMIN_PREFIX}/delete_admin/<int:admin_id>", methods=["POST"])
def admin_delete_admin(admin_id):
    if session.get("admin_role") != "super":
        return redirect(url_for("admin", tab="admins", err="هذه الصلاحية للمشرف الرئيسي فقط."))

    conn = get_db()
    target = conn.execute("SELECT role FROM admins WHERE id = ?", (admin_id,)).fetchone()
    if target and target["role"] != "super":
        conn.execute("DELETE FROM admins WHERE id = ?", (admin_id,))
        conn.commit()
    conn.close()
    return redirect(url_for("admin", tab="admins", msg="تم حذف المشرف."))


@app.route(f"{ADMIN_PREFIX}/delete_user/<int:user_id>", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    conn = get_db()
    conn.execute("DELETE FROM assessments WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("admin", tab="users"))


@app.route(f"{ADMIN_PREFIX}/delete_patient/<int:patient_id>", methods=["POST"])
@admin_required
def admin_delete_patient(patient_id):
    conn = get_clinic_db()
    conn.execute("DELETE FROM patients WHERE id = ?", (patient_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("admin", tab="patients"))


@app.route(f"{ADMIN_PREFIX}/export/<target>")
@admin_required
def admin_export(target):

    buf = io.StringIO()
    writer = csv.writer(buf)

    if target == "users":
        conn = get_db()
        rows = conn.execute("SELECT id, username, created_at FROM users ORDER BY id DESC").fetchall()
        conn.close()
        writer.writerow(["ID", "Username", "Created At"])
        for r in rows:
            writer.writerow([r["id"], r["username"], r["created_at"]])
    elif target == "patients":
        conn = get_clinic_db()
        rows = conn.execute("SELECT id, patient_code, name, phone, age, glucose, blood_pressure, bmi, risk_score, priority, status, created_at FROM patients ORDER BY id DESC").fetchall()
        conn.close()
        writer.writerow(["ID", "Patient Code", "Name", "Phone", "Age", "Glucose", "BP", "BMI", "Risk Score", "Priority", "Status", "Created At"])
        for r in rows:
            writer.writerow(list(r))
    elif target == "readings":
        conn = get_clinic_db()
        rows = conn.execute("SELECT id, user_id, patient_code, glucose_value, reading_type, notes, recorded_at FROM home_readings ORDER BY id DESC").fetchall()
        conn.close()
        writer.writerow(["ID", "User ID", "Patient Code", "Glucose", "Type", "Notes", "Recorded At"])
        for r in rows:
            writer.writerow(list(r))
    else:
        return "Invalid export target", 400

    output = "\ufeff" + buf.getvalue()
    return Response(
        output,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=m7_{target}.csv"},
    )


@app.route("/manifest.json")
def manifest():
    return send_from_directory(app.static_folder, "manifest.json", mimetype="application/manifest+json")


@app.route("/favicon.ico")
def favicon():
    return send_from_directory(os.path.join(app.static_folder, "icons"), "icon-192.png", mimetype="image/png")


@app.route("/sw.js")
def service_worker():
    resp = send_from_directory(app.static_folder, "sw.js", mimetype="application/javascript")
    resp.headers["Service-Worker-Allowed"] = "/"
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.route("/.well-known/assetlinks.json")
def assetlinks():
    path = os.path.join(app.static_folder, "assetlinks.json")
    if not os.path.exists(path):
        abort(404)
    return send_from_directory(app.static_folder, "assetlinks.json", mimetype="application/json")


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
