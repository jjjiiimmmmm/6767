import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

import bcrypt
from dotenv import load_dotenv
from flask import Flask, g, jsonify, request, send_from_directory

load_dotenv()

ROOT = Path(__file__).resolve().parent
INSTANCE = ROOT / "instance"
INSTANCE.mkdir(exist_ok=True)
DATABASE = Path(os.environ.get("DATABASE_PATH", INSTANCE / "pomodoro.sqlite3"))
DATABASE.parent.mkdir(parents=True, exist_ok=True)
APP_ENV = os.environ.get("APP_ENV", "development")
SESSION_TTL = 60 * 60 * 24 * 14
SECRET_KEY = os.environ.get("SECRET_KEY")
TURNSTILE_SITE_KEY = os.environ.get("TURNSTILE_SITE_KEY", "")
TURNSTILE_SECRET_KEY = os.environ.get("TURNSTILE_SECRET_KEY", "")
if APP_ENV == "production" and (not SECRET_KEY or not os.environ.get("PUBLIC_ORIGIN") or not TURNSTILE_SITE_KEY or not TURNSTILE_SECRET_KEY):
    raise RuntimeError("SECRET_KEY, PUBLIC_ORIGIN, and both Turnstile keys are required in production.")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=APP_ENV == "production",
    SESSION_COOKIE_SAMESITE="Strict",
    MAX_CONTENT_LENGTH=1_100_000,
)

DEFAULT_CONFIG = {
    "focus": 25,
    "short": 5,
    "long": 15,
    "sound": True,
    "theme": "system",
    "accent": "#d76658",
    "background": "#f7f5f2",
    "font": "system",
    "layoutOrder": ["timer", "tasks"],
    "showHistory": True,
    "version": "v1.2.0",
    "announcement": "",
    "changelog": "",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash BLOB NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('user', 'admin', 'superadmin')),
  status TEXT NOT NULL CHECK (status IN ('active', 'pending', 'rejected')),
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_superadmin
  ON users(role) WHERE role = 'superadmin';
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS user_state (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  state_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS system_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  config_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_attempts (
  bucket TEXT NOT NULL,
  attempted_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS auth_attempts_window ON auth_attempts(bucket, attempted_at);
"""


def connect_db():
    connection = sqlite3.connect(DATABASE, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database():
    with connect_db() as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript(SCHEMA)
        db.execute(
            "INSERT OR IGNORE INTO system_config (id, config_json, updated_at) VALUES (1, ?, ?)",
            (json.dumps(DEFAULT_CONFIG), utc_now()),
        )
        db.execute("DELETE FROM sessions WHERE expires_at <= ?", (int(time.time()),))


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def json_error(message, status):
    return jsonify({"error": message}), status


def request_origin_is_same_site():
    origin = request.headers.get("Origin")
    if not origin:
        return False
    configured_origin = os.environ.get("PUBLIC_ORIGIN", "").rstrip("/")
    expected = urlsplit(configured_origin or request.host_url)
    actual = urlsplit(origin)
    return actual.scheme == expected.scheme and actual.netloc == expected.netloc


@app.before_request
def protect_mutations():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        if not request_origin_is_same_site():
            return json_error("不允許跨來源請求。", 403)
        if request.headers.get("Sec-Fetch-Site") == "cross-site":
            return json_error("不允許跨來源請求。", 403)


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    if APP_ENV == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def get_config():
    row = g.db.execute("SELECT config_json FROM system_config WHERE id = 1").fetchone()
    try:
        config = json.loads(row["config_json"])
    except (TypeError, json.JSONDecodeError):
        config = {}
    return {**DEFAULT_CONFIG, **config}


@app.before_request
def open_database():
    g.db = connect_db()


@app.teardown_request
def close_database(_error=None):
    db = g.pop("db", None)
    if db is not None:
        if _error is None:
            db.commit()
        else:
            db.rollback()
        db.close()


def auth_user():
    token = request.cookies.get("pomodoro_session", "")
    if not token or len(token) > 128:
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    row = g.db.execute(
        "SELECT users.id, users.email, users.role, users.status "
        "FROM sessions JOIN users ON users.id = sessions.user_id "
        "WHERE sessions.token_hash = ? AND sessions.expires_at > ?",
        (token_hash, int(time.time())),
    ).fetchone()
    if row is None or row["status"] != "active":
        return None
    return dict(row)


def login_required(handler):
    @wraps(handler)
    def wrapped(*args, **kwargs):
        g.user = auth_user()
        if not g.user:
            return json_error("請先登入。", 401)
        return handler(*args, **kwargs)
    return wrapped


def role_required(*roles):
    def decorate(handler):
        @wraps(handler)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user["role"] not in roles:
                return json_error("權限不足。", 403)
            return handler(*args, **kwargs)
        return wrapped
    return decorate


def captcha_valid(token):
    secret = TURNSTILE_SECRET_KEY
    if not secret or not isinstance(token, str) or not token or len(token) > 2048:
        return False
    values = {"secret": secret, "response": token}
    remote_ip = request.remote_addr or ""
    if remote_ip:
        values["remoteip"] = remote_ip
    req = Request(
        "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        data=urlencode(values).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urlopen(req, timeout=5) as response:
            result = json.loads(response.read(8192))
        expected_host = request.host.split(":", maxsplit=1)[0]
        return result.get("success") is True and result.get("hostname") == expected_host
    except (URLError, TimeoutError, json.JSONDecodeError, OSError):
        return False


def captcha_required(data):
    if captcha_valid(data.get("captchaToken")):
        return None
    return json_error("機器人驗證未通過，請重新完成驗證。", 400)


def rate_limited(bucket):
    now = int(time.time())
    cutoff = now - 15 * 60
    count = g.db.execute(
        "SELECT COUNT(*) AS amount FROM auth_attempts WHERE bucket = ? AND attempted_at > ?",
        (bucket, cutoff),
    ).fetchone()["amount"]
    if count >= 8:
        return True
    g.db.execute("INSERT INTO auth_attempts (bucket, attempted_at) VALUES (?, ?)", (bucket, now))
    g.db.execute("DELETE FROM auth_attempts WHERE attempted_at <= ?", (cutoff,))
    return False


def rate_bucket(route):
    source = f"{route}:{request.remote_addr or 'unknown'}"
    return hashlib.sha256(source.encode()).hexdigest()


def credentials(data):
    email = data.get("email", "")
    password = data.get("password", "")
    if not isinstance(email, str) or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 254:
        return None, None
    if not isinstance(password, str) or len(password.encode()) < 12 or len(password.encode()) > 72:
        return None, None
    return email.strip().lower(), password


def set_login_cookie(response, user_id):
    raw_token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    expires = int(time.time()) + SESSION_TTL
    g.db.execute("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)", (token_hash, user_id, expires))
    response.set_cookie(
        "pomodoro_session", raw_token, max_age=SESSION_TTL, httponly=True,
        secure=APP_ENV == "production", samesite="Strict", path="/",
    )


def current_user_payload(user):
    return {"id": user["id"], "email": user["email"], "role": user["role"]}


@app.get("/")
def index():
    return send_from_directory(ROOT, "index.html")


@app.get("/api/public-config")
def public_config():
    return jsonify({
        "turnstileSiteKey": TURNSTILE_SITE_KEY,
        "config": get_config(),
    })


@app.get("/api/auth/me")
def auth_me():
    user = auth_user()
    if not user:
        return jsonify({"user": None})
    return jsonify({"user": current_user_payload(user)})


@app.post("/api/auth/register")
def register_user():
    data = request.get_json(silent=True) or {}
    if rate_limited(rate_bucket("register")):
        return json_error("嘗試次數過多，請稍後再試。", 429)
    captcha_error = captcha_required(data)
    if captcha_error:
        return captcha_error
    email, password = credentials(data)
    if not email:
        return json_error("請輸入有效電子郵件與至少 12 字元的密碼。", 400)
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))
    try:
        cursor = g.db.execute(
            "INSERT INTO users (email, password_hash, role, status, created_at) VALUES (?, ?, 'user', 'active', ?)",
            (email, hashed, utc_now()),
        )
    except sqlite3.IntegrityError:
        return json_error("此電子郵件已註冊。", 409)
    response = jsonify({"user": {"id": cursor.lastrowid, "email": email, "role": "user"}})
    set_login_cookie(response, cursor.lastrowid)
    return response, 201


@app.post("/api/auth/admin-application")
def submit_admin_application():
    data = request.get_json(silent=True) or {}
    if rate_limited(rate_bucket("admin-application")):
        return json_error("申請次數過多，請稍後再試。", 429)
    captcha_error = captcha_required(data)
    if captcha_error:
        return captcha_error
    email, password = credentials(data)
    if not email:
        return json_error("請輸入有效電子郵件與至少 12 字元的密碼。", 400)
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))
    try:
        g.db.execute(
            "INSERT INTO users (email, password_hash, role, status, created_at) VALUES (?, ?, 'admin', 'pending', ?)",
            (email, hashed, utc_now()),
        )
    except sqlite3.IntegrityError:
        return json_error("此電子郵件已註冊或已提出申請。", 409)
    return jsonify({"message": "管理員申請已送出，核准前無法登入後台。"}), 202


@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    if rate_limited(rate_bucket("login")):
        return json_error("登入嘗試次數過多，請 15 分鐘後再試。", 429)
    captcha_error = captcha_required(data)
    if captcha_error:
        return captcha_error
    email = data.get("email", "")
    password = data.get("password", "")
    if not isinstance(email, str) or not isinstance(password, str):
        return json_error("電子郵件或密碼錯誤。", 401)
    user = g.db.execute("SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email.strip(),)).fetchone()
    password_ok = user is not None and len(password.encode()) <= 72 and bcrypt.checkpw(password.encode(), user["password_hash"])
    if not password_ok:
        return json_error("電子郵件或密碼錯誤。", 401)
    if user["status"] == "pending":
        return json_error("管理員申請尚待核准，暫時無法登入。", 403)
    if user["status"] != "active":
        return json_error("此帳號目前無法登入。", 403)
    user_id = user["id"]
    g.db.execute("DELETE FROM auth_attempts WHERE bucket = ?", (rate_bucket("login"),))
    response = jsonify({"user": current_user_payload(user)})
    set_login_cookie(response, user_id)
    return response


@app.post("/api/auth/logout")
@login_required
def logout():
    token = request.cookies.get("pomodoro_session", "")
    g.db.execute("DELETE FROM sessions WHERE token_hash = ?", (hashlib.sha256(token.encode()).hexdigest(),))
    response = jsonify({"ok": True})
    response.delete_cookie("pomodoro_session", path="/", samesite="Strict")
    return response


@app.get("/api/state")
@login_required
def get_user_state():
    row = g.db.execute("SELECT state_json, updated_at FROM user_state WHERE user_id = ?", (g.user["id"],)).fetchone()
    if not row:
        return jsonify({"state": None, "updatedAt": None})
    try:
        state = json.loads(row["state_json"])
    except json.JSONDecodeError:
        state = None
    return jsonify({"state": state, "updatedAt": row["updated_at"]})


@app.put("/api/state")
@login_required
def save_user_state():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("state"), dict):
        return json_error("同步資料格式不正確。", 400)
    state_json = json.dumps(data["state"], ensure_ascii=False, separators=(",", ":"))
    if len(state_json.encode()) > 1_000_000:
        return json_error("同步資料超過 1 MB。", 413)
    base_updated_at = data.get("baseUpdatedAt")
    if base_updated_at is not None and not isinstance(base_updated_at, str):
        return json_error("同步版本格式不正確。", 400)
    g.db.execute("BEGIN IMMEDIATE")
    current = g.db.execute(
        "SELECT state_json, updated_at FROM user_state WHERE user_id = ?", (g.user["id"],)
    ).fetchone()
    if current and current["updated_at"] != base_updated_at:
        return jsonify({"error": "雲端資料已在其他裝置更新。", "updatedAt": current["updated_at"]}), 409
    if not current and base_updated_at is not None:
        return jsonify({"error": "雲端資料版本已變更。", "updatedAt": None}), 409
    updated_at = utc_now()
    if current:
        g.db.execute(
            "UPDATE user_state SET state_json = ?, updated_at = ? WHERE user_id = ? AND updated_at = ?",
            (state_json, updated_at, g.user["id"], base_updated_at),
        )
    else:
        g.db.execute(
            "INSERT INTO user_state (user_id, state_json, updated_at) VALUES (?, ?, ?)",
            (g.user["id"], state_json, updated_at),
        )
    return jsonify({"updatedAt": updated_at})


@app.get("/api/admin/applications")
@role_required("superadmin")
def pending_applications():
    rows = g.db.execute(
        "SELECT id, email, created_at FROM users WHERE role = 'admin' AND status = 'pending' ORDER BY created_at"
    ).fetchall()
    return jsonify({"applications": [dict(row) for row in rows]})


@app.post("/api/admin/applications/<int:user_id>/<decision>")
@role_required("superadmin")
def review_application(user_id, decision):
    if decision not in {"approve", "reject"}:
        return json_error("未知的審核動作。", 404)
    status = "active" if decision == "approve" else "rejected"
    cursor = g.db.execute(
        "UPDATE users SET status = ? WHERE id = ? AND role = 'admin' AND status = 'pending'",
        (status, user_id),
    )
    if cursor.rowcount != 1:
        return json_error("申請不存在或已完成審核。", 404)
    return jsonify({"ok": True})


@app.put("/api/admin/config")
@role_required("superadmin", "admin")
def update_system_config():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return json_error("設定格式不正確。", 400)
    config = get_config()
    for key, limit in (("focus", 180), ("short", 60), ("long", 90)):
        if key in data:
            value = data[key]
            if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= limit:
                return json_error(f"{key} 必須是 1 到 {limit} 的整數。", 400)
            config[key] = value
    if "sound" in data:
        if not isinstance(data["sound"], bool):
            return json_error("sound 必須是布林值。", 400)
        config["sound"] = data["sound"]
    for key, maximum in (("announcement", 500), ("changelog", 5000)):
        if key in data:
            if not isinstance(data[key], str) or len(data[key]) > maximum:
                return json_error(f"{key} 格式或長度不正確。", 400)
            config[key] = data[key]
    if "version" in data:
        if not isinstance(data["version"], str) or not re.fullmatch(r"v?\d+\.\d+\.\d+", data["version"]):
            return json_error("版本號格式需為 v1.2.0。", 400)
        config["version"] = data["version"] if data["version"].startswith("v") else f"v{data['version']}"
    for key in ("accent", "background"):
        if key in data:
            if not isinstance(data[key], str) or not re.fullmatch(r"#[0-9a-fA-F]{6}", data[key]):
                return json_error(f"{key} 必須是十六進位色碼。", 400)
            config[key] = data[key]
    if "font" in data:
        if data["font"] not in {"system", "serif", "rounded"}:
            return json_error("不支援此字型選項。", 400)
        config["font"] = data["font"]
    if "layoutOrder" in data:
        order = data["layoutOrder"]
        if not isinstance(order, list) or set(order) != {"timer", "tasks"} or len(order) != 2:
            return json_error("版面順序格式不正確。", 400)
        config["layoutOrder"] = order
    if "showHistory" in data:
        if not isinstance(data["showHistory"], bool):
            return json_error("showHistory 必須是布林值。", 400)
        config["showHistory"] = data["showHistory"]
    g.db.execute(
        "UPDATE system_config SET config_json = ?, updated_at = ? WHERE id = 1",
        (json.dumps(config, ensure_ascii=False), utc_now()),
    )
    return jsonify({"config": config})


@app.cli.command("seed-superadmin")
def seed_superadmin():
    email = os.environ.get("SUPERADMIN_EMAIL", "").strip().lower()
    password = os.environ.get("SUPERADMIN_PASSWORD", "")
    if not email or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise SystemExit("Set a valid SUPERADMIN_EMAIL in .env first.")
    if len(password.encode()) < 16 or len(password.encode()) > 72:
        raise SystemExit("SUPERADMIN_PASSWORD must contain 16 to 72 UTF-8 bytes.")
    with connect_db() as db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM users WHERE role = 'superadmin'").fetchone():
            raise SystemExit("A SuperAdmin already exists; only one is allowed.")
        db.execute(
            "INSERT INTO users (email, password_hash, role, status, created_at) VALUES (?, ?, 'superadmin', 'active', ?)",
            (email, bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)), utc_now()),
        )
    print(f"SuperAdmin created: {email}")


initialize_database()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "8000")), debug=APP_ENV != "production")
