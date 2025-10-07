# app.py
"""
Robust Flask backend for Render / Railway:
- Detects DATABASE_URL / MYSQL_* env vars and composes SQLAlchemy URI.
- Uses a thread-locked one-time DB initializer invoked from @app.before_request
  (works even on older Flask builds and avoids crashing the process at worker boot).
- Provides /, /register, /login, and a temporary /_env debug endpoint.
- Uses werkzeug password hashing (PBKDF2). Remove /_env in production.
"""
import os
import time
import threading
import logging
from urllib.parse import urlparse

from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash

# Logging
logging.basicConfig(level=logging.INFO)
log = logging.getLogger(__name__)

# Flask app
app = Flask(__name__)
CORS(app)

# Build DATABASE_URI from env vars (Railway/Render friendly)
db_url = os.getenv("DATABASE_URL") or os.getenv("MYSQL_URL") or os.getenv("MYSQL_PUBLIC_URL")

if db_url:
    # Convert mysql:// -> mysql+pymysql:// for SQLAlchemy + PyMySQL
    if db_url.startswith("mysql://"):
        DATABASE_URI = db_url.replace("mysql://", "mysql+pymysql://", 1)
    else:
        DATABASE_URI = db_url
else:
    host = os.getenv("DB_HOST") or os.getenv("MYSQLHOST") or "127.0.0.1"
    port = os.getenv("DB_PORT") or os.getenv("MYSQLPORT") or "3306"
    user = os.getenv("DB_USER") or os.getenv("MYSQLUSER") or ""
    pwd  = os.getenv("DB_PASS") or os.getenv("MYSQLPASSWORD") or ""
    name = os.getenv("DB_NAME") or os.getenv("MYSQLDATABASE") or os.getenv("MYSQL_DATABASE") or ""
    DATABASE_URI = f"mysql+pymysql://{user}:{pwd}@{host}:{port}/{name}"

log.info("Using DATABASE_URI (masked): %s", "(not shown)" if DATABASE_URI else "EMPTY")
app.config["SQLALCHEMY_DATABASE_URI"] = DATABASE_URI
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# Initialize DB
db = SQLAlchemy(app)

# Models
class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(255), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, server_default=db.func.now())

# One-time DB init guard (thread-safe)
_db_init_lock = threading.Lock()
_db_initialized = False

def ensure_db_initialized(max_attempts: int = 3, backoff_seconds: float = 2.0):
    """
    Run db.create_all() at most once. Retry a few times if DB temporarily unreachable.
    Do NOT crash the whole process if DB isn't ready.
    """
    global _db_initialized
    if _db_initialized:
        return

    with _db_init_lock:
        if _db_initialized:
            return

        attempt = 0
        while attempt < max_attempts:
            attempt += 1
            try:
                app.logger.info("Attempting db.create_all() (attempt %d/%d)", attempt, max_attempts)
                db.create_all()
                _db_initialized = True
                app.logger.info("DB tables ensured.")
                return
            except Exception as e:
                app.logger.error("db.create_all() failed (attempt %d): %s", attempt, e)
                if attempt >= max_attempts:
                    app.logger.error("Max attempts reached; continuing without created tables.")
                    return
                time.sleep(backoff_seconds)

# Ensure DB init once on the first incoming request (safe even on older Flask)
@app.before_request
def _maybe_init_db():
    if not _db_initialized:
        ensure_db_initialized()

# Routes
@app.route("/", methods=["GET"])
def index():
    return jsonify({"message": "backend OK"}), 200

@app.route("/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    full_name = data.get("fullName") or data.get("full_name") or data.get("name")
    email = data.get("email")
    password = data.get("password")

    if not full_name or not email or not password:
        return jsonify({"message": "fullName, email and password are required."}), 400

    if "@" not in email or "." not in email:
        return jsonify({"message": "Invalid email format."}), 400

    try:
        existing = User.query.filter_by(email=email).first()
    except Exception as e:
        app.logger.error("DB query error when checking existing user: %s", e)
        return jsonify({"message": "Database error. Try again later."}), 500

    if existing:
        return jsonify({"message": "Email already registered."}), 409

    try:
        pw_hash = generate_password_hash(password)
        user = User(full_name=full_name, email=email, password_hash=pw_hash)
        db.session.add(user)
        db.session.commit()
        return jsonify({"message": "User registered successfully."}), 201
    except Exception as e:
        app.logger.error("Error creating user: %s", e)
        # attempt rollback to keep session clean
        try:
            db.session.rollback()
        except Exception:
            pass
        return jsonify({"message": "Failed to register user."}), 500

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    email = data.get("email")
    password = data.get("password")
    if not email or not password:
        return jsonify({"message": "email and password required"}), 400

    try:
        user = User.query.filter_by(email=email).first()
    except Exception as e:
        app.logger.error("DB query error on login: %s", e)
        return jsonify({"message": "Database error. Try again later."}), 500

    if not user or not check_password_hash(user.password_hash, password):
        return jsonify({"message": "Invalid credentials."}), 401

    return jsonify({"message": "Login successful.", "user": {"id": user.id, "fullName": user.full_name, "email": user.email}}), 200

# Temporary debug endpoint to inspect env vars visible to process (remove in production)
@app.route("/_env", methods=["GET"])
def _env():
    return {
        "DATABASE_URL_present": bool(os.getenv("DATABASE_URL") or os.getenv("MYSQL_URL") or os.getenv("MYSQL_PUBLIC_URL")),
        "DB_HOST": os.getenv("DB_HOST") or os.getenv("MYSQLHOST"),
        "DB_PORT": os.getenv("DB_PORT") or os.getenv("MYSQLPORT"),
        "DB_NAME": os.getenv("DB_NAME") or os.getenv("MYSQLDATABASE") or os.getenv("MYSQL_DATABASE")
    }

if __name__ == "__main__":
    # For local dev; platform (Render/Railway) will use gunicorn in production.
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
