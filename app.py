# app.py
import os
import time
import logging
from urllib.parse import urlparse

from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash

logging.basicConfig(level=logging.INFO)
log = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)

# Build DATABASE_URI from env vars that Railway/Render provide
# Order of precedence:
# 1) DATABASE_URL (you can set manually to plugin's MYSQL_URL)
# 2) MYSQL_URL or MYSQL_PUBLIC_URL (Railway plugin)
# 3) Compose from MYSQLHOST / MYSQLPORT / MYSQLUSER / MYSQLPASSWORD / MYSQLDATABASE
db_url = os.getenv("DATABASE_URL") or os.getenv("MYSQL_URL") or os.getenv("MYSQL_PUBLIC_URL")

if db_url:
    # SQLAlchemy expects scheme mysql+pymysql://...
    if db_url.startswith("mysql://"):
        DATABASE_URI = db_url.replace("mysql://", "mysql+pymysql://", 1)
    elif db_url.startswith("mysql+pymysql://"):
        DATABASE_URI = db_url
    else:
        DATABASE_URI = db_url  # fallback
else:
    host = os.getenv("DB_HOST") or os.getenv("MYSQLHOST") or "127.0.0.1"
    port = os.getenv("DB_PORT") or os.getenv("MYSQLPORT") or "3306"
    user = os.getenv("DB_USER") or os.getenv("MYSQLUSER") or ""
    pwd  = os.getenv("DB_PASS") or os.getenv("MYSQLPASSWORD") or ""
    name = os.getenv("DB_NAME") or os.getenv("MYSQLDATABASE") or os.getenv("MYSQL_DATABASE") or ""
    DATABASE_URI = f"mysql+pymysql://{user}:{pwd}@{host}:{port}/{name}"

log.info("Using DATABASE_URI (masked): %s", ("(not shown)" if DATABASE_URI else "EMPTY"))

app.config["SQLALCHEMY_DATABASE_URI"] = DATABASE_URI
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

# models
class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(255), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, server_default=db.func.now())

# safe create_all on first request
@app.before_first_request
def initialize_database():
    # try to create tables but don't crash the whole process if DB not reachable
    max_attempts = 3
    for attempt in range(1, max_attempts + 1):
        try:
            log.info("Attempting db.create_all() (attempt %d/%d)", attempt, max_attempts)
            db.create_all()
            log.info("DB tables ensured.")
            break
        except Exception as e:
            log.error("DB create_all failed on attempt %d: %s", attempt, e)
            if attempt == max_attempts:
                log.error("Max attempts reached — continuing without created tables. Check DB and redeploy.")
            else:
                time.sleep(2)  # short backoff and try again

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

    existing = User.query.filter_by(email=email).first()
    if existing:
        return jsonify({"message": "Email already registered."}), 409

    pw_hash = generate_password_hash(password)
    user = User(full_name=full_name, email=email, password_hash=pw_hash)
    db.session.add(user)
    db.session.commit()

    return jsonify({"message": "User registered successfully."}), 201

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    email = data.get("email")
    password = data.get("password")
    if not email or not password:
        return jsonify({"message": "email and password required"}), 400

    user = User.query.filter_by(email=email).first()
    if not user or not check_password_hash(user.password_hash, password):
        return jsonify({"message": "Invalid credentials."}), 401

    return jsonify({"message": "Login successful.", "user": {"id": user.id, "fullName": user.full_name, "email": user.email}}), 200

# Optional debug endpoint (safe to remove later)
@app.route("/_env", methods=["GET"])
def _env():
    return {
        "DATABASE_URI_present": bool(os.getenv("DATABASE_URL") or os.getenv("MYSQL_URL") or os.getenv("MYSQLPUBLICURL") or os.getenv("MYSQL_PUBLIC_URL")),
        "DB_HOST": os.getenv("DB_HOST") or os.getenv("MYSQLHOST"),
        "DB_PORT": os.getenv("DB_PORT") or os.getenv("MYSQLPORT"),
        "DB_NAME": os.getenv("DB_NAME") or os.getenv("MYSQLDATABASE") or os.getenv("MYSQL_DATABASE")
    }

if __name__ == "__main__":
    # Use PORT env if available, else default 5000
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
