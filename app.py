# backend/app.py
import os
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

load_dotenv()  # loads .env

DB_USER = os.getenv("DB_USER", "root")
DB_PASS = os.getenv("DB_PASS", "")
DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
DB_PORT = os.getenv("DB_PORT", "3306")
DB_NAME = os.getenv("DB_NAME", "supermarket_ar")

DATABASE_URI = f"mysql+pymysql://{DB_USER}:{DB_PASS}@{DB_HOST}:{DB_PORT}/{DB_NAME}"

app = Flask(__name__)
CORS(app)  # Allow requests from Flutter during development
app.config["SQLALCHEMY_DATABASE_URI"] = DATABASE_URI
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

# User model
class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(255), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, server_default=db.func.now())

# Register endpoint
@app.route("/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    # Accept keys like fullName (from Dart) or full_name
    full_name = data.get("fullName") or data.get("full_name") or data.get("name")
    email = data.get("email")
    password = data.get("password")

    # Basic validation
    if not full_name or not email or not password:
        return jsonify({"message": "fullName, email and password are required."}), 400

    # Email duplicate check
    existing = User.query.filter_by(email=email).first()
    if existing:
        return jsonify({"message": "Email already registered."}), 409

    # Hash the password (Werkzeug's generate_password_hash uses PBKDF2)
    pw_hash = generate_password_hash(password)

    # Save
    user = User(full_name=full_name, email=email, password_hash=pw_hash)
    db.session.add(user)
    db.session.commit()

    return jsonify({"message": "User registered successfully."}), 201

if __name__ == "__main__":
    # Create tables if they don't exist (safe in dev)
    with app.app_context():
        db.create_all()
    app.run(host="0.0.0.0", port=5000, debug=os.getenv("FLASK_DEBUG") == "1")
