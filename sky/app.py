from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from flask_bcrypt import Bcrypt
from flask_sqlalchemy import SQLAlchemy
import jwt
import datetime
import secrets
import re

app = Flask(__name__)
CORS(app)

app.config["SECRET_KEY"] = "certifyme_secret_key"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///certifyme.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
@app.route("/")
def home():
    return send_from_directory(".", "admin.html")


@app.route("/admin.html")
def admin_page():
    return send_from_directory(".", "admin.html")

@app.route("/admin.css")
def admin_css():
    response = send_from_directory(".", "admin.css")
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response

@app.route("/admin.js")
def admin_js():
    response = send_from_directory(".", "admin.js")
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


class Admin(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)


class ResetToken(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), nullable=False)
    token = db.Column(db.String(200), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)


class Opportunity(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    admin_id = db.Column(db.Integer, db.ForeignKey("admin.id"), nullable=False)
    name = db.Column(db.String(150), nullable=False)
    duration = db.Column(db.String(100), nullable=False)
    start_date = db.Column(db.String(50), nullable=False)
    description = db.Column(db.Text, nullable=False)
    skills = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(100), nullable=False)
    future_opportunities = db.Column(db.Text, nullable=False)
    max_applicants = db.Column(db.Integer, nullable=True)


def is_valid_email(email):
    return re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", email)


def create_token(admin_id):
    payload = {
        "admin_id": admin_id,
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=12)
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")


def get_logged_admin():
    auth_header = request.headers.get("Authorization")

    if not auth_header:
        return None

    try:
        token = auth_header.split(" ")[1]
        data = jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])
        return data["admin_id"]
    except Exception:
        return None


@app.route("/api/signup", methods=["POST"])
def signup():
    data = request.json

    full_name = data.get("fullName")
    email = data.get("email")
    password = data.get("password")
    confirm_password = data.get("confirmPassword")

    if not full_name or not email or not password or not confirm_password:
        return jsonify({"message": "All fields are required"}), 400

    if not is_valid_email(email):
        return jsonify({"message": "Invalid email format"}), 400

    if len(password) < 8:
        return jsonify({"message": "Password must be at least 8 characters"}), 400

    if password != confirm_password:
        return jsonify({"message": "Password and confirm password do not match"}), 400

    existing_admin = Admin.query.filter_by(email=email).first()
    if existing_admin:
        return jsonify({"message": "Account already exists"}), 400

    hashed_password = bcrypt.generate_password_hash(password).decode("utf-8")

    admin = Admin(
        full_name=full_name,
        email=email,
        password=hashed_password
    )

    db.session.add(admin)
    db.session.commit()

    return jsonify({"message": "Signup successful"}), 201


@app.route("/api/login", methods=["POST"])
def login():
    data = request.json

    email = data.get("email")
    password = data.get("password")

    if not email or not password:
        return jsonify({"message": "Email and password are required"}), 400

    admin = Admin.query.filter_by(email=email).first()

    if not admin or not bcrypt.check_password_hash(admin.password, password):
        return jsonify({"message": "Invalid email or password"}), 401

    token = create_token(admin.id)

    return jsonify({
        "message": "Login successful",
        "token": token,
        "admin": {
            "id": admin.id,
            "fullName": admin.full_name,
            "email": admin.email
        }
    }), 200


@app.route("/api/forgot-password", methods=["POST"])
def forgot_password():
    data = request.json
    email = data.get("email")

    admin = Admin.query.filter_by(email=email).first()

    if admin:
        reset_token = secrets.token_urlsafe(32)
        expires_at = datetime.datetime.utcnow() + datetime.timedelta(hours=1)

        token_data = ResetToken(
            email=email,
            token=reset_token,
            expires_at=expires_at
        )

        db.session.add(token_data)
        db.session.commit()

        print("Password reset link:")
        print(f"http://localhost:5500/reset-password/{reset_token}")

    return jsonify({
        "message": "If the email is registered, a reset link has been generated."
    }), 200


@app.route("/api/opportunities", methods=["GET"])
def get_opportunities():
    admin_id = get_logged_admin()

    if not admin_id:
        return jsonify({"message": "Unauthorized"}), 401

    opportunities = Opportunity.query.filter_by(admin_id=admin_id).all()

    result = []

    for opp in opportunities:
        result.append({
            "id": opp.id,
            "name": opp.name,
            "duration": opp.duration,
            "startDate": opp.start_date,
            "description": opp.description,
            "skills": opp.skills,
            "category": opp.category,
            "futureOpportunities": opp.future_opportunities,
            "maxApplicants": opp.max_applicants
        })

    return jsonify(result), 200


@app.route("/api/opportunities", methods=["POST"])
def add_opportunity():
    admin_id = get_logged_admin()

    if not admin_id:
        return jsonify({"message": "Unauthorized"}), 401

    data = request.json

    required_fields = [
        "name",
        "duration",
        "startDate",
        "description",
        "skills",
        "category",
        "futureOpportunities"
    ]

    for field in required_fields:
        if not data.get(field):
            return jsonify({"message": f"{field} is required"}), 400

    opportunity = Opportunity(
        admin_id=admin_id,
        name=data.get("name"),
        duration=data.get("duration"),
        start_date=data.get("startDate"),
        description=data.get("description"),
        skills=data.get("skills"),
        category=data.get("category"),
        future_opportunities=data.get("futureOpportunities"),
        max_applicants=data.get("maxApplicants")
    )

    db.session.add(opportunity)
    db.session.commit()

    return jsonify({"message": "Opportunity created successfully"}), 201


@app.route("/api/opportunities/<int:id>", methods=["GET"])
def get_opportunity_details(id):
    admin_id = get_logged_admin()

    if not admin_id:
        return jsonify({"message": "Unauthorized"}), 401

    opp = Opportunity.query.filter_by(id=id, admin_id=admin_id).first()

    if not opp:
        return jsonify({"message": "Opportunity not found"}), 404

    return jsonify({
        "id": opp.id,
        "name": opp.name,
        "duration": opp.duration,
        "startDate": opp.start_date,
        "description": opp.description,
        "skills": opp.skills,
        "category": opp.category,
        "futureOpportunities": opp.future_opportunities,
        "maxApplicants": opp.max_applicants
    }), 200


@app.route("/api/opportunities/<int:id>", methods=["PUT"])
def update_opportunity(id):
    admin_id = get_logged_admin()

    if not admin_id:
        return jsonify({"message": "Unauthorized"}), 401

    opp = Opportunity.query.filter_by(id=id, admin_id=admin_id).first()

    if not opp:
        return jsonify({"message": "Opportunity not found"}), 404

    data = request.json

    opp.name = data.get("name", opp.name)
    opp.duration = data.get("duration", opp.duration)
    opp.start_date = data.get("startDate", opp.start_date)
    opp.description = data.get("description", opp.description)
    opp.skills = data.get("skills", opp.skills)
    opp.category = data.get("category", opp.category)
    opp.future_opportunities = data.get("futureOpportunities", opp.future_opportunities)
    opp.max_applicants = data.get("maxApplicants", opp.max_applicants)

    db.session.commit()

    return jsonify({"message": "Opportunity updated successfully"}), 200


@app.route("/api/opportunities/<int:id>", methods=["DELETE"])
def delete_opportunity(id):
    admin_id = get_logged_admin()

    if not admin_id:
        return jsonify({"message": "Unauthorized"}), 401

    opp = Opportunity.query.filter_by(id=id, admin_id=admin_id).first()

    if not opp:
        return jsonify({"message": "Opportunity not found"}), 404

    db.session.delete(opp)
    db.session.commit()

    return jsonify({"message": "Opportunity deleted successfully"}), 200


with app.app_context():
    db.create_all()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)