import os
import json
import pickle
import sqlite3
import warnings
from datetime import datetime
import pandas as pd
from flask import Flask, render_template, request, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash

warnings.filterwarnings("ignore")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "diabetes_model.pkl")
INFO_PATH = os.path.join(BASE_DIR, "model_info.json")
DB_PATH = os.path.join(BASE_DIR, "diabetes_app.db")

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "m7-diabetes-secret-key")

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
    conn.commit()
    conn.close()


init_db()


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    form_values = {}
    error = None

    if request.method == "POST":
        try:
            values = []
            for feat in FEATURE_ORDER:
                val = float(request.form[feat])
                values.append(val)
                form_values[feat] = val
        except (KeyError, ValueError):
            error = "Please fill in all fields with valid numbers."

        if not error:
            arr = pd.DataFrame([values], columns=FEATURE_ORDER)
            proba = model.predict_proba(arr)[0][1] * 100

            if proba < 40:
                risk_level = "Low Risk"
                risk_color = "#10B981"
                risk_badge_bg = "#ECFDF5"
                risk_badge_color = "#065F46"
                summary = "Based on the provided metrics, this patient has a low probability of diabetes. Maintain healthy lifestyle habits."
            elif proba < 70:
                risk_level = "Moderate Risk"
                risk_color = "#F59E0B"
                risk_badge_bg = "#FFFBEB"
                risk_badge_color = "#92400E"
                summary = "Based on the provided metrics, this patient has a moderate probability of diabetes. Consider lifestyle changes and regular monitoring."
            else:
                risk_level = "High Risk"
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
        feature_order=FEATURE_ORDER,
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
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("index"))
        error = "Invalid username or password."

    return render_template("login.html", error=error, success=success)


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not username or not password:
            error = "Username and password are required."
        elif len(password) < 4:
            error = "Password must be at least 4 characters."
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
def delete_assessment(assessment_id):
    if "user_id" in session:
        conn = get_db()
        conn.execute(
            "DELETE FROM assessments WHERE id = ? AND user_id = ?",
            (assessment_id, session["user_id"]),
        )
        conn.commit()
        conn.close()
    return redirect(url_for("index", tab="history"))


if __name__ == "__main__":
    app.run(debug=True)
