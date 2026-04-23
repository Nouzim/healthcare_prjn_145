import datetime
import os
import secrets
import sqlite3

import pyotp
from flask import Flask, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from backend.constants import SELF_REGISTER_ROLES, TOTP_ISSUER_NAME, TOTP_MAX_ATTEMPTS, TOTP_VALID_WINDOW
from backend.database import create_tables, ensure_schema_updates, get_db, create_default_admin, create_default_doctors
from backend.extensions import login_manager
from backend.models import User
from backend.security import (
    csrf_token,
    build_totp_qr_data_uri,
    clear_auth_challenge_session,
    hash_password,
    is_rate_limited,
    is_valid_email,
    log_security_event,
    password_is_strong,
    register_failed_attempt,
    role_required,
    validate_csrf_token,
    verify_password,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "..", "frontend")

app = Flask(
    __name__,
    template_folder=os.path.join(FRONTEND_DIR, "templates"),
    static_folder=os.path.join(FRONTEND_DIR, "static"),
)

# Security and session configuration
app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET_KEY", secrets.token_hex(32))
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("FLASK_SECURE_COOKIES", "0") == "1"

login_manager.init_app(app)
login_manager.login_view = "login"

create_tables()
ensure_schema_updates()
create_default_admin()
create_default_doctors()


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": csrf_token}


@app.before_request
def protect_post_requests():
    if request.method != "POST":
        return None
    if validate_csrf_token():
        return None
    flash("Your session security token is missing or invalid. Please refresh and try again.")
    return redirect(request.referrer or url_for("index"))


@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if app.config["SESSION_COOKIE_SECURE"]:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@login_manager.user_loader
def load_user(user_id):
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    if user:
        return User(user["id"], user["name"], user["email"], user["password"], user["role"])
    return None


def fetch_doctors(search_query=None):
    conn = get_db()
    params = []
    search_clause = ""
    if search_query:
        search_clause = (
            " AND (u.name LIKE ? OR dp.speciality LIKE ? OR dp.location LIKE ? OR dp.bio LIKE ?)"
        )
        like_term = f"%{search_query}%"
        params.extend([like_term, like_term, like_term, like_term])
    doctors_data = conn.execute(
        "SELECT u.id AS user_id, u.name, u.email, dp.speciality, dp.experience_years, dp.location, dp.image_url, dp.bio, dp.availability_notes, dp.accepting_bookings "
        "FROM users u "
        "JOIN doctor_profiles dp ON dp.user_id = u.id "
        "WHERE u.role='doctor' AND COALESCE(dp.accepting_bookings, 1)=1"
        f"{search_clause} ORDER BY u.name",
        params,
    ).fetchall()
    conn.close()
    return doctors_data


def fetch_doctor_by_id(doctor_user_id):
    conn = get_db()
    doctor = conn.execute(
        "SELECT u.id AS user_id, u.name, u.email, dp.speciality, dp.experience_years, dp.location, dp.image_url, dp.bio, dp.availability_notes, dp.accepting_bookings "
        "FROM users u JOIN doctor_profiles dp ON dp.user_id = u.id WHERE u.id=? AND u.role='doctor'",
        (doctor_user_id,),
    ).fetchone()
    conn.close()
    return doctor


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        role = request.form.get("role", "").strip().lower()

        if len(name) < 2:
            flash("Name must be at least 2 characters")
            return redirect(url_for("register"))

        if not is_valid_email(email):
            flash("Please provide a valid email")
            return redirect(url_for("register"))

        if role not in SELF_REGISTER_ROLES:
            flash("Self-registration is available only for patients")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Password and confirm password must match")
            return redirect(url_for("register"))

        if not password_is_strong(password):
            flash("Password must have 8+ chars, one uppercase and one number")
            return redirect(url_for("register"))

        hashed = hash_password(password)
        totp_secret = pyotp.random_base32()

        try:
            conn = get_db()
            cursor = conn.execute(
                "INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)",
                (name, email, hashed, role),
            )
            user_id = cursor.lastrowid
            conn.execute("UPDATE users SET totp_secret=? WHERE id=?", (totp_secret, user_id))
            conn.commit()
            conn.close()
            session["setup_totp_user"] = user_id
            flash("Registration successful. Set up Microsoft Authenticator to continue.")
            return redirect(url_for("setup_totp"))
        except sqlite3.IntegrityError:
            flash("Email already exists")
            return redirect(url_for("register"))

    return render_template("register.html")


@app.route("/setup_totp", methods=["GET", "POST"])
def setup_totp():
    user_id = session.get("setup_totp_user")
    if not user_id:
        flash("No TOTP setup session found. Please register or login again.")
        return redirect(url_for("login"))

    conn = get_db()
    user = conn.execute("SELECT id, email, totp_secret FROM users WHERE id=?", (user_id,)).fetchone()
    if not user:
        conn.close()
        clear_auth_challenge_session()
        flash("User not found")
        return redirect(url_for("register"))

    secret = user["totp_secret"]
    if not secret:
        secret = pyotp.random_base32()
        conn.execute("UPDATE users SET totp_secret=? WHERE id=?", (secret, user_id))
        conn.commit()

    conn.close()

    totp = pyotp.TOTP(secret)
    otpauth_uri = totp.provisioning_uri(name=user["email"], issuer_name=TOTP_ISSUER_NAME)
    qr_data_uri = build_totp_qr_data_uri(otpauth_uri)

    if request.method == "POST":
        code = request.form.get("mfa_code", "").strip()
        if totp.verify(code, valid_window=TOTP_VALID_WINDOW):
            clear_auth_challenge_session()
            flash("Authenticator setup complete. You can now login.")
            return redirect(url_for("login"))

        flash("Invalid authenticator code. Please try again.")

    return render_template(
        "setup_totp.html",
        qr_data_uri=qr_data_uri,
        totp_secret=secret,
        issuer_name=TOTP_ISSUER_NAME,
        account_name=user["email"],
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if is_rate_limited(email):
            flash("Too many attempts. Please wait a minute.")
            log_security_event(f"Rate-limited login for {email}")
            return redirect(url_for("login"))

        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        conn.close()

        if not user or not verify_password(user["password"], password):
            register_failed_attempt(email)
            log_security_event(f"Failed login for {email}")
            flash("Invalid login details")
            return redirect(url_for("login"))

        if user["role"] == "admin":
            user_obj = User(user["id"], user["name"], user["email"], user["password"], user["role"])
            login_user(user_obj)
            clear_auth_challenge_session()
            flash("Login successful")
            return redirect(url_for("dashboard"))

        if user["role"] == "doctor":
            user_obj = User(user["id"], user["name"], user["email"], user["password"], user["role"])
            login_user(user_obj)
            clear_auth_challenge_session()
            flash("Login successful")
            return redirect(url_for("dashboard"))

        if not user["totp_secret"]:
            session["setup_totp_user"] = user["id"]
            flash("Authenticator setup is required for this account.")
            return redirect(url_for("setup_totp"))

        session["pending_totp_user"] = user["id"]
        session["totp_attempts"] = 0
        return redirect(url_for("verify_totp"))

    return render_template("login.html")


@app.route("/verify_totp", methods=["GET", "POST"])
def verify_totp():
    pending_user_id = session.get("pending_totp_user")
    if not pending_user_id:
        flash("Session expired. Please login again.")
        return redirect(url_for("login"))

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (pending_user_id,)).fetchone()
    conn.close()
    if not user or not user["totp_secret"]:
        clear_auth_challenge_session()
        flash("TOTP setup is missing. Please setup again.")
        return redirect(url_for("setup_totp"))

    totp = pyotp.TOTP(user["totp_secret"])

    if request.method == "POST":
        code = request.form.get("mfa_code", "").strip()

        attempts = int(session.get("totp_attempts", 0)) + 1
        session["totp_attempts"] = attempts

        if attempts > TOTP_MAX_ATTEMPTS:
            clear_auth_challenge_session()
            log_security_event(f"TOTP max attempts exceeded for {user['email']}")
            flash("Too many invalid attempts. Please login again.")
            return redirect(url_for("login"))

        if totp.verify(code, valid_window=TOTP_VALID_WINDOW):
            user_obj = User(user["id"], user["name"], user["email"], user["password"], user["role"])
            login_user(user_obj)
            clear_auth_challenge_session()
            flash("Login successful")
            return redirect(url_for("dashboard"))

        flash("Invalid authenticator code")

    return render_template("otp.html")


@app.route("/reset_authenticator")
@login_required
def reset_authenticator():
    session["setup_totp_user"] = current_user.id
    flash("Scan a new QR code to reset your authenticator.")
    return redirect(url_for("setup_totp"))


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", name=current_user.name, role=current_user.role)


@app.route("/doctors")
@login_required
def doctors():
    search_query = request.args.get("q", "").strip()
    return render_template("doctors.html", doctors=fetch_doctors(search_query), search_query=search_query)


@app.route("/book", methods=["GET", "POST"])
@login_required
@role_required("patient", "doctor", "receptionist", "admin")
def book():
    selected_doctor = request.args.get("doctor", "")
    doctors_data = fetch_doctors(request.args.get("q", "").strip())
    doctor_ids = {str(doctor["user_id"]) for doctor in doctors_data}

    if request.method == "POST":
        doctor_id_raw = request.form.get("doctor_id", "").strip()
        date_value = request.form.get("date", "").strip()
        time_value = request.form.get("time", "").strip()

        if not doctor_id_raw.isdigit() or doctor_id_raw not in doctor_ids:
            flash("Please select a valid doctor")
            return redirect(url_for("book"))

        doctor = fetch_doctor_by_id(int(doctor_id_raw))
        if not doctor:
            flash("Please select a valid doctor")
            return redirect(url_for("book"))

        try:
            appointment_date = datetime.datetime.strptime(date_value, "%Y-%m-%d").date()
        except ValueError:
            flash("Please choose a valid appointment date")
            return redirect(url_for("book"))

        if appointment_date < datetime.date.today():
            flash("Appointment date cannot be in the past")
            return redirect(url_for("book"))

        if not time_value:
            flash("Please choose a valid time")
            return redirect(url_for("book"))

        if not doctor["accepting_bookings"]:
            flash("This doctor is not accepting bookings right now")
            return redirect(url_for("book"))

        conn = get_db()
        conn.execute(
            "INSERT INTO appointments (user_id, doctor_user_id, doctor, date, time, status) VALUES (?, ?, ?, ?, ?, ?)",
            (current_user.id, doctor["user_id"], doctor["name"], date_value, time_value, "pending"),
        )
        conn.commit()
        conn.close()

        flash("Appointment booked successfully")
        return redirect(url_for("appointments"))

    return render_template("book.html", doctors=doctors_data, selected_doctor=selected_doctor)


@app.route("/appointments")
@login_required
def appointments():
    conn = get_db()

    if current_user.role == "patient":
        data = conn.execute(
            "SELECT a.*, u.name AS patient_name, u.email AS patient_email, "
            "COALESCE(du.name, a.doctor) AS doctor_label, "
            "dp.speciality AS doctor_speciality, dp.location AS doctor_location "
            "FROM appointments a JOIN users u ON u.id = a.user_id "
            "LEFT JOIN users du ON du.id = a.doctor_user_id "
            "LEFT JOIN doctor_profiles dp ON dp.user_id = a.doctor_user_id "
            "WHERE a.user_id=? ORDER BY a.date, a.time",
            (current_user.id,),
        ).fetchall()
    elif current_user.role == "doctor":
        data = conn.execute(
            "SELECT a.*, u.name AS patient_name, u.email AS patient_email, "
            "COALESCE(du.name, a.doctor) AS doctor_label, "
            "dp.speciality AS doctor_speciality, dp.location AS doctor_location "
            "FROM appointments a JOIN users u ON u.id = a.user_id "
            "LEFT JOIN users du ON du.id = a.doctor_user_id "
            "LEFT JOIN doctor_profiles dp ON dp.user_id = a.doctor_user_id "
            "WHERE a.doctor_user_id=? OR a.doctor=? ORDER BY a.date, a.time",
            (current_user.id, current_user.name),
        ).fetchall()
    elif current_user.role == "admin":
        data = conn.execute(
            "SELECT a.*, u.name AS patient_name, u.email AS patient_email, "
            "COALESCE(du.name, a.doctor) AS doctor_label, "
            "dp.speciality AS doctor_speciality, dp.location AS doctor_location "
            "FROM appointments a JOIN users u ON u.id = a.user_id "
            "LEFT JOIN users du ON du.id = a.doctor_user_id "
            "LEFT JOIN doctor_profiles dp ON dp.user_id = a.doctor_user_id "
            "WHERE a.status IN ('pending', 'done') ORDER BY a.date, a.time",
        ).fetchall()
    else:
        data = conn.execute(
            "SELECT a.*, u.name AS patient_name, u.email AS patient_email, "
            "COALESCE(du.name, a.doctor) AS doctor_label, "
            "dp.speciality AS doctor_speciality, dp.location AS doctor_location "
            "FROM appointments a JOIN users u ON u.id = a.user_id "
            "LEFT JOIN users du ON du.id = a.doctor_user_id "
            "LEFT JOIN doctor_profiles dp ON dp.user_id = a.doctor_user_id ORDER BY a.date, a.time",
        ).fetchall()
    conn.close()
    return render_template("appointments.html", appointments=data)


@app.route("/appointments/<int:appointment_id>/status", methods=["POST"])
@login_required
@role_required("doctor")
def update_appointment_status(appointment_id):
    new_status = request.form.get("status", "").strip().lower()
    if new_status not in {"pending", "done"}:
        flash("Invalid appointment status")
        return redirect(url_for("appointments"))

    conn = get_db()
    appointment = conn.execute(
        "SELECT id FROM appointments WHERE id=? AND (doctor_user_id=? OR doctor=?)",
        (appointment_id, current_user.id, current_user.name),
    ).fetchone()

    if not appointment:
        conn.close()
        flash("Appointment not found")
        return redirect(url_for("appointments"))

    conn.execute("UPDATE appointments SET status=? WHERE id=?", (new_status, appointment_id))
    conn.commit()
    conn.close()
    flash(f"Appointment marked as {new_status}")
    return redirect(url_for("appointments"))


@app.route("/appointments/<int:appointment_id>/cancel", methods=["POST"])
@login_required
@role_required("patient")
def cancel_appointment(appointment_id):
    conn = get_db()
    appointment = conn.execute(
        "SELECT id, date, status FROM appointments WHERE id=? AND user_id=?",
        (appointment_id, current_user.id),
    ).fetchone()

    if not appointment:
        conn.close()
        flash("Appointment not found")
        return redirect(url_for("appointments"))

    if appointment["status"] == "done":
        conn.close()
        flash("Completed appointments cannot be canceled")
        return redirect(url_for("appointments"))

    conn.execute("UPDATE appointments SET status='canceled' WHERE id=?", (appointment_id,))
    conn.commit()
    conn.close()
    flash("Appointment canceled successfully")
    return redirect(url_for("appointments"))


@app.route("/appointments/<int:appointment_id>/delete", methods=["POST"])
@login_required
@role_required("admin")
def delete_appointment(appointment_id):
    conn = get_db()
    appointment = conn.execute("SELECT id FROM appointments WHERE id=?", (appointment_id,)).fetchone()
    if not appointment:
        conn.close()
        flash("Appointment not found")
        return redirect(url_for("appointments"))

    conn.execute("DELETE FROM appointments WHERE id=?", (appointment_id,))
    conn.commit()
    conn.close()
    flash("Appointment deleted successfully")
    return redirect(url_for("appointments"))


@app.route("/admin/doctors/<int:user_id>/edit", methods=["GET", "POST"])
@login_required
@role_required("admin")
def edit_doctor(user_id):
    conn = get_db()
    doctor = conn.execute(
        "SELECT u.id AS user_id, u.name, u.email, u.password, dp.speciality, dp.experience_years, dp.location, dp.image_url, dp.bio, dp.availability_notes, dp.accepting_bookings "
        "FROM users u JOIN doctor_profiles dp ON dp.user_id = u.id WHERE u.id=? AND u.role='doctor'",
        (user_id,),
    ).fetchone()

    if not doctor:
        conn.close()
        flash("Doctor not found")
        return redirect(url_for("admin"))

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        speciality = request.form.get("speciality", "").strip()
        experience_years_raw = request.form.get("experience_years", "").strip()
        location = request.form.get("location", "").strip()
        image_url = request.form.get("image_url", "").strip()
        bio = request.form.get("bio", "").strip()
        availability_notes = request.form.get("availability_notes", "").strip()
        accepting_bookings = 1 if request.form.get("accepting_bookings") == "on" else 0
        password = request.form.get("password", "").strip()
        confirm_password = request.form.get("confirm_password", "").strip()

        if len(name) < 2 or not is_valid_email(email):
            flash("Doctor name and email are required")
            conn.close()
            return redirect(url_for("edit_doctor", user_id=user_id))

        if not speciality or not experience_years_raw.isdigit() or not location or not image_url or not bio:
            flash("All doctor profile fields are required")
            conn.close()
            return redirect(url_for("edit_doctor", user_id=user_id))

        if password and password != confirm_password:
            flash("Password and confirm password must match")
            conn.close()
            return redirect(url_for("edit_doctor", user_id=user_id))

        if password and not password_is_strong(password):
            flash("Password must have 8+ chars, one uppercase and one number")
            conn.close()
            return redirect(url_for("edit_doctor", user_id=user_id))

        try:
            conn.execute("UPDATE users SET name=?, email=? WHERE id=?", (name, email, user_id))
            profile_params = (
                speciality,
                int(experience_years_raw),
                location,
                image_url,
                bio,
                availability_notes,
                accepting_bookings,
                user_id,
            )
            conn.execute(
                "UPDATE doctor_profiles SET speciality=?, experience_years=?, location=?, image_url=?, bio=?, availability_notes=?, accepting_bookings=? WHERE user_id=?",
                profile_params,
            )
            if password:
                conn.execute("UPDATE users SET password=? WHERE id=?", (hash_password(password), user_id))
            conn.commit()
            flash("Doctor profile updated successfully")
        except sqlite3.IntegrityError:
            flash("Doctor email already exists")
        finally:
            conn.close()
        return redirect(url_for("admin"))

    conn.close()
    return redirect(url_for("admin", edit_doctor_id=user_id))


@app.route("/records")
@login_required
def records():
    conn = get_db()
    if current_user.role == "patient":
        data = conn.execute("SELECT * FROM records WHERE user_id=? ORDER BY id DESC", (current_user.id,)).fetchall()
    else:
        data = conn.execute("SELECT * FROM records ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("records.html", records=data)


@app.route("/reports", methods=["GET", "POST"])
@login_required
@role_required("doctor", "admin")
def reports():
    conn = get_db()

    if request.method == "POST":
        user_id_raw = request.form.get("user_id", "").strip()
        diagnosis = request.form.get("diagnosis", "").strip()
        prescription = request.form.get("prescription", "").strip()
        report = request.form.get("report", "").strip()

        if not user_id_raw.isdigit():
            flash("Please choose a valid patient")
            conn.close()
            return redirect(url_for("reports"))

        user_id = int(user_id_raw)
        patient = conn.execute("SELECT id FROM users WHERE id=? AND role='patient'", (user_id,)).fetchone()
        if not patient:
            flash("Selected patient does not exist")
            conn.close()
            return redirect(url_for("reports"))

        if not diagnosis or not prescription or not report:
            flash("All report fields are required")
            conn.close()
            return redirect(url_for("reports"))

        conn.execute(
            "INSERT INTO records (user_id, diagnosis, prescription, report) VALUES (?, ?, ?, ?)",
            (user_id, diagnosis, prescription, report),
        )
        conn.commit()
        flash("Report added successfully")

    data = conn.execute("SELECT * FROM records ORDER BY id DESC").fetchall()
    patients = conn.execute("SELECT id, name, email FROM users WHERE role='patient' ORDER BY name").fetchall()
    conn.close()

    return render_template("reports.html", records=data, patients=patients)


@app.route("/security")
@login_required
@role_required("admin")
def security():
    conn = get_db()
    logs = conn.execute("SELECT * FROM security_logs ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("security.html", logs=logs)


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@login_required
@role_required("admin")
def delete_user(user_id):
    if user_id == current_user.id:
        flash("You cannot delete the currently logged-in admin account")
        return redirect(url_for("admin"))

    conn = get_db()
    user = conn.execute("SELECT id, name, role FROM users WHERE id=?", (user_id,)).fetchone()
    if not user:
        conn.close()
        flash("User not found")
        return redirect(url_for("admin"))

    # Remove user-owned appointments and records first.
    conn.execute("DELETE FROM appointments WHERE user_id=?", (user_id,))
    conn.execute("DELETE FROM records WHERE user_id=?", (user_id,))

    if user["role"] == "doctor":
        conn.execute("DELETE FROM doctor_profiles WHERE user_id=?", (user_id,))
        # Remove appointments assigned to this doctor.
        conn.execute("DELETE FROM appointments WHERE doctor_user_id=? OR doctor=?", (user_id, user["name"]))

    conn.execute("DELETE FROM users WHERE id=?", (user_id,))
    conn.commit()
    conn.close()

    flash("User deleted successfully")
    return redirect(url_for("admin"))


@app.route("/admin", methods=["GET", "POST"])
@login_required
@role_required("admin")
def admin():
    search_query = request.args.get("q", "").strip()
    role_filter = request.args.get("role", "").strip().lower()
    status_filter = request.args.get("status", "").strip().lower()
    edit_doctor_id = request.args.get("edit_doctor_id", "").strip()

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        speciality = request.form.get("speciality", "").strip()
        experience_years_raw = request.form.get("experience_years", "").strip()
        location = request.form.get("location", "").strip()
        image_url = request.form.get("image_url", "").strip()
        bio = request.form.get("bio", "").strip()

        if len(name) < 2:
            flash("Doctor name must be at least 2 characters")
            return redirect(url_for("admin"))

        if not is_valid_email(email):
            flash("Please provide a valid doctor email")
            return redirect(url_for("admin"))

        if password != confirm_password:
            flash("Password and confirm password must match")
            return redirect(url_for("admin"))

        if not password_is_strong(password):
            flash("Password must have 8+ chars, one uppercase and one number")
            return redirect(url_for("admin"))

        if not speciality:
            flash("Doctor speciality is required")
            return redirect(url_for("admin"))

        if not experience_years_raw.isdigit() or int(experience_years_raw) < 0:
            flash("Experience must be a valid number of years")
            return redirect(url_for("admin"))

        if not location:
            flash("Doctor location is required")
            return redirect(url_for("admin"))

        if not image_url:
            flash("Doctor profile image URL is required")
            return redirect(url_for("admin"))

        if not bio:
            flash("Doctor profile summary is required")
            return redirect(url_for("admin"))

        conn = get_db()
        try:
            cursor = conn.execute(
                "INSERT INTO users (name, email, password, role, totp_secret) VALUES (?, ?, ?, ?, ?)",
                (name, email, hash_password(password), "doctor", None),
            )
            doctor_user_id = cursor.lastrowid
            conn.execute(
                "INSERT INTO doctor_profiles (user_id, speciality, experience_years, location, image_url, bio, availability_notes, accepting_bookings) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    doctor_user_id,
                    speciality,
                    int(experience_years_raw),
                    location,
                    image_url,
                    bio,
                    request.form.get("availability_notes", "").strip(),
                    1 if request.form.get("accepting_bookings") == "on" else 0,
                ),
            )
            conn.commit()
            flash("Doctor account created successfully")
        except sqlite3.IntegrityError:
            flash("Doctor email already exists")
        finally:
            conn.close()

        return redirect(url_for("admin"))

    conn = get_db()
    users_query = "SELECT id, name, email, role FROM users WHERE 1=1"
    users_params = []
    if search_query:
        users_query += " AND (name LIKE ? OR email LIKE ?)"
        users_params.extend([f"%{search_query}%", f"%{search_query}%"])
    if role_filter in {"patient", "doctor", "admin"}:
        users_query += " AND role=?"
        users_params.append(role_filter)
    users_query += " ORDER BY id DESC"
    users = conn.execute(users_query, users_params).fetchall()

    appointments_query = (
        "SELECT a.*, u.name AS patient_name, u.email AS patient_email, "
        "COALESCE(du.name, a.doctor) AS doctor_label, dp.speciality AS doctor_speciality, dp.location AS doctor_location "
        "FROM appointments a JOIN users u ON u.id = a.user_id "
        "LEFT JOIN users du ON du.id = a.doctor_user_id "
        "LEFT JOIN doctor_profiles dp ON dp.user_id = a.doctor_user_id "
        "WHERE a.status IN ('pending', 'done')"
    )
    appointments_params = []
    if status_filter in {"pending", "done"}:
        appointments_query += " AND a.status=?"
        appointments_params.append(status_filter)
    if search_query:
        appointments_query += " AND (u.name LIKE ? OR u.email LIKE ? OR a.doctor LIKE ? OR COALESCE(du.name, a.doctor) LIKE ?)"
        like_term = f"%{search_query}%"
        appointments_params.extend([like_term, like_term, like_term, like_term])
    appointments_query += " ORDER BY a.id DESC"
    appointments_data = conn.execute(appointments_query, appointments_params).fetchall()

    editing_doctor = None
    if edit_doctor_id.isdigit():
        editing_doctor = fetch_doctor_by_id(int(edit_doctor_id))
    conn.close()
    return render_template(
        "admin.html",
        users=users,
        appointments=appointments_data,
        search_query=search_query,
        role_filter=role_filter,
        status_filter=status_filter,
        editing_doctor=editing_doctor,
    )


@app.route("/logout")
@login_required
def logout():
    clear_auth_challenge_session()
    logout_user()
    return redirect(url_for("login"))


if __name__ == "__main__":
    debug_mode = os.getenv("FLASK_DEBUG", "1") == "1"
    app.run(debug=debug_mode)