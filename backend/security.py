import base64
import io
import os
import re
import time

import qrcode
from flask import current_app, flash, redirect, session, url_for
from flask_login import current_user
from werkzeug.security import check_password_hash, generate_password_hash

from backend.constants import LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_SECONDS
from backend.database import get_db

LOGIN_ATTEMPTS = {}
PASSWORD_HASH_METHOD = os.getenv("PASSWORD_HASH_METHOD", "scrypt:32768:8:1")


def csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = os.urandom(32).hex()
        session["csrf_token"] = token
    return token


def validate_csrf_token():
    if current_app.config.get("TESTING"):
        return True

    submitted_token = session.get("csrf_token")
    request_token = session.get("csrf_token")
    from flask import request

    request_token = request.form.get("csrf_token", "") or request.headers.get("X-CSRF-Token", "")
    return bool(submitted_token and request_token and submitted_token == request_token)


def log_security_event(event):
    from datetime import datetime

    conn = get_db()
    conn.execute(
        "INSERT INTO security_logs (event, time) VALUES (?, ?)",
        (event, str(datetime.now())),
    )
    conn.commit()
    conn.close()


def role_required(*allowed_roles):
    def decorator(fn):
        def wrapped(*args, **kwargs):
            if current_user.role not in allowed_roles:
                flash("Access denied")
                return redirect(url_for("dashboard"))
            return fn(*args, **kwargs)

        wrapped.__name__ = fn.__name__
        return wrapped

    return decorator


def is_valid_email(email):
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email or ""))


def password_is_strong(password):
    if len(password) < 8:
        return False
    has_upper = any(ch.isupper() for ch in password)
    has_digit = any(ch.isdigit() for ch in password)
    return has_upper and has_digit


def _apply_password_pepper(password):
    pepper = os.getenv("AUTH_PASSWORD_PEPPER", "")
    return f"{password}{pepper}" if pepper else password


def hash_password(password):
    return generate_password_hash(_apply_password_pepper(password), method=PASSWORD_HASH_METHOD)


def verify_password(password_hash, password):
    return check_password_hash(password_hash, _apply_password_pepper(password))


def clear_old_attempts(email):
    now = time.time()
    attempts = LOGIN_ATTEMPTS.get(email, [])
    LOGIN_ATTEMPTS[email] = [t for t in attempts if now - t < LOGIN_WINDOW_SECONDS]


def is_rate_limited(email):
    clear_old_attempts(email)
    return len(LOGIN_ATTEMPTS.get(email, [])) >= LOGIN_MAX_ATTEMPTS


def register_failed_attempt(email):
    clear_old_attempts(email)
    LOGIN_ATTEMPTS.setdefault(email, []).append(time.time())


def build_totp_qr_data_uri(otpauth_uri):
    qr = qrcode.QRCode(box_size=8, border=2)
    qr.add_data(otpauth_uri)
    qr.make(fit=True)

    image = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def clear_auth_challenge_session():
    for key in ["pending_totp_user", "totp_attempts", "setup_totp_user"]:
        session.pop(key, None)
