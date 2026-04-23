import sqlite3
import importlib

import pyotp

backend_app = importlib.import_module("backend.app")


def _register_patient(client, name="Amina Rahman", email="amina@example.com", password="StrongPass1"):
    return client.post(
        "/register",
        data={
            "name": name,
            "email": email,
            "password": password,
            "confirm_password": password,
            "role": "patient",
        },
        follow_redirects=False,
    )


def test_patient_registration_redirects_to_totp_setup(client, temp_db):
    response = _register_patient(client)
    assert response.status_code in (302, 303)
    assert response.headers["Location"].endswith("/setup_totp")


def test_totp_setup_accepts_valid_code(client, temp_db):
    _register_patient(client)

    with client.session_transaction() as session_data:
        user_id = session_data["setup_totp_user"]

    with sqlite3.connect(temp_db) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute("SELECT email, totp_secret FROM users WHERE id=?", (user_id,)).fetchone()

    totp = pyotp.TOTP(row["totp_secret"])
    code = totp.now()

    response = client.post("/setup_totp", data={"mfa_code": code}, follow_redirects=False)
    assert response.status_code in (302, 303)
    assert response.headers["Location"].endswith("/login")


def test_totp_login_flow_reaches_dashboard(client, temp_db):
    _register_patient(client, email="login@example.com")

    with client.session_transaction() as session_data:
        user_id = session_data["setup_totp_user"]

    with sqlite3.connect(temp_db) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute("SELECT email, totp_secret FROM users WHERE id=?", (user_id,)).fetchone()
        totp_code = pyotp.TOTP(row["totp_secret"]).now()

    client.post("/setup_totp", data={"mfa_code": totp_code}, follow_redirects=False)

    login_response = client.post(
        "/login",
        data={"email": "login@example.com", "password": "StrongPass1"},
        follow_redirects=False,
    )
    assert login_response.headers["Location"].endswith("/verify_totp")

    with client.session_transaction() as session_data:
        pending_user_id = session_data["pending_totp_user"]

    with sqlite3.connect(temp_db) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute("SELECT totp_secret FROM users WHERE id=?", (pending_user_id,)).fetchone()
        code = pyotp.TOTP(row["totp_secret"]).now()

    verify_response = client.post("/verify_totp", data={"mfa_code": code}, follow_redirects=False)
    assert verify_response.status_code in (302, 303)
    assert verify_response.headers["Location"].endswith("/dashboard")