import sqlite3
import importlib

from werkzeug.security import generate_password_hash

import pyotp

backend_app = importlib.import_module("backend.app")


def _create_user(temp_db, name, email, password, role, totp_secret=None):
    with sqlite3.connect(temp_db) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute(
            "INSERT INTO users (name, email, password, role, totp_secret) VALUES (?, ?, ?, ?, ?)",
            (name, email, generate_password_hash(password), role, totp_secret),
        )
        connection.commit()


def _create_patient_user(temp_db, name="Test Patient", email="patient@example.com", password="StrongPass1"):
    secret = pyotp.random_base32()
    _create_user(temp_db, name, email, password, "patient", secret)
    with sqlite3.connect(temp_db) as connection:
        connection.row_factory = sqlite3.Row
        user = connection.execute("SELECT id, totp_secret FROM users WHERE email=?", (email,)).fetchone()
    return user


def _create_doctor_user(temp_db, name="Dr. John Smith", email="doctor@example.com", password="StrongPass1"):
    secret = pyotp.random_base32()
    _create_user(temp_db, name, email, password, "doctor", secret)
    with sqlite3.connect(temp_db) as connection:
        connection.row_factory = sqlite3.Row
        user = connection.execute("SELECT id, totp_secret FROM users WHERE email=?", (email,)).fetchone()
        connection.execute(
            "INSERT INTO doctor_profiles (user_id, speciality, experience_years, location, image_url, bio) VALUES (?, ?, ?, ?, ?, ?)",
            (
                user["id"],
                "Cardiologist",
                10,
                "Main Hospital",
                "https://example.com/doctor.jpg",
                "Experienced specialist",
            ),
        )
        connection.commit()
    return user


def _get_doctor_user_id(temp_db, email):
    with sqlite3.connect(temp_db) as connection:
        connection.row_factory = sqlite3.Row
        row = connection.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
    return row["id"]


def _create_admin_user(temp_db, email="admin@example.com", password="StrongPass1"):
    _create_user(temp_db, "System Administrator", email, password, "admin", None)


def _login_user_with_totp(client, temp_db, email, password):
    login_response = client.post(
        "/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )
    assert login_response.status_code in (302, 303)

    with client.session_transaction() as session_data:
        # Check if user is a doctor (doctors skip TOTP)
        with sqlite3.connect(temp_db) as connection:
            connection.row_factory = sqlite3.Row
            user = connection.execute("SELECT role FROM users WHERE email=?", (email,)).fetchone()
            if user["role"] == "doctor":
                # Doctor should be logged in directly
                return

        # Non-doctor users go through TOTP
        pending_user_id = session_data["pending_totp_user"]

    with sqlite3.connect(temp_db) as connection:
        connection.row_factory = sqlite3.Row
        secret = connection.execute("SELECT totp_secret FROM users WHERE id=?", (pending_user_id,)).fetchone()["totp_secret"]

    verify_response = client.post("/verify_totp", data={"mfa_code": pyotp.TOTP(secret).now()}, follow_redirects=False)
    assert verify_response.status_code in (302, 303)


def _login_admin(client, email, password):
    response = client.post(
        "/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )
    assert response.status_code in (302, 303)


def _logout(client):
    client.get("/logout", follow_redirects=False)


def _register_and_login(client, temp_db, email="patient@example.com"):
    password = "StrongPass1"
    client.post(
        "/register",
        data={
            "name": "Test Patient",
            "email": email,
            "password": password,
            "confirm_password": password,
            "role": "patient",
        },
        follow_redirects=False,
    )

    with client.session_transaction() as session_data:
        user_id = session_data["setup_totp_user"]

    with sqlite3.connect(temp_db) as connection:
        connection.row_factory = sqlite3.Row
        secret = connection.execute("SELECT totp_secret FROM users WHERE id=?", (user_id,)).fetchone()["totp_secret"]

    import pyotp

    client.post("/setup_totp", data={"mfa_code": pyotp.TOTP(secret).now()}, follow_redirects=False)
    client.post(
        "/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )

    with client.session_transaction() as session_data:
        pending_user_id = session_data["pending_totp_user"]

    with sqlite3.connect(temp_db) as connection:
        connection.row_factory = sqlite3.Row
        secret = connection.execute("SELECT totp_secret FROM users WHERE id=?", (pending_user_id,)).fetchone()["totp_secret"]

    client.post("/verify_totp", data={"mfa_code": pyotp.TOTP(secret).now()}, follow_redirects=False)


def test_booking_requires_valid_doctor(client, temp_db):
    _register_and_login(client, temp_db)

    response = client.post(
        "/book",
        data={"doctor": "Fake Doctor", "date": "2099-01-01", "time": "10:00"},
        follow_redirects=False,
    )
    assert response.status_code in (302, 303)

    with sqlite3.connect(temp_db) as connection:
        count = connection.execute("SELECT COUNT(*) FROM appointments").fetchone()[0]

    assert count == 0


def test_booking_succeeds_for_known_doctor(client, temp_db):
    _create_doctor_user(temp_db, name="Dr. John Smith", email="dr.john@test.local")
    _register_and_login(client, temp_db)
    doctor_id = _get_doctor_user_id(temp_db, "dr.john@test.local")

    response = client.post(
        "/book",
        data={"doctor_id": str(doctor_id), "date": "2099-01-01", "time": "10:00"},
        follow_redirects=False,
    )
    assert response.status_code in (302, 303)

    with sqlite3.connect(temp_db) as connection:
        count = connection.execute("SELECT COUNT(*) FROM appointments").fetchone()[0]

    assert count == 1


def test_patient_cannot_access_admin(client, temp_db):
    _register_and_login(client, temp_db)

    response = client.get("/admin", follow_redirects=False)
    assert response.status_code in (302, 303)


def test_patient_cannot_access_reports(client, temp_db):
    _register_and_login(client, temp_db)

    response = client.get("/reports", follow_redirects=False)
    assert response.status_code in (302, 303)


def test_patient_sees_appointment_details(client, temp_db):
    _create_doctor_user(temp_db, name="Dr. John Smith", email="dr.john@test.local")
    _register_and_login(client, temp_db, email="detail@example.com")
    doctor_id = _get_doctor_user_id(temp_db, "dr.john@test.local")

    client.post(
        "/book",
        data={"doctor_id": str(doctor_id), "date": "2099-01-01", "time": "10:00"},
        follow_redirects=False,
    )

    response = client.get("/appointments")
    body = response.get_data(as_text=True)
    assert "Dr. John Smith" in body
    assert "2099-01-01" in body
    assert "10:00" in body
    assert "pending" in body


def test_doctor_sees_only_assigned_appointments_and_can_mark_done(client, temp_db):
    patient_one = _create_patient_user(temp_db, name="Patient One", email="one@example.com")
    patient_two = _create_patient_user(temp_db, name="Patient Two", email="two@example.com")
    doctor = _create_doctor_user(temp_db, name="Dr. John Smith", email="dr.john@example.com")

    with sqlite3.connect(temp_db) as connection:
        connection.execute(
            "INSERT INTO appointments (user_id, doctor, date, time, status) VALUES (?, ?, ?, ?, ?)",
            (patient_one["id"], "Dr. John Smith", "2099-01-01", "09:00", "pending"),
        )
        connection.execute(
            "INSERT INTO appointments (user_id, doctor, date, time, status) VALUES (?, ?, ?, ?, ?)",
            (patient_two["id"], "Dr. Sarah Johnson", "2099-01-02", "10:30", "pending"),
        )
        connection.commit()

    _login_user_with_totp(client, temp_db, "dr.john@example.com", "StrongPass1")

    response = client.get("/appointments")
    body = response.get_data(as_text=True)
    assert "Patient One" in body
    assert "Patient Two" not in body

    with sqlite3.connect(temp_db) as connection:
        connection.row_factory = sqlite3.Row
        appointment_id = connection.execute(
            "SELECT id FROM appointments WHERE user_id=? AND doctor=?",
            (patient_one["id"], "Dr. John Smith"),
        ).fetchone()["id"]

    update_response = client.post(
        f"/appointments/{appointment_id}/status",
        data={"status": "done"},
        follow_redirects=False,
    )
    assert update_response.status_code in (302, 303)

    with sqlite3.connect(temp_db) as connection:
        status = connection.execute("SELECT status FROM appointments WHERE id=?", (appointment_id,)).fetchone()[0]
    assert status == "done"


def test_admin_can_delete_appointment_and_it_disappears_everywhere(client, temp_db):
    patient = _create_patient_user(temp_db, name="Delete Patient", email="delete@example.com")
    _create_doctor_user(temp_db, name="Dr. John Smith", email="dr.john@example.com")
    _create_admin_user(temp_db)

    with sqlite3.connect(temp_db) as connection:
        connection.execute(
            "INSERT INTO appointments (user_id, doctor, date, time, status) VALUES (?, ?, ?, ?, ?)",
            (patient["id"], "Dr. John Smith", "2099-03-03", "14:00", "pending"),
        )
        connection.commit()
        appointment_id = connection.execute("SELECT id FROM appointments WHERE user_id=?", (patient["id"],)).fetchone()[0]

    _login_admin(client, "admin@example.com", "StrongPass1")

    delete_response = client.post(f"/appointments/{appointment_id}/delete", follow_redirects=False)
    assert delete_response.status_code in (302, 303)

    with sqlite3.connect(temp_db) as connection:
        remaining = connection.execute("SELECT COUNT(*) FROM appointments WHERE id=?", (appointment_id,)).fetchone()[0]
    assert remaining == 0

    _logout(client)
    _login_user_with_totp(client, temp_db, "delete@example.com", "StrongPass1")
    patient_view = client.get("/appointments").get_data(as_text=True)
    assert "No appointments found yet." in patient_view


def test_admin_created_doctor_appears_in_doctors_listing(client, temp_db):
    _create_admin_user(temp_db)
    _login_admin(client, "admin@example.com", "StrongPass1")

    create_response = client.post(
        "/admin",
        data={
            "name": "Dr. New Specialist",
            "email": "new.doctor@example.com",
            "speciality": "Dermatologist",
            "experience_years": "7",
            "location": "City Branch",
            "image_url": "https://example.com/new-doctor.jpg",
            "bio": "Skin care specialist",
            "availability_notes": "Mon-Fri 9am-5pm",
            "accepting_bookings": "on",
            "password": "StrongPass1",
            "confirm_password": "StrongPass1",
        },
        follow_redirects=False,
    )
    assert create_response.status_code in (302, 303)

    doctors_page = client.get("/doctors")
    body = doctors_page.get_data(as_text=True)
    assert "Dr. New Specialist" in body
    assert "Dermatologist" in body
    assert "City Branch" in body


def test_admin_can_edit_doctor_profile(client, temp_db):
    doctor = _create_doctor_user(temp_db, name="Dr. Edit Me", email="edit.me@example.com")
    _create_admin_user(temp_db)
    _login_admin(client, "admin@example.com", "StrongPass1")

    response = client.post(
        f"/admin/doctors/{doctor['id']}/edit",
        data={
            "name": "Dr. Edited Name",
            "email": "edited.name@example.com",
            "speciality": "Neurologist",
            "experience_years": "12",
            "location": "Main Campus",
            "image_url": "https://example.com/edited.jpg",
            "bio": "Updated bio",
            "availability_notes": "Tue-Thu afternoons",
            "accepting_bookings": "on",
            "password": "StrongPass1",
            "confirm_password": "StrongPass1",
        },
        follow_redirects=False,
    )
    assert response.status_code in (302, 303)

    with sqlite3.connect(temp_db) as connection:
        connection.row_factory = sqlite3.Row
        updated = connection.execute("SELECT name, email FROM users WHERE id=?", (doctor["id"],)).fetchone()
        profile = connection.execute("SELECT speciality, location, availability_notes FROM doctor_profiles WHERE user_id=?", (doctor["id"],)).fetchone()

    assert updated["name"] == "Dr. Edited Name"
    assert updated["email"] == "edited.name@example.com"
    assert profile["speciality"] == "Neurologist"
    assert profile["location"] == "Main Campus"
    assert profile["availability_notes"] == "Tue-Thu afternoons"


def test_admin_can_delete_patient_user(client, temp_db):
    patient = _create_patient_user(temp_db, name="Patient Delete", email="patient.delete@example.com")
    _create_admin_user(temp_db)
    _login_admin(client, "admin@example.com", "StrongPass1")

    response = client.post(f"/admin/users/{patient['id']}/delete", follow_redirects=False)
    assert response.status_code in (302, 303)

    with sqlite3.connect(temp_db) as connection:
        remaining = connection.execute("SELECT COUNT(*) FROM users WHERE id=?", (patient["id"],)).fetchone()[0]
    assert remaining == 0


def test_admin_can_delete_doctor_user_and_profile(client, temp_db):
    doctor = _create_doctor_user(temp_db, name="Dr. To Delete", email="doctor.delete@example.com")
    _create_admin_user(temp_db)
    _login_admin(client, "admin@example.com", "StrongPass1")

    response = client.post(f"/admin/users/{doctor['id']}/delete", follow_redirects=False)
    assert response.status_code in (302, 303)

    with sqlite3.connect(temp_db) as connection:
        user_remaining = connection.execute("SELECT COUNT(*) FROM users WHERE id=?", (doctor["id"],)).fetchone()[0]
        profile_remaining = connection.execute("SELECT COUNT(*) FROM doctor_profiles WHERE user_id=?", (doctor["id"],)).fetchone()[0]

    assert user_remaining == 0
    assert profile_remaining == 0


def test_admin_navbar_shows_all_tabs(client, temp_db):
    _create_admin_user(temp_db)
    _login_admin(client, "admin@example.com", "StrongPass1")

    response = client.get("/dashboard")
    body = response.get_data(as_text=True)

    for label in [
        "Dashboard",
        "Doctors",
        "Book",
        "Appointments",
        "Records",
        "Reports",
        "Security",
        "Admin",
    ]:
        assert label in body