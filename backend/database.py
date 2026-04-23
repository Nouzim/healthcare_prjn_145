import os
import sqlite3

from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")
PASSWORD_HASH_METHOD = os.getenv("PASSWORD_HASH_METHOD", "scrypt:32768:8:1")

DEFAULT_DOCTOR_PASSWORD = os.getenv("DEFAULT_DOCTOR_PASSWORD", "Doctor@123")
DEFAULT_DOCTORS = [
    {
        "name": "Dr. Ava Thompson",
        "email": "doctor01@careplus.local",
        "speciality": "Cardiology",
        "experience_years": 9,
        "location": "Main Campus",
        "image_url": "https://images.unsplash.com/photo-1559839734-2b71ea197ec2?auto=format&fit=crop&w=400&q=80",
        "bio": "Focuses on preventive cardiology and chronic heart care.",
        "availability_notes": "Mon-Wed 9:00-15:00",
    },
    {
        "name": "Dr. Liam Patel",
        "email": "doctor02@careplus.local",
        "speciality": "Dermatology",
        "experience_years": 7,
        "location": "City Branch",
        "image_url": "https://images.unsplash.com/photo-1612277795421-9bc7706a4a41?auto=format&fit=crop&w=400&q=80",
        "bio": "Treats skin disorders with patient-centered care plans.",
        "availability_notes": "Tue-Fri 10:00-16:00",
    },
    {
        "name": "Dr. Sophia Nguyen",
        "email": "doctor03@careplus.local",
        "speciality": "Neurology",
        "experience_years": 11,
        "location": "Main Campus",
        "image_url": "https://images.unsplash.com/photo-1594824475317-6a5f5f5f4f6e?auto=format&fit=crop&w=400&q=80",
        "bio": "Specializes in migraine, epilepsy, and neuro follow-up.",
        "availability_notes": "Mon-Thu 8:30-14:30",
    },
    {
        "name": "Dr. Noah Brooks",
        "email": "doctor04@careplus.local",
        "speciality": "Orthopedics",
        "experience_years": 10,
        "location": "North Wing",
        "image_url": "https://images.unsplash.com/photo-1651008376811-b90baee60c1f?auto=format&fit=crop&w=400&q=80",
        "bio": "Handles joint pain, sports injury, and mobility rehab.",
        "availability_notes": "Mon-Fri 9:30-17:00",
    },
    {
        "name": "Dr. Emma Rivera",
        "email": "doctor05@careplus.local",
        "speciality": "Pediatrics",
        "experience_years": 8,
        "location": "Children Center",
        "image_url": "https://images.unsplash.com/photo-1537368910025-700350fe46c7?auto=format&fit=crop&w=400&q=80",
        "bio": "Provides pediatric care with focus on growth milestones.",
        "availability_notes": "Mon-Thu 9:00-15:30",
    },
    {
        "name": "Dr. Mason Reed",
        "email": "doctor06@careplus.local",
        "speciality": "ENT",
        "experience_years": 6,
        "location": "City Branch",
        "image_url": "https://images.unsplash.com/photo-1612349317150-e413f6a5b16d?auto=format&fit=crop&w=400&q=80",
        "bio": "Covers sinus, allergy, and hearing-related care.",
        "availability_notes": "Tue-Sat 11:00-17:00",
    },
    {
        "name": "Dr. Isabella Chen",
        "email": "doctor07@careplus.local",
        "speciality": "Gynecology",
        "experience_years": 12,
        "location": "Women Health Block",
        "image_url": "https://images.unsplash.com/photo-1622253692010-333f2da6031d?auto=format&fit=crop&w=400&q=80",
        "bio": "Experienced in preventive and long-term women health plans.",
        "availability_notes": "Mon-Fri 8:00-14:00",
    },
    {
        "name": "Dr. Ethan Clarke",
        "email": "doctor08@careplus.local",
        "speciality": "General Medicine",
        "experience_years": 13,
        "location": "Main Campus",
        "image_url": "https://images.unsplash.com/photo-1582750433449-648ed127bb54?auto=format&fit=crop&w=400&q=80",
        "bio": "Primary care physician for adult health management.",
        "availability_notes": "Mon-Sat 9:00-13:00",
    },
    {
        "name": "Dr. Mia Foster",
        "email": "doctor09@careplus.local",
        "speciality": "Pulmonology",
        "experience_years": 9,
        "location": "Respiratory Unit",
        "image_url": "https://images.unsplash.com/photo-1527613426441-4da17471b66d?auto=format&fit=crop&w=400&q=80",
        "bio": "Treats asthma, COPD, and breathing-related disorders.",
        "availability_notes": "Wed-Sun 10:00-16:00",
    },
    {
        "name": "Dr. Lucas Bennett",
        "email": "doctor10@careplus.local",
        "speciality": "Psychiatry",
        "experience_years": 14,
        "location": "Wellness Center",
        "image_url": "https://images.unsplash.com/photo-1584515933487-779824d29309?auto=format&fit=crop&w=400&q=80",
        "bio": "Supports anxiety, stress, and behavioral health recovery.",
        "availability_notes": "Mon-Thu 12:00-18:00",
    },
    {
        "name": "Dr. Charlotte Kim",
        "email": "doctor11@careplus.local",
        "speciality": "Ophthalmology",
        "experience_years": 7,
        "location": "Eye Care Unit",
        "image_url": "https://images.unsplash.com/photo-1631217868264-e5b90bb7e6b9?auto=format&fit=crop&w=400&q=80",
        "bio": "Provides complete eye exams and vision preservation care.",
        "availability_notes": "Mon-Fri 9:30-15:30",
    },
    {
        "name": "Dr. James Wallace",
        "email": "doctor12@careplus.local",
        "speciality": "Nephrology",
        "experience_years": 15,
        "location": "Main Campus",
        "image_url": "https://images.unsplash.com/photo-1624727828489-a1e03b79bba8?auto=format&fit=crop&w=400&q=80",
        "bio": "Focuses on kidney health and long-term renal disease care.",
        "availability_notes": "Tue-Fri 8:30-13:30",
    },
    {
        "name": "Dr. Amelia Scott",
        "email": "doctor13@careplus.local",
        "speciality": "Endocrinology",
        "experience_years": 10,
        "location": "Hormone Clinic",
        "image_url": "https://images.unsplash.com/photo-1591604466107-ec97de577aff?auto=format&fit=crop&w=400&q=80",
        "bio": "Cares for diabetes and endocrine balance disorders.",
        "availability_notes": "Mon-Wed-Fri 9:00-14:00",
    },
    {
        "name": "Dr. Henry Morgan",
        "email": "doctor14@careplus.local",
        "speciality": "Gastroenterology",
        "experience_years": 11,
        "location": "Digestive Unit",
        "image_url": "https://images.unsplash.com/photo-1530026405186-ed1f139313f8?auto=format&fit=crop&w=400&q=80",
        "bio": "Treats digestive health and nutrition-linked conditions.",
        "availability_notes": "Mon-Thu 10:00-16:00",
    },
    {
        "name": "Dr. Evelyn Perez",
        "email": "doctor15@careplus.local",
        "speciality": "Rheumatology",
        "experience_years": 8,
        "location": "City Branch",
        "image_url": "https://images.unsplash.com/photo-1584982751601-97dcc096659c?auto=format&fit=crop&w=400&q=80",
        "bio": "Manages arthritis and autoimmune inflammatory disorders.",
        "availability_notes": "Tue-Thu-Sat 9:00-15:00",
    },
]


def _hash_password(password):
    pepper = os.getenv("AUTH_PASSWORD_PEPPER", "")
    base = f"{password}{pepper}" if pepper else password
    return generate_password_hash(base, method=PASSWORD_HASH_METHOD)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def create_tables():
    conn = get_db()
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "name TEXT, "
        "email TEXT UNIQUE, "
        "password TEXT, "
        "role TEXT, "
        "totp_secret TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS appointments ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "user_id INTEGER, "
        "doctor_user_id INTEGER, "
        "doctor TEXT, "
        "date TEXT, "
        "time TEXT, "
        "status TEXT DEFAULT 'pending')"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS doctor_profiles ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "user_id INTEGER UNIQUE, "
        "speciality TEXT NOT NULL, "
        "experience_years INTEGER NOT NULL, "
        "location TEXT NOT NULL, "
        "image_url TEXT NOT NULL, "
        "bio TEXT NOT NULL, "
        "availability_notes TEXT NOT NULL DEFAULT '', "
        "accepting_bookings INTEGER NOT NULL DEFAULT 1)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS records ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "user_id INTEGER, "
        "diagnosis TEXT, "
        "prescription TEXT, "
        "report TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS security_logs ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "event TEXT, "
        "time TEXT)"
    )
    conn.commit()
    conn.close()


def ensure_schema_updates():
    conn = get_db()
    appointment_columns = [row["name"] for row in conn.execute("PRAGMA table_info(appointments)").fetchall()]
    if "doctor_user_id" not in appointment_columns:
        conn.execute("ALTER TABLE appointments ADD COLUMN doctor_user_id INTEGER")
    if "status" not in appointment_columns:
        conn.execute("ALTER TABLE appointments ADD COLUMN status TEXT DEFAULT 'pending'")
    conn.execute("UPDATE appointments SET status='pending' WHERE status IS NULL OR status=''")

    doctor_profile_columns = [row["name"] for row in conn.execute("PRAGMA table_info(doctor_profiles)").fetchall()]
    if "availability_notes" not in doctor_profile_columns:
        conn.execute("ALTER TABLE doctor_profiles ADD COLUMN availability_notes TEXT NOT NULL DEFAULT ''")
    if "accepting_bookings" not in doctor_profile_columns:
        conn.execute("ALTER TABLE doctor_profiles ADD COLUMN accepting_bookings INTEGER NOT NULL DEFAULT 1")

    columns = [row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()]
    if "totp_secret" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")
    conn.commit()
    conn.close()


def create_default_admin():
    """Create an admin account only when credentials are provided explicitly."""
    import pyotp

    admin_email = os.getenv("ADMIN_EMAIL", "").strip().lower()
    admin_password = os.getenv("ADMIN_PASSWORD", "")
    admin_name = os.getenv("ADMIN_NAME", "").strip()

    if not admin_email or not admin_password or not admin_name:
        return

    conn = get_db()
    existing_admin = conn.execute("SELECT id FROM users WHERE email=?", (admin_email,)).fetchone()
    if not existing_admin:
        totp_secret = pyotp.random_base32()
        hashed_password = _hash_password(admin_password)
        conn.execute(
            "INSERT INTO users (name, email, password, role, totp_secret) VALUES (?, ?, ?, ?, ?)",
            (admin_name, admin_email, hashed_password, "admin", totp_secret)
        )
        conn.commit()
    conn.close()


def create_default_doctors():
    """Seed 15 default doctors for local/demo environments (idempotent)."""
    import pyotp

    conn = get_db()
    try:
        for doctor in DEFAULT_DOCTORS:
            existing = conn.execute("SELECT id FROM users WHERE email=?", (doctor["email"],)).fetchone()
            if existing:
                continue

            totp_secret = pyotp.random_base32()
            hashed_password = _hash_password(DEFAULT_DOCTOR_PASSWORD)
            cursor = conn.execute(
                "INSERT INTO users (name, email, password, role, totp_secret) VALUES (?, ?, ?, ?, ?)",
                (doctor["name"], doctor["email"], hashed_password, "doctor", totp_secret),
            )
            user_id = cursor.lastrowid
            conn.execute(
                "INSERT INTO doctor_profiles (user_id, speciality, experience_years, location, image_url, bio, availability_notes, accepting_bookings) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 1)",
                (
                    user_id,
                    doctor["speciality"],
                    doctor["experience_years"],
                    doctor["location"],
                    doctor["image_url"],
                    doctor["bio"],
                    doctor["availability_notes"],
                ),
            )
        conn.commit()
    finally:
        conn.close()
