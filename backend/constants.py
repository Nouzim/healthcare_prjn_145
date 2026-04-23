ALLOWED_ROLES = {"patient", "doctor", "nurse", "receptionist", "admin"}
SELF_REGISTER_ROLES = {"patient"}
LOGIN_WINDOW_SECONDS = 60
LOGIN_MAX_ATTEMPTS = 5
TOTP_MAX_ATTEMPTS = 5
TOTP_VALID_WINDOW = 1
TOTP_ISSUER_NAME = "CarePulse Healthcare"
DOCTORS = [
    {
        "name": "Dr. John Smith",
        "speciality": "Cardiologist",
        "image": "https://randomuser.me/api/portraits/men/32.jpg",
    },
    {
        "name": "Dr. Sarah Johnson",
        "speciality": "Dermatologist",
        "image": "https://randomuser.me/api/portraits/women/44.jpg",
    },
    {
        "name": "Dr. Michael Lee",
        "speciality": "Orthopedic",
        "image": "https://randomuser.me/api/portraits/men/75.jpg",
    },
    {
        "name": "Dr. Emily Brown",
        "speciality": "Pediatrician",
        "image": "https://randomuser.me/api/portraits/women/65.jpg",
    },
    {
        "name": "Dr. David Wilson",
        "speciality": "Neurologist",
        "image": "https://randomuser.me/api/portraits/men/41.jpg",
    },
    {
        "name": "Dr. Sophia Miller",
        "speciality": "Gynecologist",
        "image": "https://randomuser.me/api/portraits/women/22.jpg",
    },
]
DOCTOR_NAMES = {doctor["name"] for doctor in DOCTORS}
