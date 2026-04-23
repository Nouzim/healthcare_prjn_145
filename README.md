# Careplus Healthcare Platform

![Python](https://img.shields.io/badge/Python-3.13+-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white)
![Security](https://img.shields.io/badge/Security-RBAC%20%2B%20TOTP-0b74b8)
![Tests](https://img.shields.io/badge/Tests-17%20Passed-2ea44f)
![Database](https://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite&logoColor=white)

Secure, role-based healthcare management system built with Flask, SQLite, and role-based authentication (TOTP for patients/admins, password-only for doctors).

Careplus is designed as an end-to-end academic project focused on practical cybersecurity in healthcare workflows: authentication, access control, secure operations, and clean role-based UX.

## Why This Project

- Demonstrates secure-by-default full-stack development
- Implements real role separation for patient, doctor, and admin
- Combines usability with core defensive controls
- Includes automated tests for authentication and role workflows

## Core Features

- Role-based authentication (TOTP MFA for patients/admins, password-only for doctors)
- Role-based access control (RBAC)
- Appointment lifecycle: pending, done, canceled
- Medical records and clinical reporting
- Admin control center for user and doctor management
- Security logging and hardened session/cookie behavior
- Responsive UI with role-aware navigation

## Security Highlights

- Password hashing with configurable hashing method
- CSRF protection for state-changing forms
- Login attempt throttling / rate limiting
- Security headers (`X-Frame-Options`, `X-Content-Type-Options`, etc.)
- TOTP verification flow with bounded attempts

## Tech Stack

- Python 3.13+
- Flask + Flask-Login
- SQLite
- PyOTP + qrcode
- Pytest

## Architecture Overview

```mermaid
flowchart LR
	U[Patient / Doctor / Admin] --> UI[Frontend Templates and CSS]
	UI --> A[Flask Application]
	A --> S[Security Layer\nCSRF, RBAC, Rate Limit, Headers]
	A --> Auth[Role-based Auth\nTOTP for patients/admins\nPassword-only for doctors]
	A --> DB[(SQLite Database)]

	DB --> T1[users]
	DB --> T2[doctor_profiles]
	DB --> T3[appointments]
	DB --> T4[records]
	DB --> T5[security_logs]

	A --> Ops[Admin Operations]
	Ops --> D1[Doctor/User Management]
	Ops --> D2[Audit and Security Monitoring]
```

## Screenshots

Add your project screenshots in this section before publishing.

### 1. Landing Page
![Landing Page](https://via.placeholder.com/1200x650?text=Careplus+Landing+Page+Screenshot)

### 2. Login and MFA
![Login and MFA](https://via.placeholder.com/1200x650?text=Login+and+MFA+Screenshot)

### 3. Patient Dashboard
![Patient Dashboard](https://via.placeholder.com/1200x650?text=Patient+Dashboard+Screenshot)

### 4. Doctor Workspace
![Doctor Workspace](https://via.placeholder.com/1200x650?text=Doctor+Workspace+Screenshot)

### 5. Admin Control Center
![Admin Control Center](https://via.placeholder.com/1200x650?text=Admin+Control+Center+Screenshot)

## Role Overview

### Patient
- Register account and set up authenticator
- Browse doctors and book appointments
- View personal appointments and records

### Doctor
- Access assigned appointments
- Update appointment status
- Create and review reports

### Admin
- Full platform visibility
- Manage users and doctor profiles
- Review security logs and platform activity

## Quick Start

### 1) Setup environment

```bash
python3.13 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2) Configure admin bootstrap (first local run)

```bash
export ADMIN_NAME="Your Admin Name"
export ADMIN_EMAIL="your-admin-email@example.com"
export ADMIN_PASSWORD="YourStrongAdminPassword"
```

### 3) Optional doctor seed password override

```bash
export DEFAULT_DOCTOR_PASSWORD="YourPreferredDoctorPassword"
```

### 4) Run

```bash
python run.py
```

App URL: `http://localhost:5000`

If port `5000` is already in use:

```bash
flask --app backend.app run --port 5001
```

## First-Run Bootstrap Behavior

On startup, the app will automatically:

- Create/update database schema
- Create admin account when `ADMIN_*` variables are set
- Seed 15 default local doctor accounts (idempotent)

For safety, default local seeded credential values are documented in project documentation only.

## Running Tests

```bash
python -m pytest -q
```

Optional coverage:

```bash
python -m pytest --cov=backend tests/
```

## Project Structure

```text
healthcare_pr/
├── backend/                              # Flask app, routes, DB, security helpers
├── frontend/                             # Jinja templates + CSS
├── tests/                                # Automated tests
├── project_documnetation_health_pr/      # Detailed project docs
├── run.py                                # Entrypoint
└── README.md
```

## Documentation

This public repository contains the complete runnable application and tests.

Detailed project-report documentation (architecture deep-dive, extended security notes, viva material) is maintained separately and intentionally not included in this public GitHub release.

## Author Note

Built as a cybersecurity-focused college project to apply secure coding practices in a realistic healthcare domain.

## License

Proprietary and confidential.
