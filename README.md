# Secure Student Portal

A small Flask and MySQL/MariaDB student portal prepared for the Advanced Software Security secure-testing labs.

## Features

- Student and lecturer login
- Role-aware assignment submission and download
- Lecturer-student messaging restricted to shared courses
- Profile updates restricted to the logged-in account
- Append-only audit records
- Login throttling and temporary lockout
- CSRF protection, parameterized SQL, security headers, and secure file handling

## 1. Prepare Kali Linux

```bash
sudo apt update
sudo apt install -y python3-venv mariadb-server
sudo systemctl enable --now mariadb
```

## 2. Create the database

Run the schema as a privileged MariaDB/MySQL user:

```bash
sudo mysql < schema.sql
```

Create a limited application database account. Replace the example password:

```sql
CREATE USER 'portal_user'@'localhost' IDENTIFIED BY 'StrongDatabasePasswordHere!';
GRANT SELECT, INSERT, UPDATE, DELETE ON student_portal_secure.login_attempts TO 'portal_user'@'localhost';
GRANT SELECT, INSERT, UPDATE ON student_portal_secure.* TO 'portal_user'@'localhost';
FLUSH PRIVILEGES;
```

The DELETE permission is granted only for `login_attempts`, because successful authentication clears temporary lockout records. The application has no DELETE permission for business or audit records.

## 3. Create the Python environment

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## 4. Configure secrets

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_hex(32))"
nano .env
```

Paste the generated value into `SECRET_KEY` and set the database password. Keep `SESSION_COOKIE_SECURE=false` only while testing over local HTTP. Use `true` when the site is served through HTTPS.

## 5. Add demo users

```bash
python seed_demo.py
```

Local lab accounts:

- `student1` / `StudentDemo!2026`
- `student2` / `StudentTwo!2026`
- `lecturer1` / `LecturerDemo!2026`

## 6. Run the application

```bash
python app_secure.py
```

Open `http://127.0.0.1:5000`.

## 7. Semgrep scan for Lab 6

```bash
pip install semgrep
semgrep scan --config auto . --json -o semgrep-results.json
```

Do not commit `.env`, uploaded assignments, or generated scan reports.
