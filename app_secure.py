from __future__ import annotations

import hashlib
import io
import json
import os
import re
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Callable, TypeVar, cast

import mysql.connector
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFError, CSRFProtect
from mysql.connector import Error as MySQLError
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

load_dotenv()

F = TypeVar("F", bound=Callable[..., Any])
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,50}$")
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
PHONE_RE = re.compile(r"^[0-9+()\-\s]{0,25}$")
ALLOWED_EXTENSIONS = {"pdf", "doc", "docx"}
DUMMY_PASSWORD_HASH = generate_password_hash("not-a-real-password")


def env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def create_app() -> Flask:
    app = Flask(__name__, instance_relative_config=True)

    secret_key = os.getenv("SECRET_KEY", "").strip()
    if len(secret_key) < 32:
        raise RuntimeError(
            "SECRET_KEY must be set in .env and contain at least 32 characters."
        )

    app.config.update(
        SECRET_KEY=secret_key,
        SESSION_COOKIE_NAME="student_portal_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=env_bool("SESSION_COOKIE_SECURE", False),
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=5 * 1024 * 1024,
        WTF_CSRF_TIME_LIMIT=3600,
        UPLOAD_FOLDER=str(Path(app.instance_path) / "uploads_secure"),
    )

    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(app.config["UPLOAD_FOLDER"], 0o700)
    except OSError:
        pass

    csrf = CSRFProtect()
    csrf.init_app(app)

    @app.before_request
    def load_current_user() -> None:
        g.user = None
        user_id = session.get("user_id")
        if user_id is None:
            return

        user = query_one(
            """
            SELECT id, username, email, role, status, password_hash
            FROM users
            WHERE id = %s
            """,
            (user_id,),
        )
        if user is None or user["status"] != "active":
            session.clear()
            return
        g.user = user

    @app.after_request
    def add_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "script-src 'self'; "
            "font-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
            "form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=()"
        )
        response.headers["Cache-Control"] = "no-store"
        if app.config["SESSION_COOKIE_SECURE"]:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        return response

    @app.teardown_appcontext
    def close_database(_exception: BaseException | None) -> None:
        db = g.pop("db", None)
        if db is not None and db.is_connected():
            db.close()

    @app.route("/")
    @login_required
    def dashboard():
        if g.user["role"] == "student":
            assignment_count = query_one(
                "SELECT COUNT(*) AS total FROM assignments WHERE student_id = %s",
                (g.user["id"],),
            )["total"]
        else:
            assignment_count = query_one(
                """
                SELECT COUNT(*) AS total
                FROM assignments a
                INNER JOIN lecturer_courses lc ON lc.course_id = a.course_id
                WHERE lc.lecturer_id = %s
                """,
                (g.user["id"],),
            )["total"]

        unread_count = query_one(
            """
            SELECT COUNT(*) AS total
            FROM messages
            WHERE recipient_id = %s AND is_read = FALSE
            """,
            (g.user["id"],),
        )["total"]

        return render_template(
            "dashboard.html",
            assignment_count=assignment_count,
            unread_count=unread_count,
        )

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user is not None:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()
            password = request.form.get("password", "")
            attempt_key = make_attempt_key(username, request.remote_addr or "unknown")

            if not USERNAME_RE.fullmatch(username) or len(password) > 256:
                password_is_valid = check_password_hash(
                    DUMMY_PASSWORD_HASH, password[:256]
                )
                del password_is_valid
                register_failed_login(attempt_key)
                get_db().commit()
                flash("Invalid username or password.", "error")
                return render_template("login.html"), 401

            if login_is_locked(attempt_key):
                flash("Invalid username or password.", "error")
                return render_template("login.html"), 401

            user = query_one(
                """
                SELECT id, username, email, role, status, password_hash
                FROM users
                WHERE username = %s
                """,
                (username,),
            )

            password_hash = (
                user["password_hash"] if user is not None else DUMMY_PASSWORD_HASH
            )
            valid_password = check_password_hash(password_hash, password)
            valid_account = (
                user is not None
                and user["status"] == "active"
                and valid_password
            )

            if not valid_account:
                register_failed_login(attempt_key)
                audit_event(
                    "LOGIN_FAILED",
                    details={"attempt_key": attempt_key[:12]},
                )
                get_db().commit()
                flash("Invalid username or password.", "error")
                return render_template("login.html"), 401

            clear_login_attempts(attempt_key)
            session.clear()
            session["user_id"] = user["id"]
            session["role"] = user["role"]
            session.permanent = True

            execute(
                "UPDATE users SET last_login_at = UTC_TIMESTAMP() WHERE id = %s",
                (user["id"],),
            )
            audit_event("LOGIN_SUCCESS", user_id=user["id"])
            get_db().commit()
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.post("/logout")
    @login_required
    def logout():
        user_id = g.user["id"]
        audit_event("LOGOUT", user_id=user_id)
        get_db().commit()
        session.clear()
        flash("You have been signed out.", "success")
        return redirect(url_for("login"))

    @app.route("/assignments", methods=["GET", "POST"])
    @login_required
    def assignments():
        if request.method == "POST":
            if g.user["role"] != "student":
                abort(403)

            course_id_raw = request.form.get("course_id", "")
            uploaded = request.files.get("assignment_file")

            try:
                course_id = int(course_id_raw)
            except ValueError:
                flash("Please select a valid course.", "error")
                return redirect(url_for("assignments"))

            enrollment = query_one(
                """
                SELECT 1
                FROM enrollments
                WHERE student_id = %s AND course_id = %s
                """,
                (g.user["id"], course_id),
            )
            if enrollment is None:
                abort(403)

            if uploaded is None or not uploaded.filename:
                flash("Please select a file.", "error")
                return redirect(url_for("assignments"))

            try:
                file_info = validate_assignment_file(uploaded.filename, uploaded.read())
            except ValueError as exc:
                flash(str(exc), "error")
                return redirect(url_for("assignments"))

            stored_name = f"{uuid.uuid4().hex}.{file_info['extension']}"
            destination = Path(app.config["UPLOAD_FOLDER"]) / stored_name

            try:
                write_private_file(destination, file_info["content"])
                cursor = execute(
                    """
                    INSERT INTO assignments
                    (course_id, student_id, original_name, stored_name, mime_type,
                     file_size, sha256_hash)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        course_id,
                        g.user["id"],
                        file_info["original_name"],
                        stored_name,
                        file_info["mime_type"],
                        file_info["file_size"],
                        file_info["sha256_hash"],
                    ),
                )
                assignment_id = cursor.lastrowid
                cursor.close()
                audit_event(
                    "ASSIGNMENT_UPLOAD",
                    object_type="assignment",
                    object_id=assignment_id,
                    details={
                        "course_id": course_id,
                        "sha256": file_info["sha256_hash"],
                    },
                )
                get_db().commit()
            except Exception:
                get_db().rollback()
                destination.unlink(missing_ok=True)
                raise

            flash("Assignment uploaded successfully.", "success")
            return redirect(url_for("assignments"))

        if g.user["role"] == "student":
            courses = query_all(
                """
                SELECT c.id, c.code, c.name
                FROM courses c
                INNER JOIN enrollments e ON e.course_id = c.id
                WHERE e.student_id = %s
                ORDER BY c.code
                """,
                (g.user["id"],),
            )
            records = query_all(
                """
                SELECT a.id, a.original_name, a.file_size, a.submitted_at,
                       c.code, c.name
                FROM assignments a
                INNER JOIN courses c ON c.id = a.course_id
                WHERE a.student_id = %s
                ORDER BY a.submitted_at DESC
                """,
                (g.user["id"],),
            )
        else:
            courses = []
            records = query_all(
                """
                SELECT a.id, a.original_name, a.file_size, a.submitted_at,
                       c.code, c.name, u.username AS student_username,
                       p.full_name AS student_name
                FROM assignments a
                INNER JOIN courses c ON c.id = a.course_id
                INNER JOIN lecturer_courses lc ON lc.course_id = c.id
                INNER JOIN users u ON u.id = a.student_id
                LEFT JOIN profiles p ON p.user_id = u.id
                WHERE lc.lecturer_id = %s
                ORDER BY a.submitted_at DESC
                """,
                (g.user["id"],),
            )

        return render_template(
            "assignments.html", courses=courses, assignments=records
        )

    @app.get("/assignments/<int:assignment_id>/download")
    @login_required
    def download_assignment(assignment_id: int):
        assignment = query_one(
            """
            SELECT a.id, a.course_id, a.student_id, a.original_name,
                   a.stored_name, a.mime_type
            FROM assignments a
            WHERE a.id = %s
            """,
            (assignment_id,),
        )
        if assignment is None:
            abort(404)

        if g.user["role"] == "student":
            authorised = assignment["student_id"] == g.user["id"]
        else:
            authorised = query_one(
                """
                SELECT 1
                FROM lecturer_courses
                WHERE lecturer_id = %s AND course_id = %s
                """,
                (g.user["id"], assignment["course_id"]),
            ) is not None

        if not authorised:
            abort(403)

        audit_event(
            "ASSIGNMENT_DOWNLOAD",
            object_type="assignment",
            object_id=assignment_id,
        )
        get_db().commit()

        return send_from_directory(
            app.config["UPLOAD_FOLDER"],
            assignment["stored_name"],
            as_attachment=True,
            download_name=assignment["original_name"],
            mimetype=assignment["mime_type"],
            conditional=True,
        )

    @app.route("/messages", methods=["GET", "POST"])
    @login_required
    def messages():
        recipients = allowed_message_recipients(g.user["id"], g.user["role"])

        if request.method == "POST":
            recipient_raw = request.form.get("recipient_id", "")
            body = request.form.get("body", "").strip()

            try:
                recipient_id = int(recipient_raw)
            except ValueError:
                recipient_id = -1

            allowed_ids = {recipient["id"] for recipient in recipients}
            if recipient_id not in allowed_ids:
                abort(403)
            if not 1 <= len(body) <= 2000:
                flash("Message must contain between 1 and 2,000 characters.", "error")
                return redirect(url_for("messages"))

            cursor = execute(
                """
                INSERT INTO messages (sender_id, recipient_id, body)
                VALUES (%s, %s, %s)
                """,
                (g.user["id"], recipient_id, body),
            )
            message_id = cursor.lastrowid
            cursor.close()
            audit_event(
                "MESSAGE_SENT",
                object_type="message",
                object_id=message_id,
                details={"recipient_id": recipient_id},
            )
            get_db().commit()
            flash("Message sent.", "success")
            return redirect(url_for("messages"))

        execute(
            """
            UPDATE messages
            SET is_read = TRUE, read_at = UTC_TIMESTAMP()
            WHERE recipient_id = %s AND is_read = FALSE
            """,
            (g.user["id"],),
        )
        get_db().commit()

        conversation = query_all(
            """
            SELECT m.id, m.sender_id, m.recipient_id, m.body, m.sent_at,
                   sender.username AS sender_username,
                   recipient.username AS recipient_username
            FROM messages m
            INNER JOIN users sender ON sender.id = m.sender_id
            INNER JOIN users recipient ON recipient.id = m.recipient_id
            WHERE m.sender_id = %s OR m.recipient_id = %s
            ORDER BY m.sent_at DESC
            LIMIT 100
            """,
            (g.user["id"], g.user["id"]),
        )

        return render_template(
            "messages.html", recipients=recipients, messages=conversation
        )

    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile():
        profile_record = query_one(
            """
            SELECT u.username, u.email, p.full_name, p.phone
            FROM users u
            LEFT JOIN profiles p ON p.user_id = u.id
            WHERE u.id = %s
            """,
            (g.user["id"],),
        )

        if request.method == "POST":
            full_name = request.form.get("full_name", "").strip()
            email = request.form.get("email", "").strip().lower()
            phone = request.form.get("phone", "").strip()
            current_password = request.form.get("current_password", "")

            errors: list[str] = []
            if not 2 <= len(full_name) <= 100:
                errors.append("Full name must contain between 2 and 100 characters.")
            if len(email) > 254 or not EMAIL_RE.fullmatch(email):
                errors.append("Enter a valid email address.")
            if not PHONE_RE.fullmatch(phone):
                errors.append("Enter a valid phone number.")
            if not check_password_hash(g.user["password_hash"], current_password):
                errors.append("Current password is incorrect.")

            duplicate = query_one(
                "SELECT id FROM users WHERE email = %s AND id <> %s",
                (email, g.user["id"]),
            )
            if duplicate is not None:
                errors.append("That email address is already in use.")

            if errors:
                for error in errors:
                    flash(error, "error")
                profile_record = {
                    "username": g.user["username"],
                    "email": email,
                    "full_name": full_name,
                    "phone": phone,
                }
                return render_template("profile.html", profile=profile_record), 400

            execute(
                "UPDATE users SET email = %s WHERE id = %s",
                (email, g.user["id"]),
            )
            execute(
                """
                INSERT INTO profiles (user_id, full_name, phone)
                VALUES (%s, %s, %s)
                ON DUPLICATE KEY UPDATE
                    full_name = VALUES(full_name),
                    phone = VALUES(phone),
                    updated_at = UTC_TIMESTAMP()
                """,
                (g.user["id"], full_name, phone or None),
            )
            audit_event("PROFILE_UPDATED", object_type="user", object_id=g.user["id"])
            get_db().commit()
            flash("Profile updated successfully.", "success")
            return redirect(url_for("profile"))

        return render_template("profile.html", profile=profile_record)

    @app.errorhandler(CSRFError)
    def handle_csrf_error(_error: CSRFError):
        return render_template(
            "error.html",
            title="Request rejected",
            message="The form expired or could not be verified. Please try again.",
        ), 400

    @app.errorhandler(403)
    def forbidden(_error):
        return render_template(
            "error.html",
            title="Access denied",
            message="You are not authorised to perform this action.",
        ), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template(
            "error.html",
            title="Not found",
            message="The requested page or record could not be found.",
        ), 404

    @app.errorhandler(413)
    def file_too_large(_error):
        return render_template(
            "error.html",
            title="File too large",
            message="Assignment files must not exceed 5 MB.",
        ), 413

    @app.errorhandler(500)
    def internal_error(_error):
        db = g.get("db")
        if db is not None and db.is_connected():
            db.rollback()
        return render_template(
            "error.html",
            title="Unexpected error",
            message="The request could not be completed. Please try again later.",
        ), 500

    return app


def get_db():
    if "db" not in g:
        g.db = mysql.connector.connect(
            host=os.getenv("DB_HOST", "127.0.0.1"),
            port=int(os.getenv("DB_PORT", "3306")),
            user=os.getenv("DB_USER", "portal_user"),
            password=os.getenv("DB_PASSWORD", ""),
            database=os.getenv("DB_NAME", "student_portal_secure"),
            charset="utf8mb4",
            use_unicode=True,
            autocommit=False,
            connection_timeout=5,
        )
    return g.db


def query_one(sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
    cursor = get_db().cursor(dictionary=True, buffered=True)
    try:
        cursor.execute(sql, params)
        return cast(dict[str, Any] | None, cursor.fetchone())
    finally:
        cursor.close()


def query_all(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    cursor = get_db().cursor(dictionary=True, buffered=True)
    try:
        cursor.execute(sql, params)
        return cast(list[dict[str, Any]], cursor.fetchall())
    finally:
        cursor.close()


def execute(sql: str, params: tuple[Any, ...] = ()):
    cursor = get_db().cursor(buffered=True)
    cursor.execute(sql, params)
    return cursor


def login_required(view: F) -> F:
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return cast(F, wrapped_view)


def make_attempt_key(username: str, remote_address: str) -> str:
    raw = f"{username.lower()}|{remote_address}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def login_is_locked(attempt_key: str) -> bool:
    record = query_one(
        """
        SELECT locked_until
        FROM login_attempts
        WHERE attempt_key = %s
        """,
        (attempt_key,),
    )
    if record is None or record["locked_until"] is None:
        return False
    return record["locked_until"] > datetime.now(timezone.utc).replace(tzinfo=None)


def register_failed_login(attempt_key: str) -> None:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    record = query_one(
        """
        SELECT failed_count, window_started, locked_until
        FROM login_attempts
        WHERE attempt_key = %s
        FOR UPDATE
        """,
        (attempt_key,),
    )

    if record is None or record["window_started"] < now - timedelta(minutes=15):
        execute(
            """
            INSERT INTO login_attempts
                (attempt_key, failed_count, window_started, locked_until)
            VALUES (%s, 1, %s, NULL)
            ON DUPLICATE KEY UPDATE
                failed_count = 1,
                window_started = VALUES(window_started),
                locked_until = NULL,
                updated_at = UTC_TIMESTAMP()
            """,
            (attempt_key, now),
        ).close()
        return

    failed_count = int(record["failed_count"]) + 1
    locked_until = now + timedelta(minutes=15) if failed_count >= 5 else None
    execute(
        """
        UPDATE login_attempts
        SET failed_count = %s, locked_until = %s, updated_at = UTC_TIMESTAMP()
        WHERE attempt_key = %s
        """,
        (failed_count, locked_until, attempt_key),
    ).close()


def clear_login_attempts(attempt_key: str) -> None:
    execute(
        "DELETE FROM login_attempts WHERE attempt_key = %s",
        (attempt_key,),
    ).close()


def audit_event(
    action: str,
    *,
    user_id: int | None = None,
    object_type: str | None = None,
    object_id: int | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    effective_user_id = user_id
    if effective_user_id is None and getattr(g, "user", None) is not None:
        effective_user_id = g.user["id"]

    safe_details = json.dumps(details or {}, separators=(",", ":"))[:2000]
    execute(
        """
        INSERT INTO audit_events
            (user_id, action, object_type, object_id, client_ip, details_json)
        VALUES (%s, %s, %s, %s, %s, %s)
        """,
        (
            effective_user_id,
            action[:60],
            object_type,
            object_id,
            (request.remote_addr or "unknown")[:45],
            safe_details,
        ),
    ).close()


def allowed_message_recipients(user_id: int, role: str) -> list[dict[str, Any]]:
    if role == "student":
        return query_all(
            """
            SELECT DISTINCT u.id, u.username, p.full_name, u.role
            FROM users u
            INNER JOIN lecturer_courses lc ON lc.lecturer_id = u.id
            INNER JOIN enrollments e ON e.course_id = lc.course_id
            LEFT JOIN profiles p ON p.user_id = u.id
            WHERE e.student_id = %s AND u.status = 'active'
            ORDER BY u.username
            """,
            (user_id,),
        )

    return query_all(
        """
        SELECT DISTINCT u.id, u.username, p.full_name, u.role
        FROM users u
        INNER JOIN enrollments e ON e.student_id = u.id
        INNER JOIN lecturer_courses lc ON lc.course_id = e.course_id
        LEFT JOIN profiles p ON p.user_id = u.id
        WHERE lc.lecturer_id = %s AND u.status = 'active'
        ORDER BY u.username
        """,
        (user_id,),
    )


def validate_assignment_file(filename: str, content: bytes) -> dict[str, Any]:
    if not content:
        raise ValueError("The selected file is empty.")
    if len(content) > 5 * 1024 * 1024:
        raise ValueError("Assignment files must not exceed 5 MB.")

    safe_original = secure_filename(filename)
    if not safe_original or "." not in safe_original:
        raise ValueError("The file name or extension is invalid.")

    extension = safe_original.rsplit(".", 1)[1].lower()
    if extension not in ALLOWED_EXTENSIONS:
        raise ValueError("Only PDF, DOC, and DOCX files are permitted.")

    if extension == "pdf":
        if not content.startswith(b"%PDF-"):
            raise ValueError("The file contents do not match a valid PDF.")
        mime_type = "application/pdf"
    elif extension == "doc":
        ole_signature = bytes.fromhex("D0CF11E0A1B11AE1")
        if not content.startswith(ole_signature):
            raise ValueError("The file contents do not match a valid DOC file.")
        mime_type = "application/msword"
    else:
        if not content.startswith(b"PK\x03\x04"):
            raise ValueError("The file contents do not match a valid DOCX file.")
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as archive:
                names = set(archive.namelist())
                required = {"[Content_Types].xml", "word/document.xml"}
                if not required.issubset(names):
                    raise ValueError
        except (zipfile.BadZipFile, ValueError):
            raise ValueError("The file contents do not match a valid DOCX file.")
        mime_type = (
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        )

    return {
        "original_name": safe_original[:255],
        "extension": extension,
        "mime_type": mime_type,
        "file_size": len(content),
        "sha256_hash": hashlib.sha256(content).hexdigest(),
        "content": content,
    }


def write_private_file(destination: Path, content: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    descriptor = os.open(destination, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as file_handle:
            file_handle.write(content)
    except Exception:
        destination.unlink(missing_ok=True)
        raise


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
