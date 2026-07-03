from __future__ import annotations

import os

import mysql.connector
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

load_dotenv()

DEMO_USERS = [
    {
        "username": "student1",
        "email": "student1@example.edu",
        "password": "StudentDemo!2026",
        "role": "student",
        "full_name": "Demo Student One",
    },
    {
        "username": "student2",
        "email": "student2@example.edu",
        "password": "StudentTwo!2026",
        "role": "student",
        "full_name": "Demo Student Two",
    },
    {
        "username": "lecturer1",
        "email": "lecturer1@example.edu",
        "password": "LecturerDemo!2026",
        "role": "lecturer",
        "full_name": "Demo Lecturer",
    },
]


def main() -> None:
    connection = mysql.connector.connect(
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", "3306")),
        user=os.getenv("DB_USER", "portal_user"),
        password=os.getenv("DB_PASSWORD", ""),
        database=os.getenv("DB_NAME", "student_portal_secure"),
        charset="utf8mb4",
        use_unicode=True,
        autocommit=False,
    )
    cursor = connection.cursor(dictionary=True, buffered=True)

    try:
        for user in DEMO_USERS:
            cursor.execute(
                """
                INSERT INTO users
                    (username, email, password_hash, role, status)
                VALUES (%s, %s, %s, %s, 'active')
                ON DUPLICATE KEY UPDATE
                    email = VALUES(email),
                    password_hash = VALUES(password_hash),
                    role = VALUES(role),
                    status = 'active'
                """,
                (
                    user["username"],
                    user["email"],
                    generate_password_hash(user["password"]),
                    user["role"],
                ),
            )
            cursor.execute(
                "SELECT id FROM users WHERE username = %s",
                (user["username"],),
            )
            user_id = cursor.fetchone()["id"]
            cursor.execute(
                """
                INSERT INTO profiles (user_id, full_name)
                VALUES (%s, %s)
                ON DUPLICATE KEY UPDATE full_name = VALUES(full_name)
                """,
                (user_id, user["full_name"]),
            )

        cursor.execute(
            """
            INSERT INTO courses (code, name)
            VALUES ('SEC301', 'Advanced Software Security')
            ON DUPLICATE KEY UPDATE name = VALUES(name)
            """
        )
        cursor.execute("SELECT id FROM courses WHERE code = 'SEC301'")
        course_id = cursor.fetchone()["id"]

        cursor.execute("SELECT id FROM users WHERE username = 'lecturer1'")
        lecturer_id = cursor.fetchone()["id"]
        cursor.execute(
            """
            INSERT IGNORE INTO lecturer_courses (lecturer_id, course_id)
            VALUES (%s, %s)
            """,
            (lecturer_id, course_id),
        )

        for username in ("student1", "student2"):
            cursor.execute("SELECT id FROM users WHERE username = %s", (username,))
            student_id = cursor.fetchone()["id"]
            cursor.execute(
                """
                INSERT IGNORE INTO enrollments (student_id, course_id)
                VALUES (%s, %s)
                """,
                (student_id, course_id),
            )

        connection.commit()
    finally:
        cursor.close()
        connection.close()

    print("Demo data created.")
    for user in DEMO_USERS:
        print(f"  {user['role']}: {user['username']} / {user['password']}")
    print("These credentials are for the local lab only. Do not use them in production.")


if __name__ == "__main__":
    main()
