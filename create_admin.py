import os
import sqlite3
from werkzeug.security import generate_password_hash
from getpass import getpass

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "database.db")

if not os.path.isfile(DATABASE_PATH):
    raise SystemExit("Original database not found!")

name = input("Enter Admin Name: ").strip()
email = input("Enter Admin Email: ").strip().lower()
password = getpass("Enter Admin Password: ")

if not name or not email or len(password) < 8:
    raise SystemExit(
        "Name and email are required. Password must have at least 8 characters."
    )

conn = sqlite3.connect(DATABASE_PATH)

try:
    existing = conn.execute(
        "SELECT id FROM students WHERE lower(trim(email)) = ?",
        (email,)
    ).fetchone()

    if existing:
        raise SystemExit(
            "This email already exists. Choose another email."
        )

    hashed_password = generate_password_hash(password)

    columns = [
        row[1] for row in
        conn.execute("PRAGMA table_info(students)").fetchall()
    ]

    if "is_active" in columns:
        conn.execute("""
            INSERT INTO students
            (name, email, password, role, is_active)
            VALUES (?, ?, ?, 'admin', 1)
        """, (name, email, hashed_password))
    else:
        conn.execute("""
            INSERT INTO students
            (name, email, password, role)
            VALUES (?, ?, ?, 'admin')
        """, (name, email, hashed_password))

    conn.commit()
    print("\nAdmin account created successfully!")

except Exception:
    conn.rollback()
    raise

finally:
    conn.close()