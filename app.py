from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash, abort
)

import sqlite3
import os
import re
import secrets
import hmac
import uuid
from datetime import datetime, timezone

from functools import wraps
from datetime import timedelta

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from werkzeug.utils import secure_filename

from PIL import Image, UnidentifiedImageError


# ==========================================
# FLASK APPLICATION CONFIGURATION
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.environ.get(
    "DATABASE_PATH",
    os.path.join(BASE_DIR, "database.db")
)

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "development-only-change-this-secret"
)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)


# ==========================================
# CSRF PROTECTION
# ==========================================

def generate_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)

    return session["_csrf_token"]


@app.context_processor
def inject_csrf_token():
    return {
        "csrf_token": generate_csrf_token
    }


@app.before_request
def protect_post_requests():

    if request.method == "POST":

        expected_token = session.get("_csrf_token")
        submitted_token = request.form.get("csrf_token")

        if (
            not expected_token
            or not submitted_token
            or not hmac.compare_digest(
                expected_token,
                submitted_token
            )
        ):
            abort(400, description="Invalid CSRF token.")


# ==========================================
# IMAGE UPLOAD SETTINGS
# ==========================================

UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")

ALLOWED_IMAGE_EXTENSIONS = {
    "png", "jpg", "jpeg", "webp"
}

ALLOWED_DOCUMENT_EXTENSIONS = {
    "pdf", "txt"
}

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def allowed_image(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in ALLOWED_IMAGE_EXTENSIONS
    )


def allowed_document(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in ALLOWED_DOCUMENT_EXTENSIONS
    )


def valid_image_file(file):

    try:
        file.stream.seek(0)

        image = Image.open(file.stream)

        if image.format not in ["PNG", "JPEG", "WEBP"]:
            return False

        image.verify()

        file.stream.seek(0)

        return True

    except (
        UnidentifiedImageError,
        OSError,
        ValueError
    ):
        return False


# ==========================================
# DATABASE CONNECTION
# ==========================================

def get_db_connection():

    database_folder = os.path.dirname(DATABASE_PATH)
    if database_folder:
        os.makedirs(database_folder, exist_ok=True)

    conn = sqlite3.connect(DATABASE_PATH, timeout=15)

    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA foreign_keys = ON")

    return conn


# ==========================================
# CREATE DATABASE TABLES
# ==========================================

def create_tables():

    conn = get_db_connection()

    # Students table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'student'
        )
    """)

# Check students table columns
    student_columns = [
        row["name"]
        for row in conn.execute(
            "PRAGMA table_info(students)"
        ).fetchall()
    ]

    # Add account activation status if missing
    if "is_active" not in student_columns:

        conn.execute("""
            ALTER TABLE students
            ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1
        """)

    # Add a unique university Hall Ticket Number for student identity.
    if "hall_ticket" not in student_columns:
        conn.execute("""
            ALTER TABLE students
            ADD COLUMN hall_ticket TEXT
        """)
        student_columns.append("hall_ticket")

    if "hall_ticket_verified" not in student_columns:
        conn.execute("""
            ALTER TABLE students
            ADD COLUMN hall_ticket_verified INTEGER NOT NULL DEFAULT 0
        """)

    # Prevent the same normalized Hall Ticket Number being used by
    # more than one student account. Existing accounts remain intact;
    # an administrator can assign their hall ticket from Edit Student.
    conn.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS unique_student_hall_ticket
        ON students(upper(trim(hall_ticket)))
        WHERE hall_ticket IS NOT NULL
          AND trim(hall_ticket) != ''
          AND role = 'student'
    """)

    # Enforce case-insensitive, whitespace-normalized email uniqueness.
    conn.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS unique_normalized_student_email
        ON students(lower(trim(email)))
    """)

    # Candidates table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS candidates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            position TEXT NOT NULL,
            department TEXT,
            manifesto TEXT,
            image TEXT
        )
    """)

    # Votes table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS votes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            candidate_id INTEGER NOT NULL,
            UNIQUE(student_id, candidate_id),
            FOREIGN KEY(student_id) REFERENCES students(id),
            FOREIGN KEY(candidate_id) REFERENCES candidates(id)
        )
    """)

    # Check votes table columns
    columns = [
        row["name"]
        for row in conn.execute(
            "PRAGMA table_info(votes)"
        ).fetchall()
    ]

    # Add election_position if it does not exist
    if "election_position" not in columns:

        conn.execute("""
            ALTER TABLE votes
            ADD COLUMN election_position TEXT
        """)

        # Preserve existing vote positions
        conn.execute("""
            UPDATE votes
            SET election_position = (
                SELECT lower(trim(position))
                FROM candidates
                WHERE candidates.id = votes.candidate_id
            )
        """)

    # Check duplicate votes for the same position
    duplicates = conn.execute("""
        SELECT student_id, election_position,
               COUNT(*) AS total
        FROM votes
        WHERE election_position IS NOT NULL
        GROUP BY student_id, election_position
        HAVING COUNT(*) > 1
    """).fetchall()

    if duplicates:

        conn.close()

        raise RuntimeError(
            "Existing database has multiple votes for "
            "the same student and position. "
            "Review old votes before continuing."
        )

    # Prevent multiple votes per student per position
    conn.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        unique_student_position_vote
        ON votes(student_id, election_position)
    """)

    # Election settings table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS election_settings (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             results_published INTEGER DEFAULT 0,
             voting_open INTEGER DEFAULT 0
         )
    """)

    # Check election_settings columns
    settings_columns = [
        row["name"]
        for row in conn.execute(
            "PRAGMA table_info(election_settings)"
        ).fetchall()
    ]

    # Add voting_open if it does not exist
    if "voting_open" not in settings_columns:

        conn.execute("""
            ALTER TABLE election_settings
            ADD COLUMN voting_open INTEGER DEFAULT 0
        """)

    # Insert default election settings
    conn.execute("""
        INSERT OR IGNORE INTO election_settings
        (id, results_published)
        VALUES (1, 0)
    """)

    conn.commit()
    conn.close()

# ==========================================
# STUDENT LOGIN PROTECTION
# ==========================================

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if session.get("student_role") != "student":

            flash(
                "Please login as a student.",
                "error"
            )

            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# ==========================================
# ADMIN LOGIN PROTECTION
# ==========================================

def admin_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if session.get("admin_id") is None:

            flash(
                "Administrator login required.",
                "error"
            )

            return redirect(url_for("admin_login"))

        return function(*args, **kwargs)

    return wrapper


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def index():

    return render_template("index.html")


# ==========================================
# STUDENT REGISTRATION
# ==========================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form.get(
            "name", ""
        ).strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        hall_ticket = request.form.get(
            "hall_ticket", ""
        ).strip().upper()

        password = request.form.get("password", "")

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if (
            not name
            or not email
            or not hall_ticket
            or not password
            or not confirm_password
        ):

            flash(
                "Please fill in all fields, including your Hall Ticket Number.",
                "error"
            )

        elif len(hall_ticket) > 40 or not re.fullmatch(r"[A-Z0-9/-]+", hall_ticket):

            flash(
                "Enter a valid Hall Ticket Number using letters, numbers, / or -.",
                "error"
            )

        elif "@" not in email or "." not in email:

            flash(
                "Enter a valid email address.",
                "error"
            )

        elif len(password) < 8:

            flash(
                "Password must contain at least 8 characters.",
                "error"
            )

        elif password != confirm_password:

            flash(
                "Passwords do not match.",
                "error"
            )

        else:

            hashed_password = generate_password_hash(
                password
            )

            conn = get_db_connection()

            try:

                conn.execute("""
                    INSERT INTO students
                    (name, email, password, role, hall_ticket)
                    VALUES (?, ?, ?, 'student', ?)
                """, (
                    name,
                    email,
                    hashed_password,
                    hall_ticket
                ))

                conn.commit()

                flash(
                    "Registration successful! Please login.",
                    "success"
                )

                return redirect(url_for("login"))

            except sqlite3.IntegrityError:

                existing_ticket = conn.execute("""
                    SELECT id FROM students
                    WHERE role = 'student'
                      AND upper(trim(coalesce(hall_ticket, ''))) = ?
                """, (hall_ticket,)).fetchone()

                if existing_ticket:
                    flash(
                        "This Hall Ticket Number is already registered. Only one account is allowed per student.",
                        "error"
                    )
                else:
                    flash(
                        "This Gmail address is already registered.",
                        "error"
                    )

            finally:
                conn.close()

    return render_template("register.html")

    # ==========================================
# EDIT STUDENT DETAILS
# ==========================================

@app.route("/edit-student/<int:student_id>", methods=["GET", "POST"])
@admin_required
def edit_student(student_id):

    conn = get_db_connection()

    try:
        student = conn.execute("""
            SELECT id, name, email, role, hall_ticket, hall_ticket_verified
            FROM students
            WHERE id = ?
        """, (student_id,)).fetchone()

        if student is None or student["role"] != "student":
            flash("Student not found.", "error")
            return redirect(url_for("admin_dashboard"))

        if request.method == "POST":

            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            hall_ticket = request.form.get("hall_ticket", "").strip().upper()
            hall_ticket_verified = 1 if request.form.get("verify_hall_ticket") == "1" else 0

            if not name or not email or not hall_ticket:
                flash("Name, email and Hall Ticket Number are required.", "error")

            elif "@" not in email or "." not in email:
                flash("Enter a valid email address.", "error")

            elif len(hall_ticket) > 40 or not re.fullmatch(r"[A-Z0-9/-]+", hall_ticket):
                flash("Enter a valid Hall Ticket Number.", "error")

            else:
                existing_email = conn.execute("""
                    SELECT id FROM students
                    WHERE email = ? AND id != ?
                """, (email, student_id)).fetchone()

                if existing_email:
                    flash("This email is already registered.", "error")

                else:
                    existing_ticket = conn.execute("""
                        SELECT id FROM students
                        WHERE role = 'student'
                          AND upper(trim(coalesce(hall_ticket, ''))) = ?
                          AND id != ?
                    """, (hall_ticket, student_id)).fetchone()

                    if existing_ticket:
                        flash("This Hall Ticket Number is already assigned to another student.", "error")
                        return render_template("edit_student.html", student=student)

                    existing_votes = conn.execute("""
                        SELECT COUNT(*) FROM votes WHERE student_id = ?
                    """, (student_id,)).fetchone()[0]

                    current_ticket = (student["hall_ticket"] or "").strip().upper()
                    if existing_votes > 0 and current_ticket and (
                        hall_ticket != current_ticket or
                        hall_ticket_verified != student["hall_ticket_verified"]
                    ):
                        flash("This student already has voting records. Their verified Hall Ticket Number and verification status cannot be changed.", "error")
                        return render_template("edit_student.html", student=student)

                    conn.execute("""
                        UPDATE students
                        SET name = ?, email = ?, hall_ticket = ?, hall_ticket_verified = ?
                        WHERE id = ?
                    """, (name, email, hall_ticket, hall_ticket_verified, student_id))

                    conn.commit()

                    flash("Student details updated successfully!", "success")
                    return redirect(url_for("admin_dashboard"))

        return render_template("edit_student.html", student=student)

    except sqlite3.IntegrityError:
        conn.rollback()
        flash("That Gmail address or Hall Ticket Number is already in use.", "error")
        return redirect(url_for("edit_student", student_id=student_id))
    except sqlite3.Error:
        conn.rollback()
        flash("Database error. Please try again.", "error")
        return redirect(url_for("admin_dashboard"))

    finally:
        conn.close()

    # ==========================================
# DELETE REGISTERED STUDENT (ADMIN ONLY)
# ==========================================

@app.route("/admin/delete-student/<int:student_id>", methods=["POST"])
@admin_required
def delete_student(student_id):

    conn = get_db_connection()

    try:

        # Check whether student exists
        student = conn.execute("""
            SELECT id, name, role
            FROM students
            WHERE id = ?
        """, (student_id,)).fetchone()

        if student is None or student["role"] != "student":

            flash(
                "Student not found.",
                "error"
            )

            return redirect(url_for("admin_dashboard"))

        # Check whether student has already voted
        vote_count = conn.execute("""
            SELECT COUNT(*)
            FROM votes
            WHERE student_id = ?
        """, (student_id,)).fetchone()[0]

        # Protect existing voting records
        if vote_count > 0:

            flash(
                "Cannot delete this student because they have already voted.",
                "error"
            )

            return redirect(url_for("admin_dashboard"))

        # Delete student who has not voted
        conn.execute("""
            DELETE FROM students
            WHERE id = ?
        """, (student_id,))

        conn.commit()

        flash(
            "Student deleted successfully.",
            "success"
        )

    except sqlite3.Error:

        conn.rollback()

        flash(
            "Unable to delete student. Please try again.",
            "error"
        )

    finally:

        conn.close()

    return redirect(url_for("admin_dashboard"))


# ==========================================
# STUDENT LOGIN
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get("password", "")

        conn = get_db_connection()

        student = conn.execute("""
            SELECT *
            FROM students
            WHERE email = ?
        """, (email,)).fetchone()

        conn.close()

        if (
            student
            and student["role"] == "student"
            and student["is_active"] == 1
            and check_password_hash(
                student["password"],
                password
            )
        ):

            session.clear()

            session.permanent = True

            session["student_id"] = student["id"]
            session["student_name"] = student["name"]
            session["student_role"] = "student"

            flash(
                "Login successful!",
                "success"
            )

            return redirect(url_for("dashboard"))

        flash(
            "Invalid student email or password.",
            "error"
        )

    return render_template("login.html")


# ==========================================
# STUDENT DASHBOARD
# ==========================================

@app.route("/dashboard")
@login_required
def dashboard():

    return render_template(
        "dashboard.html",
        student_name=session.get("student_name")
    )


# ==========================================
# STUDENT LOGOUT
# ==========================================

@app.route("/logout")
@login_required
def logout():

    session.clear()

    flash(
        "You have logged out successfully.",
        "success"
    )

    return redirect(url_for("index"))


# ==========================================
# ADMIN LOGIN
# ==========================================

@app.route("/admin-login", methods=["GET", "POST"])
def admin_login():

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get("password", "")

        conn = get_db_connection()

        admin = conn.execute("""
            SELECT *
            FROM students
            WHERE email = ? AND role = 'admin'
        """, (email,)).fetchone()

        conn.close()

        if (
            admin
            and admin["is_active"] == 1
            and check_password_hash(
                admin["password"],
                password
            )
        ):

            session.clear()

            session.permanent = True

            session["admin_id"] = admin["id"]
            session["admin_name"] = admin["name"]

            flash(
                "Admin login successful!",
                "success"
            )

            return redirect(
                url_for("admin_dashboard")
            )

        flash(
            "Invalid administrator email or password.",
            "error"
        )

    return render_template("admin_login.html")

    # ==========================================
# EDIT ADMIN PROFILE
# ==========================================

@app.route("/edit-admin-profile", methods=["GET", "POST"])
@admin_required
def edit_admin_profile():

    admin_id = session.get("admin_id")

    conn = get_db_connection()

    admin = conn.execute("""
        SELECT *
        FROM students
        WHERE id = ? AND role = 'admin'
    """, (admin_id,)).fetchone()

    if admin is None:
        conn.close()
        session.clear()
        flash("Admin account not found.", "error")
        return redirect(url_for("admin_login"))

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        current_password = request.form.get(
            "current_password", ""
        )

        new_password = request.form.get(
            "new_password", ""
        )

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        if not email:
            flash("Email address is required.", "error")

        elif not check_password_hash(
            admin["password"], current_password
        ):
            flash("Current password is incorrect.", "error")

        elif new_password and new_password != confirm_password:
            flash("New passwords do not match.", "error")

        elif new_password and len(new_password) < 8:
            flash("Password must be at least 8 characters.", "error")

        else:
            try:
                if new_password:
                    hashed_password = generate_password_hash(
                        new_password
                    )

                    conn.execute("""
                        UPDATE students
                        SET email = ?, password = ?
                        WHERE id = ? AND role = 'admin'
                    """, (email, hashed_password, admin_id))

                else:
                    conn.execute("""
                        UPDATE students
                        SET email = ?
                        WHERE id = ? AND role = 'admin'
                    """, (email, admin_id))

                conn.commit()

                flash("Admin profile updated successfully!", "success")

                conn.close()

                return redirect(url_for("admin_dashboard"))

            except sqlite3.IntegrityError:
                flash("This email address is already registered.", "error")

    conn.close()

    return render_template(
        "edit_admin.html",
        admin=admin
    )


# ==========================================
# ADMIN DASHBOARD
# ==========================================

@app.route("/admin-dashboard")
@admin_required
def admin_dashboard():

    conn = get_db_connection()

    # Count total registered students
    total_students = conn.execute("""
        SELECT COUNT(*)
        FROM students
        WHERE role = 'student'
    """).fetchone()[0]

    # Count total candidates
    total_candidates = conn.execute("""
        SELECT COUNT(*)
        FROM candidates
    """).fetchone()[0]

    # Count total votes
    total_votes = conn.execute("""
        SELECT COUNT(*)
        FROM votes
    """).fetchone()[0]

    # Get current voting status
    voting_status = conn.execute("""
        SELECT voting_open
        FROM election_settings
        WHERE id = 1
    """).fetchone()

    voting_open = (
        voting_status["voting_open"] == 1
        if voting_status else False
    )

    # Get registered students
    students = conn.execute("""
        SELECT id, name, email, hall_ticket, hall_ticket_verified
        FROM students
        WHERE role = 'student'
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "admin_dashboard.html",
        admin_name=session.get("admin_name"),
        total_students=total_students,
        total_candidates=total_candidates,
        total_votes=total_votes,
        students=students,
        voting_open=voting_open
    )

# ==========================================
# ADMIN VOTING CONTROLS
# ==========================================

@app.route(
    "/admin/voting-control",
    methods=["POST"]
)
@admin_required
def voting_control():

    action = request.form.get("action")

    conn = get_db_connection()

    try:

        if action == "open":

            conn.execute("""
                UPDATE election_settings
                SET voting_open = 1
                WHERE id = 1
            """)

            conn.commit()

            flash(
                "Voting has been opened successfully!",
                "success"
            )

        elif action == "close":

            conn.execute("""
                UPDATE election_settings
                SET voting_open = 0
                WHERE id = 1
            """)

            conn.commit()

            flash(
                "Voting has been closed successfully!",
                "success"
            )

        else:

            flash(
                "Invalid voting control action.",
                "error"
            )

    except Exception:

        conn.rollback()

        flash(
            "Unable to update voting status. Please try again.",
            "error"
        )

        app.logger.exception("Voting control error")

    finally:

        conn.close()

    return redirect(
        url_for("admin_dashboard")
    )

# ==========================================
# MANAGE CANDIDATES - ADD AND VIEW
# ==========================================

@app.route(
    "/admin/candidates",
    methods=["GET", "POST"]
)
@admin_required
def manage_candidates():

    if request.method == "POST":

        name = request.form.get(
            "name", ""
        ).strip()

        position = request.form.get(
            "position", ""
        ).strip()

        department = request.form.get(
            "department", ""
        ).strip()

        manifesto = request.form.get(
            "manifesto", ""
        ).strip()

        photo = request.files.get("image")

        filename = None

        if not name or not position:

            flash(
                "Candidate name and position are required.",
                "error"
            )

        elif photo and photo.filename:

            if (
                not allowed_image(photo.filename)
                or not valid_image_file(photo)
            ):

                flash(
                    "Please upload a valid PNG, JPG, JPEG or WEBP image.",
                    "error"
                )

                return redirect(
                    url_for("manage_candidates")
                )

            original_filename = secure_filename(
                photo.filename
            )

            extension = original_filename.rsplit(
                ".", 1
            )[1].lower()

            filename = uuid.uuid4().hex + "." + extension

            photo.save(
                os.path.join(
                    app.config["UPLOAD_FOLDER"],
                    filename
                )
            )

        if name and position and (
            not photo
            or not photo.filename
            or filename
        ):

            conn = get_db_connection()

            conn.execute("""
                INSERT INTO candidates
                (name, position, department, manifesto, image)
                VALUES (?, ?, ?, ?, ?)
            """, (
                name,
                position,
                department,
                manifesto,
                filename
            ))

            conn.commit()
            conn.close()

            flash(
                "Candidate added successfully!",
                "success"
            )

        return redirect(
            url_for("manage_candidates")
        )

    conn = get_db_connection()

    candidates = conn.execute("""
        SELECT *
        FROM candidates
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "manage_candidates.html",
        candidates=candidates
    )


# ==========================================
# EDIT CANDIDATE
# ==========================================

@app.route(
    "/admin/edit-candidate/<int:candidate_id>",
    methods=["GET", "POST"]
)
@admin_required
def edit_candidate(candidate_id):

    conn = get_db_connection()

    candidate = conn.execute("""
        SELECT *
        FROM candidates
        WHERE id = ?
    """, (candidate_id,)).fetchone()

    if candidate is None:

        conn.close()

        flash(
            "Candidate not found.",
            "error"
        )

        return redirect(
            url_for("manage_candidates")
        )

    if request.method == "POST":

        name = request.form.get(
            "name", ""
        ).strip()

        position = request.form.get(
            "position", ""
        ).strip()

        department = request.form.get(
            "department", ""
        ).strip()

        manifesto = request.form.get(
            "manifesto", ""
        ).strip()

        if not name or not position:

            conn.close()

            flash(
                "Name and position are required.",
                "error"
            )

            return redirect(
                url_for(
                    "edit_candidate",
                    candidate_id=candidate_id
                )
            )

        votes_for_candidate = conn.execute("""
            SELECT COUNT(*) FROM votes WHERE candidate_id = ?
        """, (candidate_id,)).fetchone()[0]

        if (votes_for_candidate > 0 and
                position.strip().lower() != candidate["position"].strip().lower()):
            conn.close()
            flash("This candidate already has votes. Their election position cannot be changed.", "error")
            return redirect(url_for("edit_candidate", candidate_id=candidate_id))

        filename = candidate["image"]

        photo = request.files.get("image")

        if photo and photo.filename:

            if (
                not allowed_image(photo.filename)
                or not valid_image_file(photo)
            ):

                conn.close()

                flash(
                    "Please upload a valid PNG, JPG, JPEG or WEBP image.",
                    "error"
                )

                return redirect(
                    url_for(
                        "edit_candidate",
                        candidate_id=candidate_id
                    )
                )

            original_filename = secure_filename(
                photo.filename
            )

            extension = original_filename.rsplit(
                ".", 1
            )[1].lower()

            filename = uuid.uuid4().hex + "." + extension

            photo.save(
                os.path.join(
                    app.config["UPLOAD_FOLDER"],
                    filename
                )
            )

        conn.execute("""
            UPDATE candidates
            SET name = ?,
                position = ?,
                department = ?,
                manifesto = ?,
                image = ?
            WHERE id = ?
        """, (
            name,
            position,
            department,
            manifesto,
            filename,
            candidate_id
        ))

        conn.commit()
        conn.close()

        flash(
            "Candidate updated successfully!",
            "success"
        )

        return redirect(
            url_for("manage_candidates")
        )

    conn.close()

    return render_template(
        "edit_candidates.html",
        candidate=candidate
    )


# ==========================================
# DELETE CANDIDATE
# ==========================================

@app.route(
    "/admin/delete-candidate/<int:candidate_id>",
    methods=["POST"]
)
@admin_required
def delete_candidate(candidate_id):

    conn = get_db_connection()

    try:
        candidate = conn.execute("""
            SELECT id, name, image
            FROM candidates
            WHERE id = ?
        """, (candidate_id,)).fetchone()

        if candidate is None:
            flash("Candidate not found.", "error")
            return redirect(url_for("manage_candidates"))

        vote_count = conn.execute("""
            SELECT COUNT(*) FROM votes WHERE candidate_id = ?
        """, (candidate_id,)).fetchone()[0]

        if vote_count > 0:
            flash("This candidate has received votes and cannot be deleted. This protects the election records.", "error")
            return redirect(url_for("manage_candidates"))

        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM candidates WHERE id = ?", (candidate_id,))
        conn.commit()

        if candidate["image"]:
            image_path = os.path.join(
                app.config["UPLOAD_FOLDER"], candidate["image"]
            )
            if os.path.isfile(image_path):
                os.remove(image_path)

        flash("Candidate deleted successfully.", "success")

    except Exception:
        conn.rollback()
        app.logger.exception("Candidate deletion error")
        flash("Unable to delete candidate. Please try again.", "error")

    finally:
        conn.close()

    return redirect(url_for("manage_candidates"))


# ==========================================
# ADMIN LOGOUT
# ==========================================

@app.route("/admin-logout")
@admin_required
def admin_logout():

    session.clear()

    flash(
        "Administrator logged out successfully.",
        "success"
    )
    
    return redirect(url_for("index"))

# ==========================================
# STUDENT ONLINE VOTING
# ==========================================

@app.route(
    "/vote/<int:candidate_id>",
    methods=["POST"]
)
@login_required
def vote(candidate_id):

    student_id = session["student_id"]

    conn = get_db_connection()

    try:

        voter = conn.execute("""
            SELECT hall_ticket, hall_ticket_verified, is_active
            FROM students
            WHERE id = ? AND role = 'student'
        """, (student_id,)).fetchone()

        if voter is None or voter["is_active"] != 1:
            flash("Your student account is unavailable. Contact the administrator.", "error")
            return redirect(url_for("dashboard"))

        if not voter["hall_ticket"] or not voter["hall_ticket"].strip():
            flash("Your Hall Ticket Number has not been recorded. Contact the administrator before voting.", "error")
            return redirect(url_for("dashboard"))

        if voter["hall_ticket_verified"] != 1:
            flash("Your Hall Ticket Number is waiting for administrator verification. You cannot vote until it is verified.", "error")
            return redirect(url_for("dashboard"))

        # Check whether voting is open
        election = conn.execute("""
            SELECT voting_open
            FROM election_settings
            WHERE id = 1
        """).fetchone()

        if election is None or election["voting_open"] != 1:

            flash(
                "Voting is currently closed.",
                "error"
            )

            return redirect(url_for("candidates"))

        # Prevent simultaneous duplicate votes
        conn.execute("BEGIN IMMEDIATE")

        # Check candidate
        candidate = conn.execute("""
            SELECT id, name, position
            FROM candidates
            WHERE id = ?
        """, (candidate_id,)).fetchone()

        if candidate is None:

            conn.rollback()

            flash("Candidate not found.", "error")

        else:

            position_key = (
                candidate["position"].strip().lower()
            )

            # Check previous vote
            existing_vote = conn.execute("""
                SELECT id
                FROM votes
                WHERE student_id = ?
                AND election_position = ?
            """, (
                student_id,
                position_key
            )).fetchone()

            if existing_vote:

                conn.rollback()

                flash(
                    "You have already voted for this position.",
                    "error"
                )

            else:

                conn.execute("""
                    INSERT INTO votes
                    (student_id, candidate_id, election_position)
                    VALUES (?, ?, ?)
                """, (
                    student_id,
                    candidate_id,
                    position_key
                ))

                conn.commit()

                flash(
                    "Your vote has been submitted successfully!",
                    "success"
                )

    except sqlite3.IntegrityError:

        conn.rollback()

        flash(
            "Duplicate voting is not allowed.",
            "error"
        )

    except Exception:

        conn.rollback()

        flash(
            "Something went wrong. Please try again.",
            "error"
        )

        app.logger.exception("Voting error")

    finally:

        conn.close()

    return redirect(url_for("candidates"))

# ==========================================
# STUDENT CANDIDATE PROFILES
# ==========================================

@app.route("/candidates")
@login_required
def candidates():

    student_id = session["student_id"]

    conn = get_db_connection()

    candidates = conn.execute("""
        SELECT
            c.*,

            EXISTS (
                SELECT 1
                FROM votes v
                WHERE v.student_id = ?
                AND v.election_position =
                    lower(trim(c.position))
            ) AS has_voted

        FROM candidates c

        ORDER BY c.position, c.name

    """, (student_id,)).fetchall()

    conn.close()

    return render_template(
        "candidates.html",
        candidates=candidates
    )



# ==========================================
# ADMIN: CHECK INDIVIDUAL CANDIDATE VOTES
# ==========================================

@app.route("/admin/vote-check")
@admin_required
def vote_check():

    conn = get_db_connection()

    results = conn.execute("""
        SELECT
            c.id,
            c.name,
            c.position,
            COUNT(v.id) AS total_votes

        FROM candidates c

        LEFT JOIN votes v
            ON c.id = v.candidate_id

        GROUP BY c.id, c.name, c.position

        ORDER BY c.position, c.name
    """).fetchall()

    conn.close()

    return render_template(
        "vote_check.html",
        results=results
    )


# ==========================================
# ELECTION RESULTS CALCULATION
# ==========================================

def calculate_election_results(conn):

    # Get every candidate and their vote count
    rows = conn.execute("""
        SELECT
            c.id,
            c.name,
            c.position,
            c.department,
            c.image,
            COUNT(v.id) AS vote_count

        FROM candidates c

        LEFT JOIN votes v
            ON v.candidate_id = c.id

        GROUP BY
            c.id,
            c.name,
            c.position,
            c.department,
            c.image

        ORDER BY lower(trim(c.position)), c.name
    """).fetchall()

    positions = {}

    # Organize candidates position-wise
    for row in rows:

        position_key = row["position"].strip().lower()

        if position_key not in positions:

            positions[position_key] = {
                "position": row["position"].strip(),
                "candidates": [],
                "total_votes": 0,
                "winner_names": [],
                "status": ""
            }

        vote_count = row["vote_count"]

        # Create candidate record only once
        candidate = {
            "id": row["id"],
            "name": row["name"],
            "position": row["position"],
            "department": row["department"],
            "image": row["image"],
            "vote_count": vote_count,
            "percentage": 0
        }

        positions[position_key]["candidates"].append(candidate)

        positions[position_key]["total_votes"] += vote_count

    # Calculate percentages and winners
    for group in positions.values():

        total_votes = group["total_votes"]

        if total_votes == 0:

            group["status"] = "No votes yet"
            group["winner_names"] = []

        else:

            # Calculate candidate percentages
            for candidate in group["candidates"]:

                candidate["percentage"] = round(
                    candidate["vote_count"] * 100 / total_votes,
                    1
                )

            # Find highest votes
            highest_votes = max(
                candidate["vote_count"]
                for candidate in group["candidates"]
            )

            # Identify winner or tied candidates
            winners = [
                candidate["name"]
                for candidate in group["candidates"]
                if candidate["vote_count"] == highest_votes
            ]

            group["winner_names"] = winners

            if len(winners) == 1:

                group["status"] = "Winner"

            else:

                group["status"] = "Tie"

    return list(positions.values())


# ==========================================
# ADMIN ELECTION RESULTS MANAGEMENT
# ==========================================

@app.route(
    "/admin/results",
    methods=["GET", "POST"]
)
@admin_required
def admin_results():

    conn = get_db_connection()

    if request.method == "POST":

        action = request.form.get("action")

        if action == "publish":

            conn.execute("""
            UPDATE election_settings
                SET results_published = 1
                WHERE id = 1
            """)

            conn.commit()

            flash(
                "Election results published successfully!",
                "success"
            )

        elif action == "hide":

            conn.execute("""
                UPDATE election_settings
                SET results_published = 0
                WHERE id = 1
            """)

            conn.commit()

            flash(
                "Election results are now hidden.",
                "success"
            )

        conn.close()

        return redirect(
            url_for("admin_results")
        )

    results = calculate_election_results(conn)

    settings = conn.execute("""
        SELECT results_published
        FROM election_settings
        WHERE id = 1
    """).fetchone()

    published = bool(settings["results_published"])

    total_votes = conn.execute("""
        SELECT COUNT(*) AS total
        FROM votes
    """).fetchone()["total"]

    total_candidates = conn.execute("""
        SELECT COUNT(*) AS total
        FROM candidates
    """).fetchone()["total"]

    conn.close()

    return render_template(
        "admin_results.html",
        results=results,
        published=published,
        total_votes=total_votes,
        total_candidates=total_candidates
    )

    # ==========================================
# STUDENT PUBLISHED RESULTS
# ==========================================

@app.route("/results")
@login_required
def student_results():

    conn = get_db_connection()

    settings = conn.execute("""
        SELECT results_published
        FROM election_settings
        WHERE id = 1
    """).fetchone()

    published = bool(settings["results_published"])

    if not published:

        conn.close()

        flash(
            "Election results have not been published yet.",
            "info"
        )

        return redirect(
            url_for("dashboard")
        )

    results = calculate_election_results(conn)

    conn.close()

    return render_template(
        "results.html",
        results=results
    )

# ==========================================
# TEST ROUTE
# ==========================================

@app.route("/test")
def test():

    return (
        "College Election Management System "
        "is Running Successfully!"
    )


# ==========================================
# RUN APPLICATION
# ==========================================

# Initialize/migrate the database on startup, including WSGI deployments.
create_tables()

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "5000")),
        debug=os.environ.get("FLASK_DEBUG", "0") == "1"
    )