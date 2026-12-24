import sqlite3
import os

# Connect to database in read-only mode
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.path.join(BASE_DIR, "database.db")
conn = sqlite3.connect(
    f"file:{DATABASE_PATH}?mode=ro",
    uri=True
)

cursor = conn.cursor()

print("\n===== DATABASE VERIFICATION =====")

# Display all tables
cursor.execute("""
    SELECT name
    FROM sqlite_master
    WHERE type = 'table'
    ORDER BY name
""")

tables = cursor.fetchall()

print("\nDATABASE TABLES:")

for table in tables:
    print("-", table[0])

# Display columns and record counts
for table in tables:

    table_name = table[0]

    print("\n--------------------------")
    print("TABLE:", table_name)

    cursor.execute(
        f'PRAGMA table_info("{table_name}")'
    )

    columns = cursor.fetchall()

    print("COLUMNS:")

    for column in columns:
        print("-", column[1])

    cursor.execute(
        f'SELECT COUNT(*) FROM "{table_name}"'
    )

    count = cursor.fetchone()[0]

    print("TOTAL RECORDS:", count)

print("\n===== VERIFICATION COMPLETED =====")

print("\n===== STUDENT RECORDS =====")

cursor.execute("""
    SELECT id, name, email, role, hall_ticket, hall_ticket_verified
    FROM students
""")

for student in cursor.fetchall():
    print(
        "ID:", student[0],
        "| Name:", student[1],
        "| Email:", student[2],
        "| Role:", student[3],
        "| Hall Ticket:", student[4] or "Not assigned",
        "| Hall Ticket Verified:", bool(student[5])
    )


print("\n===== CANDIDATE RECORDS =====")

cursor.execute("""
    SELECT id, name, position, department
    FROM candidates
""")

for candidate in cursor.fetchall():
    print(
        "ID:", candidate[0],
        "| Name:", candidate[1],
        "| Position:", candidate[2],
        "| Department:", candidate[3]
    )


print("\n===== VOTING RECORDS =====")

cursor.execute("""
    SELECT
        v.id,
        s.name,
        c.name,
        v.election_position
    FROM votes v
    JOIN students s ON v.student_id = s.id
    JOIN candidates c ON v.candidate_id = c.id
""")

for vote in cursor.fetchall():
    print(
        "Vote ID:", vote[0],
        "| Student:", vote[1],
        "| Candidate:", vote[2],
        "| Position:", vote[3]
    )


print("\n===== ELECTION SETTINGS =====")

cursor.execute("""
    SELECT id, results_published, voting_open
    FROM election_settings
""")

for setting in cursor.fetchall():
    print(
        "ID:", setting[0],
        "| Results Published:", setting[1],
        "| Voting Open:", setting[2]
    )

print("\n===== RECORD VERIFICATION COMPLETED =====")

print("\n===== DATABASE SECURITY CHECK =====")

# 1. Check unique indexes on votes table
print("\n--- VOTING CONSTRAINTS ---")

cursor.execute("PRAGMA index_list('votes')")
indexes = cursor.fetchall()

for index in indexes:
    index_name = index[1]
    is_unique = index[2]

    print("Index:", index_name)
    print("Unique:", "YES" if is_unique else "NO")

    cursor.execute(
        f'PRAGMA index_info("{index_name}")'
    )

    index_columns = cursor.fetchall()

    print("Columns:", [col[2] for col in index_columns])


# 2. Check foreign key relationships
print("\n--- FOREIGN KEY RELATIONSHIPS ---")

cursor.execute("PRAGMA foreign_key_list('votes')")

foreign_keys = cursor.fetchall()

if foreign_keys:
    for fk in foreign_keys:
        print(
            "Table:", fk[2],
            "| Column:", fk[3],
            "| References:", fk[4]
        )
else:
    print("No foreign key constraints found in votes table.")


# 3. Check password storage without displaying passwords
print("\n--- PASSWORD STORAGE CHECK ---")

cursor.execute("SELECT password FROM students")

password_records = cursor.fetchall()

for i, record in enumerate(password_records, start=1):
    stored_password = record[0]

    if stored_password and (
        stored_password.startswith("scrypt:")
        or stored_password.startswith("pbkdf2:")
    ):
        print("Student", i, ": Hashed")
    else:
        print("Student", i, ": Needs review")

print("\n===== SECURITY CHECK COMPLETED =====")

conn.close()