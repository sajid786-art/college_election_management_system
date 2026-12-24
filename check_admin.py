import sqlite3

conn = sqlite3.connect("database.db")
conn.row_factory = sqlite3.Row

admins = conn.execute("""
    SELECT id, name, email, role, is_active
    FROM students
    WHERE role = 'admin'
""").fetchall()

print("\n========== ADMIN ACCOUNTS ==========")

if admins:
    for admin in admins:
        print("ID:", admin["id"])
        print("Name:", admin["name"])
        print("Email:", admin["email"])
        print("Role:", admin["role"])
        print("Active:", admin["is_active"])
else:
    print("No admin account found.")

conn.close()