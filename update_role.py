import sqlite3

db = sqlite3.connect("database.db")
db.execute("UPDATE users SET role='admin' WHERE username='vyshnavimaredugonda'")
db.commit()

# Verify the change
for row in db.execute("SELECT username, role FROM users WHERE username='vyshnavimaredugonda'"):
    print(row)

db.close()