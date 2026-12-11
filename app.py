from flask import Flask, render_template, request, redirect, session, g, url_for, flash
from flask_wtf.csrf import CSRFProtect
from flask_mail import Mail, Message
from cryptography.fernet import Fernet
import sqlite3
import bcrypt
import os
import math
import base64
import hashlib
from datetime import date, datetime

# Load .env file if present (for local dev)
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

app = Flask(__name__)

# ── Security ──────────────────────────────────────────────
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-in-prod")
csrf = CSRFProtect(app)

# ── Encryption ────────────────────────────────────────────
def get_fernet():
    key = hashlib.sha256(app.secret_key.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))

def encrypt_password(password):
    if not password:
        return None
    f = get_fernet()
    return f.encrypt(password.encode()).decode()

def decrypt_password(encrypted):
    if not encrypted:
        return None
    try:
        f = get_fernet()
        return f.decrypt(encrypted.encode()).decode()
    except:
        return None

# ── Mail ──────────────────────────────────────────────────
app.config["MAIL_SERVER"]         = os.environ.get("MAIL_SERVER", "smtp.gmail.com")
app.config["MAIL_PORT"]           = int(os.environ.get("MAIL_PORT", 587))
app.config["MAIL_USE_TLS"]        = True
app.config["MAIL_USERNAME"]       = os.environ.get("MAIL_USERNAME", "")
app.config["MAIL_PASSWORD"]       = os.environ.get("MAIL_PASSWORD", "")
app.config["MAIL_DEFAULT_SENDER"] = os.environ.get("MAIL_USERNAME", "noreply@smarttasks.com")
mail = Mail(app)

DATABASE = "database.db"
PER_PAGE = 8

# ── DB helpers ────────────────────────────────────────────
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db:
        db.close()

def login_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session:
            return redirect("/login")
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session:
            return redirect("/login")
        if session.get("role") != "admin":
            flash("Admin access required.", "error")
            return redirect("/tasks")
        return f(*args, **kwargs)
    return decorated

# ── Email helper ──────────────────────────────────────────
def send_overdue_notifications():
    db = get_db()
    today = date.today().isoformat()

    admin = db.execute(
        "SELECT email, mail_password FROM users WHERE id=?",
        (session["user_id"],)
    ).fetchone()

    admin_email    = admin["email"] if admin and admin["email"] else app.config["MAIL_USERNAME"]
    admin_password = decrypt_password(admin["mail_password"]) if admin and admin["mail_password"] else app.config["MAIL_PASSWORD"]

    if not admin_email or not admin_password:
        return 0, "no_config"

    rows = db.execute("""
        SELECT u.email, u.username, t.title, t.deadline
        FROM tasks t
        JOIN users u ON t.assigned_to_id = u.id
        WHERE t.deadline < ? AND t.status = 'Pending'
        AND u.email IS NOT NULL AND u.email != ''
        AND t.user_id = ?
    """, (today, session["user_id"])).fetchall()

    user_tasks = {}
    for r in rows:
        user_tasks.setdefault(r["email"], {"username": r["username"], "tasks": []})
        user_tasks[r["email"]]["tasks"].append({"title": r["title"], "deadline": r["deadline"]})

    sent = 0
    for email, data in user_tasks.items():
        task_lines = "\n".join(f"  • {t['title']} (due {t['deadline']})" for t in data["tasks"])
        body = (
            f"Hi {data['username']},\n\n"
            f"You have {len(data['tasks'])} overdue task(s):\n\n"
            f"{task_lines}\n\n"
            f"Please log in to update them.\n\nSmart Task Manager"
        )
        try:
            import smtplib
            from email.mime.text import MIMEText
            from email.mime.multipart import MIMEMultipart

            msg = MIMEMultipart()
            msg["From"]    = admin_email
            msg["To"]      = email
            msg["Subject"] = "⚠️ You have overdue tasks"
            msg.attach(MIMEText(body, "plain"))

            with smtplib.SMTP("smtp.gmail.com", 587) as server:
                server.starttls()
                server.login(admin_email, admin_password)
                server.send_message(msg)
            sent += 1
        except Exception as e:
            print(f"Mail error for {email}: {e}")

    return sent, "ok"

# ── HOME ──────────────────────────────────────────────────
@app.route("/")
def home():
    return redirect("/login")

# ── LOGIN ─────────────────────────────────────────────────
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:72]
        password = request.form.get("password", "")[:72]

        if not username or not password:
            return render_template("login.html", error="Please fill in all fields.")

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        if user and bcrypt.checkpw(password.encode("utf-8"), user["password"]):
            session["user"]    = username
            session["user_id"] = user["id"]
            session["role"]    = user["role"]
            return redirect("/tasks")
        else:
            return render_template("login.html", error="Invalid username or password ❌")

    return render_template("login.html")

# ── REGISTER ──────────────────────────────────────────────
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:72]
        password = request.form.get("password", "")[:72]
        email    = request.form.get("email", "").strip()[:200]
        role     = request.form.get("role", "member")
        if role not in ("admin", "member"):
            role = "member"

        if not username or not password:
            return render_template("register.html", error="Please fill in all fields.")

        db = get_db()
        existing = db.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if existing:
            return render_template("register.html", error="Username already taken. Choose another.")

        hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
        db.execute(
            "INSERT INTO users (username, password, email, role) VALUES (?, ?, ?, ?)",
            (username, hashed, email, role)
        )
        db.commit()
        return redirect("/login")

    return render_template("register.html")

# ── LOGOUT ────────────────────────────────────────────────
@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

# ── TASKS ─────────────────────────────────────────────────
@app.route("/tasks", methods=["GET", "POST"])
@login_required
def tasks():
    db = get_db()
    error = None

    if request.method == "POST":
        title          = request.form.get("title", "").strip()[:200]
        deadline       = request.form.get("deadline", "").strip()
        priority       = request.form.get("priority", "Medium")
        assigned_to_id = request.form.get("assigned_to_id", "").strip()

        if not title or not deadline or not assigned_to_id:
            error = "All fields are required."
        else:
            try:
                datetime.strptime(deadline, "%Y-%m-%d")
            except ValueError:
                error = "Invalid date format."

        if not error:
            db.execute(
                "INSERT INTO tasks (title, deadline, priority, status, assigned_to_id, user_id) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (title, deadline, priority, "Pending", int(assigned_to_id), session["user_id"])
            )
            db.commit()
            return redirect("/tasks")

    search     = request.args.get("search", "").strip()
    status_f   = request.args.get("status", "")
    priority_f = request.args.get("priority", "")
    page       = max(1, int(request.args.get("page", 1)))

    # ── Admin sees tasks they created, Member sees tasks assigned to them ──
    if session["role"] == "admin":
        query  = "SELECT t.*, u.username AS assignee FROM tasks t LEFT JOIN users u ON t.assigned_to_id = u.id WHERE t.user_id = ?"
        params = [session["user_id"]]
    else:
        query  = "SELECT t.*, u.username AS assignee FROM tasks t LEFT JOIN users u ON t.assigned_to_id = u.id WHERE t.assigned_to_id = ?"
        params = [session["user_id"]]

    if search:
        query  += " AND (t.title LIKE ? OR u.username LIKE ?)"
        like    = f"%{search}%"
        params += [like, like]
    if status_f:
        query  += " AND t.status = ?"
        params.append(status_f)
    if priority_f:
        query  += " AND t.priority = ?"
        params.append(priority_f)

    all_matching = db.execute(query, params).fetchall()
    total_count  = len(all_matching)
    total_pages  = max(1, math.ceil(total_count / PER_PAGE))
    page         = min(page, total_pages)

    sorted_tasks = sorted(
        all_matching,
        key=lambda x: ({"High": 0, "Medium": 1, "Low": 2}.get(x["priority"], 3), x["deadline"])
    )
    paginated = sorted_tasks[(page - 1) * PER_PAGE : page * PER_PAGE]

    # ── Stats ──
    if session["role"] == "admin":
        all_tasks = db.execute(
            "SELECT * FROM tasks WHERE user_id = ?", (session["user_id"],)
        ).fetchall()
    else:
        all_tasks = db.execute(
            "SELECT * FROM tasks WHERE assigned_to_id = ?", (session["user_id"],)
        ).fetchall()

    total     = len(all_tasks)
    completed = sum(1 for t in all_tasks if t["status"] == "Completed")
    pending   = sum(1 for t in all_tasks if t["status"] == "Pending")
    today     = date.today().isoformat()
    overdue   = sum(1 for t in all_tasks if t["status"] == "Pending" and t["deadline"] < today)

    suggestion = next((t for t in sorted_tasks if t["status"] == "Pending"), None)
    all_users  = db.execute("SELECT id, username FROM users ORDER BY username").fetchall()

    return render_template("index.html",
        tasks=paginated,
        total=total, completed=completed, pending=pending, overdue=overdue,
        suggestion=suggestion,
        current_date=today,
        error=error,
        search=search, status_f=status_f, priority_f=priority_f,
        page=page, total_pages=total_pages, total_count=total_count,
        all_users=all_users,
    )

# ── EDIT TASK ─────────────────────────────────────────────
@app.route("/edit/<int:id>", methods=["GET", "POST"])
@login_required
def edit(id):
    db = get_db()
    if session["role"] == "admin":
        task = db.execute(
            "SELECT * FROM tasks WHERE id = ? AND user_id = ?", (id, session["user_id"])
        ).fetchone()
    else:
        task = db.execute(
            "SELECT * FROM tasks WHERE id = ? AND assigned_to_id = ?", (id, session["user_id"])
        ).fetchone()

    if not task:
        return redirect("/tasks")

    all_users = db.execute("SELECT id, username FROM users ORDER BY username").fetchall()

    if request.method == "POST":
        title          = request.form.get("title", "").strip()[:200]
        deadline       = request.form.get("deadline", "").strip()
        priority       = request.form.get("priority", "Medium")
        assigned_to_id = request.form.get("assigned_to_id", "").strip()

        if title and deadline and assigned_to_id:
            try:
                datetime.strptime(deadline, "%Y-%m-%d")
                db.execute(
                    "UPDATE tasks SET title=?, deadline=?, priority=?, assigned_to_id=? "
                    "WHERE id=?",
                    (title, deadline, priority, int(assigned_to_id), id)
                )
                db.commit()
                return redirect("/tasks")
            except ValueError:
                pass

    return render_template("edit.html", task=task, all_users=all_users)

# ── COMPLETE ──────────────────────────────────────────────
@app.route("/complete/<int:id>")
@login_required
def complete(id):
    db = get_db()
    if session["role"] == "admin":
        db.execute(
            "UPDATE tasks SET status='Completed' WHERE id=? AND user_id=?",
            (id, session["user_id"])
        )
    else:
        db.execute(
            "UPDATE tasks SET status='Completed' WHERE id=? AND assigned_to_id=?",
            (id, session["user_id"])
        )
    db.commit()
    return redirect("/tasks")

# ── DELETE ────────────────────────────────────────────────
@app.route("/delete/<int:id>")
@login_required
def delete(id):
    db = get_db()
    if session["role"] == "admin":
        db.execute(
            "DELETE FROM tasks WHERE id=? AND user_id=?",
            (id, session["user_id"])
        )
    else:
        db.execute(
            "DELETE FROM tasks WHERE id=? AND assigned_to_id=?",
            (id, session["user_id"])
        )
    db.commit()
    return redirect("/tasks")

# ── DASHBOARD ─────────────────────────────────────────────
@app.route("/dashboard")
@login_required
def dashboard():
    db    = get_db()
    today = date.today().isoformat()

    if session["role"] == "admin":
        all_tasks = db.execute(
            "SELECT * FROM tasks WHERE user_id = ?", (session["user_id"],)
        ).fetchall()
    else:
        all_tasks = db.execute(
            "SELECT * FROM tasks WHERE assigned_to_id = ?", (session["user_id"],)
        ).fetchall()

    total        = len(all_tasks)
    completed    = sum(1 for t in all_tasks if t["status"] == "Completed")
    pending      = sum(1 for t in all_tasks if t["status"] == "Pending")
    overdue_list = [t for t in all_tasks if t["status"] == "Pending" and t["deadline"] < today]

    workload = db.execute(
        """SELECT u.username AS assigned_to, COUNT(*) as count
           FROM tasks t JOIN users u ON t.assigned_to_id = u.id
           WHERE t.user_id = ? GROUP BY u.username""",
        (session["user_id"],)
    ).fetchall()

    return render_template("dashboard.html",
        total=total, completed=completed, pending=pending,
        overdue=len(overdue_list),
        workload=workload, tasks=all_tasks, current_date=today,
    )

# ── ADMIN: User Management ────────────────────────────────
@app.route("/admin/users")
@admin_required
def admin_users():
    db = get_db()
    users = db.execute("SELECT id, username, email, role FROM users ORDER BY username").fetchall()
    return render_template("admin_users.html", users=users)

@app.route("/admin/users/<int:uid>/role", methods=["POST"])
@admin_required
def change_role(uid):
    new_role = request.form.get("role", "member")
    if new_role not in ("admin", "member"):
        new_role = "member"
    db = get_db()
    db.execute("UPDATE users SET role=? WHERE id=?", (new_role, uid))
    db.commit()
    return redirect("/admin/users")

@app.route("/admin/users/<int:uid>/delete", methods=["POST"])
@admin_required
def delete_user(uid):
    if uid == session["user_id"]:
        flash("You cannot delete yourself.", "error")
        return redirect("/admin/users")
    db = get_db()
    db.execute("DELETE FROM tasks WHERE user_id=?", (uid,))
    db.execute("DELETE FROM users WHERE id=?", (uid,))
    db.commit()
    return redirect("/admin/users")

# ── SETTINGS ──────────────────────────────────────────────
@app.route("/settings", methods=["GET", "POST"])
@admin_required
def settings():
    db    = get_db()
    msg   = None
    error = None
    user  = db.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()

    if request.method == "POST":
        mail_email    = request.form.get("mail_email", "").strip()[:200]
        mail_password = request.form.get("mail_password", "").strip()

        if not mail_email:
            error = "Please enter your Gmail address."
        else:
            if mail_password:
                encrypted = encrypt_password(mail_password)
                db.execute(
                    "UPDATE users SET email=?, mail_password=? WHERE id=?",
                    (mail_email, encrypted, session["user_id"])
                )
            else:
                db.execute(
                    "UPDATE users SET email=? WHERE id=?",
                    (mail_email, session["user_id"])
                )
            db.commit()
            msg  = "✅ Email settings saved!"
            user = db.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()

    return render_template("settings.html", user=user, msg=msg, error=error)

# ── NOTIFY ────────────────────────────────────────────────
@app.route("/admin/notify-overdue", methods=["POST"])
@admin_required
def notify_overdue():
    sent, status = send_overdue_notifications()
    if status == "no_config":
        flash("⚠️ Please configure your email in Settings first!", "error")
        return redirect("/settings")
    if sent == 0:
        flash("ℹ️ No overdue tasks found, or no members have an email address set.", "info")
    else:
        flash(f"✅ Sent overdue notifications to {sent} member(s).", "success")
    return redirect("/dashboard")

# ── PROFILE ───────────────────────────────────────────────
@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    db   = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    msg  = None
    if request.method == "POST":
        email = request.form.get("email", "").strip()[:200]
        db.execute("UPDATE users SET email=? WHERE id=?", (email, session["user_id"]))
        db.commit()
        msg  = "✅ Email updated!"
        user = db.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    return render_template("profile.html", user=user, msg=msg)


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(debug=debug_mode)