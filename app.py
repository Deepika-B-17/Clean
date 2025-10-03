import os
import sqlite3
import re
from datetime import datetime
from flask import (
    Flask, render_template, request, redirect,
    url_for, send_from_directory, session, flash
)
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf.csrf import CSRFProtect, CSRFError

# -------------------------------
# Flask config
# -------------------------------
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-super-secret-fallback-key")
UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024   # 10 MB

# Add CSRF protection
csrf = CSRFProtect(app)

# -------------------------------
# Utility functions
# -------------------------------
# Use hashed password for admin
ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH")
if not ADMIN_PASSWORD_HASH:
    # Generate a hash for the default password (only in development)
    ADMIN_PASSWORD_HASH = generate_password_hash("superadmin123")

def allowed_file(filename):
    """Check if the uploaded file is an allowed image type."""
    if not filename:
        return False
    allowed_extensions = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in allowed_extensions

def save_file(file_storage):
    """Save uploaded file with safe unique name; return filename only."""
    try:
        base = secure_filename(file_storage.filename or "photo.jpg")
        stamp = datetime.now().strftime("%Y%m%d%H%M%S")
        filename = f"{stamp}_{base}"
        file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        file_storage.save(file_path)
        return filename
    except Exception as e:
        app.logger.error(f"Error saving file: {e}")
        raise

def login_required():
    if not session.get("worker_name"):
        flash("Please login as worker.")
        return False
    return True

def validate_phone(phone):
    """Validate phone number format."""
    pattern = r'^\+?[0-9]{7,15}$'  # Basic international phone format
    return re.match(pattern, phone) is not None

# -------------------------------
# DB helpers
# -------------------------------
def db():
    conn = sqlite3.connect("cleanqr.db")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")  # Enable foreign keys
    return conn

def init_db():
    with db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                location TEXT NOT NULL,
                note TEXT,
                photo TEXT NOT NULL,
                created_at TEXT NOT NULL,
                cleaned INTEGER DEFAULT 0,
                cleaned_by TEXT,
                cleaned_at TEXT,
                cleaned_photo TEXT
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS workers (
                name TEXT PRIMARY KEY,
                phone TEXT NOT NULL
            )
        """)
        # Seed a demo worker so login works out-of-the-box
        con.execute("INSERT OR IGNORE INTO workers(name, phone) VALUES (?, ?)",
                    ("worker", "1234"))

init_db()

# CSRF Error handler
@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    flash("CSRF token missing or invalid. Please try again.")
    return redirect(request.referrer or url_for('home')), 400

# -------------------------------
# Public pages
# -------------------------------
@app.route("/")
def home():
    return redirect(url_for("reports"))

@app.route("/report", methods=["GET", "POST"])
def report():
    if request.method == "POST":
        location = request.form.get("location", "").strip()
        note = request.form.get("note", "").strip()
        photo = request.files.get("photo")

        if not location or not photo or photo.filename == "":
            flash("Location and a photo are required.")
            return redirect(url_for("report"))
        
        # File type validation
        if not allowed_file(photo.filename):
            flash("Please upload an image file (PNG, JPG, JPEG, GIF, WEBP).")
            return redirect(url_for("report"))

        filename = save_file(photo)
        with db() as con:
            con.execute("""
                INSERT INTO reports (location, note, photo, created_at)
                VALUES (?, ?, ?, ?)
            """, (location, note, filename, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        flash("Report submitted!")
        return redirect(url_for("reports"))
    return render_template("upload.html", title="Submit Report")

@app.route("/reports")
def reports():
    page = request.args.get('page', 1, type=int)
    per_page = 9  # 3x3 grid
    
    with db() as con:
        total = con.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        offset = (page - 1) * per_page
        rows = con.execute(
            "SELECT * FROM reports ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (per_page, offset)
        ).fetchall()
    
    # Convert to list of dictionaries for template compatibility
    reports_list = [dict(row) for row in rows]
    total_pages = (total + per_page - 1) // per_page
    
    return render_template("reports.html", reports=reports_list, title="Reports",
                          page=page, total_pages=total_pages)

@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)

# -------------------------------
# Worker auth
# -------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        phone = request.form.get("phone", "").strip()
        with db() as con:
            w = con.execute(
                "SELECT * FROM workers WHERE name=? AND phone=?",
                (name, phone)
            ).fetchone()
        if w:
            session["worker_name"] = w["name"]
            flash(f"Welcome, {w['name']}!")
            return redirect(url_for("reports"))
        flash("Invalid name or phone.")
    return render_template("login.html", title="Worker Login")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        phone = request.form.get("phone", "").strip()
        
        if not name or not phone:
            flash("Name and phone are required.")
            return redirect(url_for("register"))
            
        if not validate_phone(phone):
            flash("Please enter a valid phone number.")
            return redirect(url_for("register"))
            
        with db() as con:
            try:
                con.execute("INSERT INTO workers(name, phone) VALUES (?,?)", (name, phone))
                flash("Registered! You can login now.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Worker name already exists.")
    return render_template("register.html", title="Worker Register")

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        password = request.form.get("password", "").strip()
        if check_password_hash(ADMIN_PASSWORD_HASH, password):
            session["is_admin"] = True
            flash("Admin logged in.")
            return redirect(url_for("manage_workers"))
        flash("Invalid password.")
    return render_template("admin_login.html", title="Admin Login")

@app.route("/admin/logout")
def admin_logout():
    session.pop("is_admin", None)
    flash("Admin logged out.")
    return redirect(url_for("home"))

@app.route("/admin/workers", methods=["GET", "POST"])
def manage_workers():
    if not session.get("is_admin"):
        flash("Admin login required.")
        return redirect(url_for("admin_login"))

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        phone = request.form.get("phone", "").strip()
        
        if not name or not phone:
            flash("Name and phone are required.")
            return redirect(url_for("manage_workers"))
            
        if not validate_phone(phone):
            flash("Please enter a valid phone number.")
            return redirect(url_for("manage_workers"))
            
        with db() as con:
            try:
                con.execute("INSERT INTO workers(name, phone) VALUES (?,?)", (name, phone))
                flash(f"Worker {name} added.")
            except sqlite3.IntegrityError:
                flash("Worker name already exists.")
        return redirect(url_for("manage_workers"))

    with db() as con:
        workers = con.execute("SELECT * FROM workers").fetchall()
    return render_template("manage_workers.html", workers=workers, title="Manage Workers")

@app.route("/admin/delete_worker/<string:worker_name>", methods=["POST"])
def delete_worker(worker_name):
    if not session.get("is_admin"):
        flash("Admin login required.")
        return redirect(url_for("admin_login"))

    with db() as con:
        con.execute("DELETE FROM workers WHERE name=?", (worker_name,))
        flash(f"Worker {worker_name} deleted.")
    return redirect(url_for("manage_workers"))

@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.")
    return redirect(url_for("login"))

# -------------------------------
# Worker actions: clean / delete
# -------------------------------
@app.route("/clean/<int:report_id>", methods=["GET", "POST"])
def clean(report_id):
    if not login_required():
        return redirect(url_for("login"))

    if request.method == "POST":
        cleaned_photo = request.files.get("cleaned_photo")
        filename = None
        if cleaned_photo and cleaned_photo.filename:
            # File type validation
            if not allowed_file(cleaned_photo.filename):
                flash("Please upload an image file (PNG, JPG, JPEG, GIF, WEBP).")
                return redirect(url_for("clean", report_id=report_id))
            filename = save_file(cleaned_photo)
        
        with db() as con:
            con.execute("""
                UPDATE reports
                SET cleaned=1,
                    cleaned_by=?,
                    cleaned_at=?,
                    cleaned_photo=?
                WHERE id=?
            """, (
                session.get("worker_name"),
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                filename,
                report_id
            ))
        flash("Marked as cleaned.")
        return redirect(url_for("reports"))

    with db() as con:
        r = con.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
    if not r:
        flash("Report not found.")
        return redirect(url_for("reports"))
    
    report_dict = dict(r)
    return render_template("clean.html", report=report_dict, title="Mark Cleaned")

@app.route("/delete/<int:report_id>", methods=["POST"])
def delete_report(report_id):
    if not session.get("is_admin"):
        flash("Admin login required.")
        return redirect(url_for("admin_login"))
    
    with db() as con:
        r = con.execute("SELECT photo, cleaned_photo FROM reports WHERE id=?", (report_id,)).fetchone()
        if r:
            r_dict = dict(r)
            # Delete files
            for file_field in ["photo", "cleaned_photo"]:
                if r_dict.get(file_field):
                    try:
                        os.remove(os.path.join(app.config["UPLOAD_FOLDER"], r_dict[file_field]))
                    except FileNotFoundError:
                        pass
            # Delete database record
            con.execute("DELETE FROM reports WHERE id=?", (report_id,))
            flash("Report deleted.")
        else:
            flash("Report not found.")
    return redirect(url_for("reports"))

# -------------------------------
# Leaderboards
# -------------------------------
@app.route("/leaderboard")
def leaderboard():
    with db() as con:
        top_locations = con.execute("""
            SELECT location, COUNT(*) AS total
            FROM reports
            GROUP BY location
            ORDER BY total DESC
            LIMIT 10
        """).fetchall()

        top_cleaners = con.execute("""
            SELECT cleaned_by AS worker, COUNT(*) AS total
            FROM reports
            WHERE cleaned=1 AND cleaned_by IS NOT NULL
            GROUP BY cleaned_by
            ORDER BY total DESC
            LIMIT 10
        """).fetchall()
    
    # Convert to dictionaries for template compatibility
    top_locations = [dict(row) for row in top_locations]
    top_cleaners = [dict(row) for row in top_cleaners]
    
    return render_template("leaderboard.html",
                           top_locations=top_locations,
                           top_cleaners=top_cleaners,
                           title="Leaderboard")

# -------------------------------
# Run
# -------------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)