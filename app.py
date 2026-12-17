import getpass
import logging
import os
import re
import secrets
import sqlite3
import sys
from datetime import datetime, timezone
from functools import wraps

from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    g,
    has_request_context,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

# Muat environment variable dari file .env jika tersedia (pengembangan lokal)
load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_PATH = os.environ.get(
    "DATABASE_PATH", os.path.join(BASE_DIR, "data", "petcare.db")
)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Logger keamanan khusus (output ke stdout agar terekam real-time di Docker logs)
security_logger = logging.getLogger("pawstay.security")
if not security_logger.handlers:
    _security_handler = logging.StreamHandler(sys.stdout)
    _security_handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] [SECURITY] %(message)s")
    )
    security_logger.addHandler(_security_handler)
security_logger.setLevel(logging.INFO)
security_logger.propagate = False

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CONTROL_CHARS_RE = re.compile(r"[\r\n\t\x00-\x1f\x7f]+")
_SECURITY_WARNING_ACTIONS = frozenset(
    {
        "LOGIN_FAILED",
        "ACCESS_DENIED",
        "CSRF_FAILED",
        "INVALID_SESSION",
        "UNAUTHENTICATED_ACCESS",
        "CREATE_USER_REJECTED",
    }
)


def sanitize_log(value: object, max_length: int = 256) -> str:
    """Membersihkan input sebelum dicatat ke log untuk mencegah Log Injection (CRLF/ANSI)."""
    if value is None:
        return ""
    text = str(value)
    text = _ANSI_ESCAPE_RE.sub(" ", text)
    text = _CONTROL_CHARS_RE.sub(" ", text)
    text = re.sub(r"\s+", " ", text).strip()
    if max_length > 0 and len(text) > max_length:
        return text[: max_length - 3] + "..."
    return text


def log_security(
    event: str,
    detail: str = "",
    level: str = "INFO",
    username: str | None = None,
    role: str | None = None,
) -> None:
    """Mencatat event keamanan terstruktur ke security logger dengan data tersanitasi."""
    active_user = getattr(g, "current_user", None) if has_request_context() else None
    resolved_username = username if username is not None else (active_user["username"] if active_user else "GUEST")
    resolved_role = role if role is not None else (active_user["role"] if active_user else "GUEST")

    safe_event = sanitize_log(event, max_length=64) or "UNKNOWN_EVENT"
    safe_user = sanitize_log(resolved_username, max_length=64) or "GUEST"
    safe_role = sanitize_log(resolved_role, max_length=32) or "GUEST"
    safe_detail = (sanitize_log(detail, max_length=300) or "-").replace('"', "'")

    if has_request_context():
        safe_ip = sanitize_log(request.remote_addr or "unknown", max_length=64) or "unknown"
        safe_method = sanitize_log(request.method, max_length=16) or "-"
        safe_path = sanitize_log(request.path, max_length=128) or "-"
    else:
        safe_ip = "local"
        safe_method = "-"
        safe_path = "-"

    message = (
        f"event={safe_event} user={safe_user} role={safe_role} "
        f'ip={safe_ip} method={safe_method} path={safe_path} detail="{safe_detail}"'
    )

    log_fn = {
        "DEBUG": security_logger.debug,
        "INFO": security_logger.info,
        "WARNING": security_logger.warning,
        "ERROR": security_logger.error,
        "CRITICAL": security_logger.critical,
    }.get(level.upper(), security_logger.info)
    log_fn(message)


def utc_now_str() -> str:
    """Mengembalikan timestamp UTC berformat ISO-ringkas untuk audit dan record."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def get_db() -> sqlite3.Connection:
    """Membuka koneksi SQLite per-request dengan foreign keys aktif."""
    if "db" not in g:
        db_dir = os.path.dirname(os.path.abspath(DATABASE_PATH))
        os.makedirs(db_dir, exist_ok=True)
        conn = sqlite3.connect(DATABASE_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exception=None) -> None:
    """Menutup koneksi SQLite di akhir request."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def seed_users(conn: sqlite3.Connection) -> None:
    """Membuat akun awal dari environment variable tanpa hard-coded password."""
    accounts = [
        (
            os.environ.get("ADMIN_USERNAME", "admin").strip(),
            os.environ.get("ADMIN_PASSWORD", ""),
            "ADMIN",
            "Administrator Penitipan",
        ),
        (
            os.environ.get("USER_USERNAME", "user").strip(),
            os.environ.get("USER_PASSWORD", ""),
            "USER",
            "Staf Viewer / Pemilik",
        ),
    ]
    for username, raw_password, role, full_name in accounts:
        if not username or not raw_password:
            continue
        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if existing is None:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, role, full_name, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    username,
                    generate_password_hash(raw_password),
                    role,
                    full_name,
                    utc_now_str(),
                ),
            )


def seed_sample_data(conn: sqlite3.Connection) -> None:
    """Mengisi data contoh awal agar dashboard siap didemonstrasikan."""
    count = conn.execute("SELECT COUNT(*) FROM pets").fetchone()[0]
    if count > 0:
        return

    now = utc_now_str()
    pets = [
        ("Mochi", "Kucing", "Persia", "2 Tahun", "Siti Rahma", "081234567801", now),
        ("Bruno", "Anjing", "Golden Retriever", "3 Tahun", "Budi Santoso", "081234567802", now),
        ("Boba", "Kelinci", "Holland Lop", "1 Tahun", "Clara Wijaya", "081234567803", now),
    ]
    conn.executemany(
        """
        INSERT INTO pets (name, species, breed, age, owner_name, owner_phone, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        pets,
    )

    schedules = [
        (
            1,
            "Titip Inap",
            "VIP Cat Suite (AC + Playtime)",
            "2026-12-09",
            "2026-12-12",
            "Berlangsung",
            "Pakan basah 2x sehari",
            now,
        ),
        (
            2,
            "Grooming",
            "Full Grooming & Anti-Kutu",
            "2026-12-10",
            "2026-12-10",
            "Terjadwal",
            "Gunakan sampo sensitif",
            now,
        ),
        (
            3,
            "Titip Inap",
            "Bunny Cozy Cabin",
            "2026-12-07",
            "2026-12-09",
            "Selesai",
            "Sudah dijemput pemilik",
            now,
        ),
    ]
    conn.executemany(
        """
        INSERT INTO schedules
            (pet_id, service_type, package_name, start_date, end_date, status, notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        schedules,
    )

    health_records = [
        (
            1,
            "FVRCP (Tricat)",
            "2026-08-15",
            "Sehat & Aktif",
            "Tidak ada",
            "Nafsu makan baik, suhu normal",
            now,
        ),
        (
            2,
            "Rabies + DHPPi",
            "2026-06-20",
            "Perlu perhatian kulit",
            "Alergi ayam",
            "Hindari snack berbahan ayam",
            now,
        ),
        (
            3,
            "Vaksin RHDV",
            "2026-09-02",
            "Sehat",
            "Tidak ada",
            "Gigi dan telinga bersih",
            now,
        ),
    ]
    conn.executemany(
        """
        INSERT INTO health_records
            (pet_id, vaccine_name, vaccine_date, health_condition, allergies, vet_notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        health_records,
    )


def init_db() -> None:
    """Inisialisasi skema database SQLite dan data awal."""
    db_dir = os.path.dirname(os.path.abspath(DATABASE_PATH))
    os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")

    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('ADMIN', 'USER')),
            full_name TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS pets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            species TEXT NOT NULL,
            breed TEXT NOT NULL,
            age TEXT NOT NULL,
            owner_name TEXT NOT NULL,
            owner_phone TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS schedules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pet_id INTEGER NOT NULL,
            service_type TEXT NOT NULL CHECK (service_type IN ('Grooming', 'Titip Inap')),
            package_name TEXT NOT NULL,
            start_date TEXT NOT NULL,
            end_date TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('Terjadwal', 'Berlangsung', 'Selesai')),
            notes TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY (pet_id) REFERENCES pets(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS health_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pet_id INTEGER NOT NULL,
            vaccine_name TEXT NOT NULL,
            vaccine_date TEXT NOT NULL,
            health_condition TEXT NOT NULL,
            allergies TEXT DEFAULT 'Tidak ada',
            vet_notes TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY (pet_id) REFERENCES pets(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )

    seed_users(conn)
    seed_sample_data(conn)
    conn.commit()
    conn.close()


def log_audit(username: str, role: str, action: str, detail: str) -> None:
    """Mencatat aktivitas keamanan dan akses pengguna (Zero Trust logging)."""
    safe_username = sanitize_log(username, max_length=64) or "(kosong)"
    safe_role = sanitize_log(role, max_length=32) or "GUEST"
    safe_action = sanitize_log(action, max_length=64) or "UNKNOWN"
    safe_detail = sanitize_log(detail, max_length=300) or "-"
    ip_addr = (
        sanitize_log(request.remote_addr or "unknown", max_length=64) or "unknown"
        if has_request_context()
        else "local"
    )

    db = get_db()
    db.execute(
        """
        INSERT INTO audit_logs (username, role, action, detail, ip_address, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (safe_username, safe_role, safe_action, safe_detail, ip_addr, utc_now_str()),
    )
    db.commit()

    level = "WARNING" if safe_action in _SECURITY_WARNING_ACTIONS else "INFO"
    log_security(
        event=safe_action,
        detail=safe_detail,
        level=level,
        username=safe_username,
        role=safe_role,
    )


def get_csrf_token() -> str:
    """Menghasilkan atau mengambil CSRF token sesi saat ini."""
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(16)
    return session["_csrf_token"]


def verify_csrf() -> None:
    """Memvalidasi CSRF token pada setiap permintaan POST."""
    token = session.get("_csrf_token")
    submitted = request.form.get("csrf_token")
    if not token or not submitted or not secrets.compare_digest(token, submitted):
        log_security(
            "CSRF_FAILED",
            f"Validasi CSRF token gagal pada {request.method} {request.path}",
            level="WARNING",
        )
        abort(400, description="CSRF token tidak valid.")


@app.context_processor
def inject_globals():
    """Menyediakan user aktif dan CSRF token ke seluruh template Jinja2."""
    return {
        "current_user": getattr(g, "current_user", None),
        "csrf_token": get_csrf_token,
    }


def login_required(view):
    """Memastikan pengguna terautentikasi dan diverifikasi ulang dari DB tiap request."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")
        if not user_id:
            log_security(
                "UNAUTHENTICATED_ACCESS",
                f"Akses tanpa sesi login ke {request.method} {request.path}",
                level="WARNING",
            )
            flash("Silakan login terlebih dahulu untuk mengakses sistem.", "warning")
            return redirect(url_for("login"))

        user = get_db().execute(
            "SELECT id, username, role, full_name FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if user is None:
            log_security(
                "INVALID_SESSION",
                f"Session user_id={user_id} tidak ditemukan di database",
                level="WARNING",
            )
            session.clear()
            flash("Sesi tidak valid. Silakan login kembali.", "warning")
            return redirect(url_for("login"))

        g.current_user = user
        return view(*args, **kwargs)

    return wrapped


def role_required(*allowed_roles):
    """Menerapkan RBAC & Least Privilege pada endpoint sensitif."""

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = getattr(g, "current_user", None)
            if user is None:
                return redirect(url_for("login"))
            if user["role"] not in allowed_roles:
                log_audit(
                    user["username"],
                    user["role"],
                    "ACCESS_DENIED",
                    f"Mencoba mengakses {request.method} {request.path} tanpa otorisasi",
                )
                return (
                    render_template(
                        "403.html",
                        attempted_path=request.path,
                        required_roles=", ".join(allowed_roles),
                    ),
                    403,
                )
            return view(*args, **kwargs)

        return wrapped

    return decorator


@app.route("/healthz")
def healthz():
    """Endpoint pengecekan status kesehatan container."""
    return jsonify({"status": "ok"}), 200


@app.route("/login", methods=["GET", "POST"])
def login():
    """Halaman dan proses autentikasi pengguna."""
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        verify_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute(
            "SELECT id, username, password_hash, role, full_name FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["_csrf_token"] = secrets.token_hex(16)
            log_audit(user["username"], user["role"], "LOGIN_SUCCESS", "Login berhasil")
            flash(f"Selamat datang, {user['full_name']} ({user['role']}).", "success")
            return redirect(url_for("dashboard"))

        log_audit(
            username or "(kosong)",
            "GUEST",
            "LOGIN_FAILED",
            "Percobaan login gagal (username/password salah)",
        )
        flash("Username atau password salah.", "danger")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    """Mengakhiri sesi pengguna secara aman."""
    verify_csrf()
    user = g.current_user
    log_audit(user["username"], user["role"], "LOGOUT", "Pengguna logout dari sistem")
    session.clear()
    flash("Anda telah keluar dari sistem.", "info")
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    """Halaman utama/dashboard Sistem Penitipan Hewan."""
    db = get_db()
    stats = {
        "total_pets": db.execute("SELECT COUNT(*) FROM pets").fetchone()[0],
        "active_schedules": db.execute(
            "SELECT COUNT(*) FROM schedules WHERE status IN ('Terjadwal', 'Berlangsung')"
        ).fetchone()[0],
        "grooming_count": db.execute(
            "SELECT COUNT(*) FROM schedules WHERE service_type = 'Grooming'"
        ).fetchone()[0],
        "boarding_count": db.execute(
            "SELECT COUNT(*) FROM schedules WHERE service_type = 'Titip Inap'"
        ).fetchone()[0],
        "health_count": db.execute("SELECT COUNT(*) FROM health_records").fetchone()[0],
    }

    recent_schedules = db.execute(
        """
        SELECT s.*, p.name AS pet_name, p.species, p.owner_name
        FROM schedules s
        JOIN pets p ON p.id = s.pet_id
        ORDER BY s.id DESC
        LIMIT 5
        """
    ).fetchall()

    recent_health = db.execute(
        """
        SELECT h.*, p.name AS pet_name, p.species
        FROM health_records h
        JOIN pets p ON p.id = h.pet_id
        ORDER BY h.id DESC
        LIMIT 5
        """
    ).fetchall()

    return render_template(
        "dashboard.html",
        stats=stats,
        recent_schedules=recent_schedules,
        recent_health=recent_health,
    )


# ---------------------------------------------------------------------------
# FITUR 1: DATA HEWAN PELIHARAAN
# ---------------------------------------------------------------------------
@app.route("/pets")
@login_required
def pets_list():
    """Menampilkan daftar hewan peliharaan (Read - semua role)."""
    query = request.args.get("q", "").strip()
    db = get_db()
    if query:
        like_q = f"%{query}%"
        pets = db.execute(
            """
            SELECT * FROM pets
            WHERE name LIKE ? OR species LIKE ? OR breed LIKE ? OR owner_name LIKE ?
            ORDER BY id DESC
            """,
            (like_q, like_q, like_q, like_q),
        ).fetchall()
    else:
        pets = db.execute("SELECT * FROM pets ORDER BY id DESC").fetchall()

    return render_template("pets.html", pets=pets, query=query)


@app.route("/pets/add", methods=["POST"])
@login_required
@role_required("ADMIN")
def pets_add():
    """Menambahkan data hewan peliharaan baru (ADMIN only)."""
    verify_csrf()
    name = request.form.get("name", "").strip()
    species = request.form.get("species", "").strip()
    breed = request.form.get("breed", "").strip()
    age = request.form.get("age", "").strip()
    owner_name = request.form.get("owner_name", "").strip()
    owner_phone = request.form.get("owner_phone", "").strip()

    if not all([name, species, breed, age, owner_name, owner_phone]):
        flash("Semua field data hewan wajib diisi.", "danger")
        return redirect(url_for("pets_list"))

    db = get_db()
    db.execute(
        """
        INSERT INTO pets (name, species, breed, age, owner_name, owner_phone, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (name, species, breed, age, owner_name, owner_phone, utc_now_str()),
    )
    db.commit()
    log_audit(
        g.current_user["username"],
        g.current_user["role"],
        "CREATE_PET",
        f"Menambahkan hewan: {name} ({species})",
    )
    flash(f"Data hewan '{name}' berhasil ditambahkan.", "success")
    return redirect(url_for("pets_list"))


@app.route("/pets/<int:pet_id>/edit", methods=["POST"])
@login_required
@role_required("ADMIN")
def pets_edit(pet_id: int):
    """Mengubah data hewan peliharaan (ADMIN only)."""
    verify_csrf()
    name = request.form.get("name", "").strip()
    species = request.form.get("species", "").strip()
    breed = request.form.get("breed", "").strip()
    age = request.form.get("age", "").strip()
    owner_name = request.form.get("owner_name", "").strip()
    owner_phone = request.form.get("owner_phone", "").strip()

    if not all([name, species, breed, age, owner_name, owner_phone]):
        flash("Semua field data hewan wajib diisi.", "danger")
        return redirect(url_for("pets_list"))

    db = get_db()
    db.execute(
        """
        UPDATE pets
        SET name = ?, species = ?, breed = ?, age = ?, owner_name = ?, owner_phone = ?
        WHERE id = ?
        """,
        (name, species, breed, age, owner_name, owner_phone, pet_id),
    )
    db.commit()
    log_audit(
        g.current_user["username"],
        g.current_user["role"],
        "UPDATE_PET",
        f"Memperbarui hewan ID {pet_id}: {name}",
    )
    flash(f"Data hewan '{name}' berhasil diperbarui.", "success")
    return redirect(url_for("pets_list"))


@app.route("/pets/<int:pet_id>/delete", methods=["POST"])
@login_required
@role_required("ADMIN")
def pets_delete(pet_id: int):
    """Menghapus data hewan peliharaan (ADMIN only)."""
    verify_csrf()
    db = get_db()
    pet = db.execute("SELECT name FROM pets WHERE id = ?", (pet_id,)).fetchone()
    if pet:
        db.execute("DELETE FROM pets WHERE id = ?", (pet_id,))
        db.commit()
        log_audit(
            g.current_user["username"],
            g.current_user["role"],
            "DELETE_PET",
            f"Menghapus hewan ID {pet_id}: {pet['name']}",
        )
        flash(f"Data hewan '{pet['name']}' berhasil dihapus.", "info")
    return redirect(url_for("pets_list"))


# ---------------------------------------------------------------------------
# FITUR 2: JADWAL PAKET LAYANAN (GROOMING / TITIP INAP)
# ---------------------------------------------------------------------------
@app.route("/schedules")
@login_required
def schedules_list():
    """Menampilkan daftar jadwal paket layanan (Read - semua role)."""
    service_filter = request.args.get("service_type", "").strip()
    status_filter = request.args.get("status", "").strip()
    db = get_db()

    sql = """
        SELECT s.*, p.name AS pet_name, p.species, p.owner_name
        FROM schedules s
        JOIN pets p ON p.id = s.pet_id
        WHERE 1=1
    """
    params = []
    if service_filter in ("Grooming", "Titip Inap"):
        sql += " AND s.service_type = ?"
        params.append(service_filter)
    if status_filter in ("Terjadwal", "Berlangsung", "Selesai"):
        sql += " AND s.status = ?"
        params.append(status_filter)
    sql += " ORDER BY s.id DESC"

    schedules = db.execute(sql, params).fetchall()
    pets = db.execute("SELECT id, name, species, owner_name FROM pets ORDER BY name").fetchall()
    return render_template(
        "schedules.html",
        schedules=schedules,
        pets=pets,
        service_filter=service_filter,
        status_filter=status_filter,
    )


@app.route("/schedules/add", methods=["POST"])
@login_required
@role_required("ADMIN")
def schedules_add():
    """Menambahkan jadwal layanan grooming / titip inap (ADMIN only)."""
    verify_csrf()
    pet_id = request.form.get("pet_id", "").strip()
    service_type = request.form.get("service_type", "").strip()
    package_name = request.form.get("package_name", "").strip()
    start_date = request.form.get("start_date", "").strip()
    end_date = request.form.get("end_date", "").strip()
    status = request.form.get("status", "Terjadwal").strip()
    notes = request.form.get("notes", "").strip()

    if (
        not all([pet_id, package_name, start_date, end_date])
        or service_type not in ("Grooming", "Titip Inap")
        or status not in ("Terjadwal", "Berlangsung", "Selesai")
    ):
        flash("Data jadwal tidak valid atau belum lengkap.", "danger")
        return redirect(url_for("schedules_list"))

    db = get_db()
    db.execute(
        """
        INSERT INTO schedules
            (pet_id, service_type, package_name, start_date, end_date, status, notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (pet_id, service_type, package_name, start_date, end_date, status, notes, utc_now_str()),
    )
    db.commit()
    log_audit(
        g.current_user["username"],
        g.current_user["role"],
        "CREATE_SCHEDULE",
        f"Menambahkan jadwal {service_type} ({package_name}) untuk pet ID {pet_id}",
    )
    flash("Jadwal layanan berhasil ditambahkan.", "success")
    return redirect(url_for("schedules_list"))


@app.route("/schedules/<int:schedule_id>/edit", methods=["POST"])
@login_required
@role_required("ADMIN")
def schedules_edit(schedule_id: int):
    """Memperbarui status atau detail jadwal layanan (ADMIN only)."""
    verify_csrf()
    service_type = request.form.get("service_type", "").strip()
    package_name = request.form.get("package_name", "").strip()
    start_date = request.form.get("start_date", "").strip()
    end_date = request.form.get("end_date", "").strip()
    status = request.form.get("status", "").strip()
    notes = request.form.get("notes", "").strip()

    if (
        not all([package_name, start_date, end_date])
        or service_type not in ("Grooming", "Titip Inap")
        or status not in ("Terjadwal", "Berlangsung", "Selesai")
    ):
        flash("Data pembaruan jadwal tidak valid.", "danger")
        return redirect(url_for("schedules_list"))

    db = get_db()
    db.execute(
        """
        UPDATE schedules
        SET service_type = ?, package_name = ?, start_date = ?, end_date = ?, status = ?, notes = ?
        WHERE id = ?
        """,
        (service_type, package_name, start_date, end_date, status, notes, schedule_id),
    )
    db.commit()
    log_audit(
        g.current_user["username"],
        g.current_user["role"],
        "UPDATE_SCHEDULE",
        f"Memperbarui jadwal ID {schedule_id} menjadi status {status}",
    )
    flash("Jadwal layanan berhasil diperbarui.", "success")
    return redirect(url_for("schedules_list"))


@app.route("/schedules/<int:schedule_id>/delete", methods=["POST"])
@login_required
@role_required("ADMIN")
def schedules_delete(schedule_id: int):
    """Menghapus jadwal layanan (ADMIN only)."""
    verify_csrf()
    db = get_db()
    db.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
    db.commit()
    log_audit(
        g.current_user["username"],
        g.current_user["role"],
        "DELETE_SCHEDULE",
        f"Menghapus jadwal ID {schedule_id}",
    )
    flash("Jadwal layanan berhasil dihapus.", "info")
    return redirect(url_for("schedules_list"))


# ---------------------------------------------------------------------------
# FITUR 3: RIWAYAT VAKSIN & KONDISI HEWAN
# ---------------------------------------------------------------------------
@app.route("/health")
@login_required
def health_list():
    """Menampilkan riwayat vaksin dan kondisi kesehatan hewan (Read - semua role)."""
    db = get_db()
    records = db.execute(
        """
        SELECT h.*, p.name AS pet_name, p.species, p.owner_name
        FROM health_records h
        JOIN pets p ON p.id = h.pet_id
        ORDER BY h.id DESC
        """
    ).fetchall()
    pets = db.execute("SELECT id, name, species, owner_name FROM pets ORDER BY name").fetchall()
    return render_template("health.html", records=records, pets=pets)


@app.route("/health/add", methods=["POST"])
@login_required
@role_required("ADMIN")
def health_add():
    """Menambahkan catatan vaksin atau kondisi hewan (ADMIN only)."""
    verify_csrf()
    pet_id = request.form.get("pet_id", "").strip()
    vaccine_name = request.form.get("vaccine_name", "").strip()
    vaccine_date = request.form.get("vaccine_date", "").strip()
    health_condition = request.form.get("health_condition", "").strip()
    allergies = request.form.get("allergies", "Tidak ada").strip() or "Tidak ada"
    vet_notes = request.form.get("vet_notes", "").strip()

    if not all([pet_id, vaccine_name, vaccine_date, health_condition]):
        flash("Field hewan, vaksin, tanggal, dan kondisi wajib diisi.", "danger")
        return redirect(url_for("health_list"))

    db = get_db()
    db.execute(
        """
        INSERT INTO health_records
            (pet_id, vaccine_name, vaccine_date, health_condition, allergies, vet_notes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (pet_id, vaccine_name, vaccine_date, health_condition, allergies, vet_notes, utc_now_str()),
    )
    db.commit()
    log_audit(
        g.current_user["username"],
        g.current_user["role"],
        "CREATE_HEALTH",
        f"Menambahkan riwayat vaksin {vaccine_name} untuk pet ID {pet_id}",
    )
    flash("Riwayat vaksin & kondisi hewan berhasil ditambahkan.", "success")
    return redirect(url_for("health_list"))


@app.route("/health/<int:record_id>/edit", methods=["POST"])
@login_required
@role_required("ADMIN")
def health_edit(record_id: int):
    """Memperbarui riwayat vaksin dan kondisi hewan (ADMIN only)."""
    verify_csrf()
    vaccine_name = request.form.get("vaccine_name", "").strip()
    vaccine_date = request.form.get("vaccine_date", "").strip()
    health_condition = request.form.get("health_condition", "").strip()
    allergies = request.form.get("allergies", "Tidak ada").strip() or "Tidak ada"
    vet_notes = request.form.get("vet_notes", "").strip()

    if not all([vaccine_name, vaccine_date, health_condition]):
        flash("Field vaksin, tanggal, dan kondisi wajib diisi.", "danger")
        return redirect(url_for("health_list"))

    db = get_db()
    db.execute(
        """
        UPDATE health_records
        SET vaccine_name = ?, vaccine_date = ?, health_condition = ?, allergies = ?, vet_notes = ?
        WHERE id = ?
        """,
        (vaccine_name, vaccine_date, health_condition, allergies, vet_notes, record_id),
    )
    db.commit()
    log_audit(
        g.current_user["username"],
        g.current_user["role"],
        "UPDATE_HEALTH",
        f"Memperbarui riwayat kesehatan ID {record_id}",
    )
    flash("Riwayat vaksin & kondisi hewan berhasil diperbarui.", "success")
    return redirect(url_for("health_list"))


@app.route("/health/<int:record_id>/delete", methods=["POST"])
@login_required
@role_required("ADMIN")
def health_delete(record_id: int):
    """Menghapus riwayat vaksin/kondisi (ADMIN only)."""
    verify_csrf()
    db = get_db()
    db.execute("DELETE FROM health_records WHERE id = ?", (record_id,))
    db.commit()
    log_audit(
        g.current_user["username"],
        g.current_user["role"],
        "DELETE_HEALTH",
        f"Menghapus riwayat kesehatan ID {record_id}",
    )
    flash("Riwayat kesehatan berhasil dihapus.", "info")
    return redirect(url_for("health_list"))


# ---------------------------------------------------------------------------
# ADMIN PANEL (RBAC & CONTAINER SECURITY VISIBILITY)
# ---------------------------------------------------------------------------
@app.route("/admin")
@login_required
@role_required("ADMIN")
def admin_panel():
    """Halaman administrator untuk manajemen akun, audit log, dan status security."""
    db = get_db()
    users = db.execute(
        "SELECT id, username, role, full_name, created_at FROM users ORDER BY id ASC"
    ).fetchall()
    logs = db.execute(
        "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 25"
    ).fetchall()

    runtime_info = {
        "os_user": getpass.getuser(),
        "uid": os.getuid() if hasattr(os, "getuid") else "Windows-Host",
        "is_non_root": (os.getuid() != 0) if hasattr(os, "getuid") else "N/A (Windows)",
        "secret_key_from_env": bool(os.environ.get("FLASK_SECRET_KEY")),
        "database_path": DATABASE_PATH,
    }
    return render_template(
        "admin.html",
        users=users,
        logs=logs,
        runtime_info=runtime_info,
    )


@app.route("/admin/users/add", methods=["POST"])
@login_required
@role_required("ADMIN")
def admin_add_user():
    """Menambahkan user baru dengan password ter-hash (ADMIN only)."""
    verify_csrf()
    username = request.form.get("username", "").strip()
    full_name = request.form.get("full_name", "").strip()
    role = request.form.get("role", "USER").strip()
    password = request.form.get("password", "")

    if not all([username, full_name, password]) or role not in ("ADMIN", "USER"):
        log_security(
            "CREATE_USER_REJECTED",
            f"Input pembuatan akun tidak valid untuk username '{username}' dengan role '{role}'",
            level="WARNING",
        )
        flash("Semua field user wajib diisi dengan role yang valid.", "danger")
        return redirect(url_for("admin_panel"))

    if len(password) < 8:
        log_security(
            "CREATE_USER_REJECTED",
            f"Password terlalu pendek saat membuat akun '{username}'",
            level="WARNING",
        )
        flash("Password minimal harus 8 karakter.", "danger")
        return redirect(url_for("admin_panel"))

    db = get_db()
    existing = db.execute(
        "SELECT id FROM users WHERE username = ?", (username,)
    ).fetchone()
    if existing:
        log_security(
            "CREATE_USER_REJECTED",
            f"Username '{username}' sudah terdaftar",
            level="WARNING",
        )
        flash(f"Username '{username}' sudah terdaftar.", "danger")
        return redirect(url_for("admin_panel"))

    db.execute(
        """
        INSERT INTO users (username, password_hash, role, full_name, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (username, generate_password_hash(password), role, full_name, utc_now_str()),
    )
    db.commit()
    log_audit(
        g.current_user["username"],
        g.current_user["role"],
        "CREATE_USER",
        f"Membuat akun '{username}' dengan role {role}",
    )
    flash(f"Akun '{username}' ({role}) berhasil dibuat.", "success")
    return redirect(url_for("admin_panel"))


# Inisialisasi database saat modul dimuat
init_db()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8080)), debug=False)
