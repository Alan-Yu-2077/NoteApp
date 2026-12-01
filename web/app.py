"""NotesApp - a small grades application.

Deliberately insecure teaching app for the EPITA Computer Security course.
Do not deploy this anywhere real.
"""
import os
import csv
import io
import json
import hmac
import time
import base64
import hashlib
import ipaddress
import re
import secrets
import subprocess

import psycopg2
import psycopg2.extras
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import (
    Flask, request, session, redirect, url_for,
    render_template, Response, jsonify, abort,
)
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHash

# --- Configuration ------------------------------------------------------------
# All configuration comes from the environment (set in docker-compose.yml).
DB_HOST = os.environ.get("DB_HOST", "db")
DB_NAME = os.environ.get("DB_NAME", "notesapp")
DB_USER = os.environ.get("DB_USER", "notesapp")
# Class 12: no default. The old hard-coded password is in git history, so it is
# public; the real one comes only from .env (via docker-compose.yml).
DB_PASSWORD = os.environ["POSTGRES_PASSWORD"]
# Fix #4.3 (long random secret): no weak default. A short/guessable secret
# lets anyone forge a valid HS256 signature (we cracked "s3cr3t" offline), so
# the app refuses to start without a long JWT_SECRET. Generate 256 bits with:
#   python3 -c "import secrets; print(secrets.token_hex(32))"
JWT_SECRET = os.environ["JWT_SECRET"]
if len(JWT_SECRET) < 32:
    raise RuntimeError("JWT_SECRET must be at least 32 characters (use a 256-bit random value)")
# Class 12: the Flask session key signs the session cookie (and so the CSRF
# token in it). "dev-session-key" is in git history: no default, require 256 bits.
SECRET_KEY = os.environ["SECRET_KEY"]
if len(SECRET_KEY) < 32:
    raise RuntimeError("SECRET_KEY must be at least 32 characters (use a 256-bit random value)")
# AES-256 key for the notes.comment column (base64 of 32 random bytes). No
# default on purpose: without the key the app must not start.
COMMENT_KEY = base64.b64decode(os.environ["COMMENT_KEY"])
if len(COMMENT_KEY) != 32:
    raise RuntimeError("COMMENT_KEY must be 32 bytes (base64-encoded)")
# HMAC-SHA256 key for the grades CSV export. A separate key from COMMENT_KEY,
# and no default either.
EXPORT_HMAC_KEY = base64.b64decode(os.environ["EXPORT_HMAC_KEY"])
if len(EXPORT_HMAC_KEY) != 32:
    raise RuntimeError("EXPORT_HMAC_KEY must be 32 bytes (base64-encoded)")
if EXPORT_HMAC_KEY == COMMENT_KEY:
    raise RuntimeError("EXPORT_HMAC_KEY must differ from COMMENT_KEY")

app = Flask(__name__)
app.secret_key = SECRET_KEY
# Fix #11 (CSRF), first wall: the browser does not attach the session cookie to
# a POST that comes from another *site*. Not enough on its own: another port on
# the same host (localhost:9000 -> localhost:8080) is the same site, so the
# token check below is what actually stops a forged form.
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


# --- CSRF token (fix #11) -----------------------------------------------------
# One random token per session, put in every form and checked on every POST.
# Another site can make the browser send our cookie, but it cannot read our
# pages, so it never learns the token.
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    # Login is exempt: there is no session, so no token, before it.
    if request.method in ("GET", "HEAD", "OPTIONS") or request.endpoint == "login":
        return
    expected = session.get("csrf")
    sent = request.form.get("csrf_token", "")
    # Fail closed when the session has no token yet. Compare as bytes, so a
    # non-ASCII value is a mismatch (400) rather than a TypeError (500).
    if not expected or not hmac.compare_digest(expected.encode(), sent.encode()):
        log(f"csrf reject {request.method} {request.path} user={session.get('username')!r}")
        abort(400, "CSRF token missing or wrong")

ph = PasswordHasher()


def is_argon2_hash(value: str) -> bool:
    # Argon2 hashes start with "$argon2"; a legacy plain-text password never does.
    return value.startswith("$argon2")

LOG_FILE = os.environ.get("NOTESAPP_LOG", "/var/log/notesapp/app.log")


def log(msg):
    """Very small access log. No rotation, no policy (see flaw #14)."""
    try:
        with open(LOG_FILE, "a") as fh:
            fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
    except OSError:
        pass


# --- Database -----------------------------------------------------------------
def get_db():
    conn = psycopg2.connect(
        host=DB_HOST, dbname=DB_NAME, user=DB_USER, password=DB_PASSWORD,
        cursor_factory=psycopg2.extras.RealDictCursor,
    )
    conn.autocommit = True
    return conn


# --- Comment encryption (AES-256-GCM) -------------------------------------------
# Stored format in notes.comment:  "v1:" + base64(nonce[12] || ciphertext || tag[16])
# The AAD binds a ciphertext to its (student_id, class_id), so a ciphertext copied
# onto another student's row fails authentication instead of being shown there.
COMMENT_PREFIX = "v1:"


def _comment_aad(student_id, class_id) -> bytes:
    return f"notes.comment:{student_id}:{class_id}".encode()


def encrypt_comment(plain, student_id, class_id):
    if plain is None:
        return None
    nonce = os.urandom(12)  # fresh random nonce for every encryption
    ct = AESGCM(COMMENT_KEY).encrypt(nonce, plain.encode(), _comment_aad(student_id, class_id))
    return COMMENT_PREFIX + base64.b64encode(nonce + ct).decode()


def decrypt_comment(stored, student_id, class_id):
    if stored is None:
        return None
    if not stored.startswith(COMMENT_PREFIX):
        # Should not happen after migrate_comments(); never show unverified data.
        return "[unencrypted comment]"
    try:
        raw = base64.b64decode(stored[len(COMMENT_PREFIX):])
        plain = AESGCM(COMMENT_KEY).decrypt(raw[:12], raw[12:], _comment_aad(student_id, class_id))
        return plain.decode()
    except (InvalidTag, ValueError):
        log(f"comment integrity check failed student_id={student_id} class_id={class_id}")
        return "[comment integrity check failed]"


def decrypt_rows(rows):
    for r in rows:
        r["comment"] = decrypt_comment(r["comment"], r["student_id"], r["class_id"])
    return rows


# --- Export integrity (HMAC-SHA256) -------------------------------------------
# The CSV export ends with one extra line:  "# HMAC: " + hex(HMAC-SHA256) + "\r\n"
# The MAC covers every byte before that line, so changing any grade, name or
# comment (or adding / removing a row) makes the check fail.
EXPORT_HMAC_PREFIX = b"# HMAC: "
EXPORT_MAX_BYTES = 1024 * 1024


def export_hmac(body: bytes) -> str:
    # The label binds the MAC to this purpose and format version.
    return hmac.new(EXPORT_HMAC_KEY, b"notesapp:grades-export:v1\n" + body,
                    hashlib.sha256).hexdigest()


def verify_export(data: bytes) -> bool:
    idx = data.rfind(EXPORT_HMAC_PREFIX)
    # The HMAC line must start a line of its own.
    if idx < 0 or (idx > 0 and data[idx - 1:idx] != b"\n"):
        return False
    body = data[:idx]
    tag = data[idx + len(EXPORT_HMAC_PREFIX):].strip()
    # Constant-time comparison, so timing doesn't leak how many bytes match.
    return hmac.compare_digest(export_hmac(body).encode(), tag)


def migrate_comments():
    """Encrypt any plaintext comments left over from the seed data. Idempotent."""
    conn = get_db()
    conn.autocommit = False
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT id, student_id, class_id, comment FROM notes "
            "WHERE comment IS NOT NULL AND comment NOT LIKE %s FOR UPDATE",
            (COMMENT_PREFIX + "%",),
        )
        rows = cur.fetchall()
        for r in rows:
            cur.execute(
                "UPDATE notes SET comment = %s WHERE id = %s",
                (encrypt_comment(r["comment"], r["student_id"], r["class_id"]), r["id"]),
            )
        conn.commit()
    finally:
        conn.close()
    if rows:
        log(f"migrate_comments encrypted {len(rows)} plaintext comments")


# --- Minimal JWT (HS256; signature required, algorithm pinned) ----------------
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def make_jwt(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h = _b64url(json.dumps(header).encode())
    p = _b64url(json.dumps(payload).encode())
    signing_input = f"{h}.{p}".encode()
    sig = hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(sig)}"


# The server pins the algorithm (fix #4.2): a token never gets to choose how it
# is checked. We only ever verify HS256, so "alg":"none" (fix #4.1) and every
# other value are rejected before any signature work.
JWT_ALG = "HS256"


def verify_jwt(token: str):
    """Decode and verify a JWT. Return the payload only if the signature is a
    valid HS256 MAC over this exact token; otherwise None.

    The algorithm is fixed server-side (JWT_ALG) and the header's "alg" is
    checked against it, never used to select the verification method. There is
    no "none" path, so an unsigned token is always rejected.
    """
    try:
        h_b64, p_b64, sig_b64 = token.split(".")
    except ValueError:
        return None
    if not sig_b64:
        # No signature at all (an "alg":"none" token ends in a trailing dot).
        return None
    try:
        header = json.loads(_b64url_decode(h_b64))
        payload = json.loads(_b64url_decode(p_b64))
    except Exception:
        return None
    # Pin the algorithm: reject anything that is not exactly our HS256.
    if header.get("alg") != JWT_ALG:
        return None
    signing_input = f"{h_b64}.{p_b64}".encode()
    expected = _b64url(hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(expected, sig_b64):
        return None
    return payload


def current_identity():
    """Return the acting identity from a Bearer JWT if present, else the session."""
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        payload = verify_jwt(auth[7:].strip())
        if payload:
            return payload
    if "user_id" in session:
        return {"user_id": session["user_id"], "username": session.get("username"),
                "role": session.get("role")}
    return None


# --- Auth helpers -------------------------------------------------------------
def login_required(role=None):
    if "user_id" not in session:
        return False
    if role and session.get("role") != role:
        return False
    return True


def can_read_note(ident, note):
    """Least privilege: only the note's student and the teacher of its class."""
    role, user_id = ident.get("role"), ident.get("user_id")
    if role == "student":
        return note["student_id"] == user_id
    if role == "teacher":
        return note["teacher_id"] == user_id
    return False


# --- Routes -------------------------------------------------------------------
@app.route("/")
def index():
    if "user_id" in session:
        role = session.get("role")
        if role == "student":
            return redirect(url_for("dashboard"))
        if role == "teacher":
            return redirect(url_for("teacher"))
        if role == "admin":
            return redirect(url_for("admin"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = get_db()
        cur = conn.cursor()
        try:
            # Parameterized query: the driver sends username/password as data,
            # so user input can never change the structure of the SQL.
            cur.execute(
                "SELECT id, username, role, password FROM users "
                "WHERE username = %s",
                (username,),
            )
            row = cur.fetchone()
        except Exception as e:
            # Keep the details in the server log; never echo DB errors to the client.
            log(f"login query error: {e}")
            error = "Login failed."
            row = None
        authenticated = False
        if row:
            stored = row["password"]
            if is_argon2_hash(stored):
                try:
                    ph.verify(stored, password)
                    authenticated = True
                except (VerifyMismatchError, InvalidHash):
                    authenticated = False
            else:
                if stored == password:
                    authenticated = True
                    new_hash = ph.hash(password)
                    conn.cursor().execute(
                        "UPDATE users SET password = %s WHERE id = %s",
                        (new_hash, row["id"]),
                    )
                    log(f"upgraded {row['username']} to argon2")
        conn.close()
        if authenticated:
            # New identity, new CSRF token: never reuse one minted before login.
            session.pop("csrf", None)
            session["user_id"] = row["id"]
            session["username"] = row["username"]
            session["role"] = row["role"]
            # Issue a weak JWT the dashboard uses to call the API.
            session["token"] = make_jwt({
                "user_id": row["id"], "username": row["username"], "role": row["role"],
            })
            log(f"login success user={row['username']} role={row['role']}")
            return redirect(url_for("index"))
        if not error:
            error = "Invalid credentials."
        log(f"login failure username={username!r}")
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
def dashboard():
    if not login_required():
        return redirect(url_for("login"))
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT n.id, n.grade, n.comment, n.student_id, n.class_id, c.name AS class_name "
        "FROM notes n JOIN classes c ON c.id = n.class_id "
        "WHERE n.student_id = %s ORDER BY c.name",
        (session["user_id"],),
    )
    notes = decrypt_rows(cur.fetchall())
    conn.close()
    return render_template("dashboard.html", notes=notes, token=session.get("token"))


@app.route("/api/notes/<int:note_id>")
def api_notes(note_id):
    ident = current_identity()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    conn = get_db()
    cur = conn.cursor()
    # `ident` comes from a verified HS256 token or the session; unsigned and
    # forged tokens are rejected in verify_jwt (flaw #4 fixed).
    cur.execute(
        "SELECT n.id, n.student_id, n.class_id, n.grade, n.comment, "
        "u.username AS student, c.name AS class_name, c.teacher_id "
        "FROM notes n JOIN users u ON u.id = n.student_id "
        "JOIN classes c ON c.id = n.class_id WHERE n.id = %s",
        (note_id,),
    )
    note = cur.fetchone()
    conn.close()
    # Same 404 for "missing" and "not yours", so callers can't probe which ids exist.
    if not note or not can_read_note(ident, note):
        return jsonify({"error": "not found"}), 404
    del note["teacher_id"]
    note["comment"] = decrypt_comment(note["comment"], note["student_id"], note["class_id"])
    note["grade"] = float(note["grade"]) if note["grade"] is not None else None
    return jsonify(note)


@app.route("/teacher")
def teacher():
    if not login_required("teacher"):
        return redirect(url_for("login"))
    return _teacher_page()


def _teacher_page(verify_result=None):
    conn = get_db()
    cur = conn.cursor()
    # A teacher sees every class (no owner scoping - broken access control).
    cur.execute("SELECT id, name, teacher_id FROM classes ORDER BY name")
    classes = cur.fetchall()
    cur.execute(
        "SELECT n.id, n.grade, n.comment, n.student_id, n.class_id, "
        "u.username AS student, c.name AS class_name "
        "FROM notes n JOIN users u ON u.id = n.student_id "
        "JOIN classes c ON c.id = n.class_id ORDER BY c.name, u.username"
    )
    notes = decrypt_rows(cur.fetchall())
    cur.execute("SELECT id, username FROM users WHERE role = 'student' ORDER BY username")
    students = cur.fetchall()
    conn.close()
    return render_template("teacher.html", classes=classes, notes=notes, students=students,
                           verify_result=verify_result)


@app.route("/grades", methods=["POST"])
def grades():
    # CSRF token already checked in check_csrf (fix #11).
    if not login_required("teacher"):
        return redirect(url_for("login"))
    note_id = request.form.get("note_id", "").strip()
    student_id = request.form.get("student_id")
    class_id = request.form.get("class_id")
    grade = request.form.get("grade")
    comment = request.form.get("comment", "")
    conn = get_db()
    cur = conn.cursor()
    # A teacher may only write grades in a class they teach.
    if note_id:
        # The AAD must use the row's own student/class, not the form's dropdowns.
        cur.execute(
            "SELECT n.student_id, n.class_id, c.teacher_id "
            "FROM notes n JOIN classes c ON c.id = n.class_id WHERE n.id = %s",
            (note_id,),
        )
        row = cur.fetchone()
        if not row or row["teacher_id"] != session["user_id"]:
            conn.close()
            abort(403)
        cur.execute(
            "UPDATE notes SET grade = %s, comment = %s WHERE id = %s",
            (grade, encrypt_comment(comment, row["student_id"], row["class_id"]), note_id),
        )
    else:
        cur.execute("SELECT teacher_id FROM classes WHERE id = %s", (class_id,))
        cls = cur.fetchone()
        if not cls or cls["teacher_id"] != session["user_id"]:
            conn.close()
            abort(403)
        cur.execute(
            "INSERT INTO notes (student_id, class_id, grade, comment) "
            "VALUES (%s, %s, %s, %s)",
            (student_id, class_id, grade, encrypt_comment(comment, student_id, class_id)),
        )
    conn.close()
    log(f"grade write by {session.get('username')} note_id={note_id or 'new'}")
    return redirect(url_for("teacher"))


@app.route("/export.csv")
def export_csv():
    if not login_required("teacher"):
        return redirect(url_for("login"))
    class_id = request.args.get("class_id")
    conn = get_db()
    cur = conn.cursor()
    if class_id:
        cur.execute(
            "SELECT u.username AS student, c.name AS class, n.grade, n.comment, "
            "n.student_id, n.class_id "
            "FROM notes n JOIN users u ON u.id = n.student_id "
            "JOIN classes c ON c.id = n.class_id WHERE n.class_id = %s "
            "ORDER BY u.username",
            (class_id,),
        )
    else:
        cur.execute(
            "SELECT u.username AS student, c.name AS class, n.grade, n.comment, "
            "n.student_id, n.class_id "
            "FROM notes n JOIN users u ON u.id = n.student_id "
            "JOIN classes c ON c.id = n.class_id ORDER BY c.name, u.username"
        )
    rows = decrypt_rows(cur.fetchall())
    conn.close()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["student", "class", "grade", "comment"])
    for r in rows:
        writer.writerow([r["student"], r["class"], r["grade"], r["comment"]])
    body = buf.getvalue().encode()
    trailer = EXPORT_HMAC_PREFIX + export_hmac(body).encode() + b"\r\n"
    log(f"export by {session.get('username')} class_id={class_id or 'all'}")
    return Response(
        body + trailer, mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=grades.csv"},
    )


@app.route("/export/verify", methods=["POST"])
def export_verify():
    """Recompute the HMAC of an uploaded export and compare it with its HMAC line."""
    if not login_required("teacher"):
        return redirect(url_for("login"))
    upload = request.files.get("file")
    data = upload.read(EXPORT_MAX_BYTES + 1) if upload else b""
    ok = 0 < len(data) <= EXPORT_MAX_BYTES and verify_export(data)
    log(f"export verify by {session.get('username')} result={'ok' if ok else 'FAILED'}")
    return _teacher_page(verify_result="ok" if ok else "failed")


@app.route("/admin")
def admin():
    if not login_required("admin"):
        return redirect(url_for("login"))
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, username, role, teacher_id FROM users ORDER BY id")
    users = cur.fetchall()
    cur.execute("SELECT id, name, teacher_id FROM classes ORDER BY id")
    classes = cur.fetchall()
    conn.close()
    return render_template("admin.html", users=users, classes=classes,
                           ping_result=request.args.get("ping_result"))


# Letters, digits, dots and hyphens; must start and end with a letter or digit,
# so the value can never be read by ping as an option such as "-f".
HOSTNAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")


def valid_ping_host(host):
    """Accept only an IP literal or a plain hostname."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return HOSTNAME_RE.fullmatch(host) is not None


@app.route("/admin/ping", methods=["POST"])
def admin_ping():
    # CSRF token already checked in check_csrf (fix #11).
    if not login_required("admin"):
        return redirect(url_for("login"))
    host = request.form.get("host", "").strip()
    if not valid_ping_host(host):
        output = "Invalid host."
    else:
        # Argument list and no shell: characters like ; | $( ) are passed to
        # ping as plain text instead of being run as extra commands.
        try:
            result = subprocess.run(
                ["ping", "-c", "1", host],
                capture_output=True, text=True, timeout=10,
            )
            output = result.stdout + result.stderr
        except Exception as e:
            output = str(e)
    log(f"admin ping host={host!r}")
    return render_template("admin.html", users=_all_users(), classes=_all_classes(),
                           ping_result=output)


def _all_users():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, username, role, teacher_id FROM users ORDER BY id")
    rows = cur.fetchall()
    conn.close()
    return rows


def _all_classes():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, name, teacher_id FROM classes ORDER BY id")
    rows = cur.fetchall()
    conn.close()
    return rows


@app.route("/admin/users", methods=["POST"])
def admin_users():
    if not login_required("admin"):
        return redirect(url_for("login"))
    action = request.form.get("action")
    conn = get_db()
    cur = conn.cursor()
    if action == "create":
        cur.execute(
            "INSERT INTO users (username, password, role, teacher_id) "
            "VALUES (%s, %s, %s, %s)",
            (request.form.get("username"), request.form.get("password"),
             request.form.get("role", "student"), None),
        )
    elif action == "delete":
        cur.execute("DELETE FROM users WHERE id = %s", (request.form.get("user_id"),))
    conn.close()
    return redirect(url_for("admin"))


@app.route("/healthz")
def healthz():
    try:
        conn = get_db()
        conn.close()
        return "ok", 200
    except Exception as e:
        return f"db error: {e}", 500


if __name__ == "__main__":
    migrate_comments()
    # Plain HTTP on purpose (flaw #3). Nginx + TLS is added in a later lab.
    app.run(host="0.0.0.0", port=5000, debug=True)
