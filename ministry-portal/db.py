"""Data layer for the Ministry reporting portal.

Standard library only (sqlite3, hashlib, secrets), so it runs anywhere Python 3.10+ runs.
"""
import calendar
import datetime as dt
import hashlib
import hmac
import os
import secrets
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("MOC_DATA_DIR", os.path.join(BASE_DIR, "data"))
DB_PATH = os.path.join(DATA_DIR, "reports.db")
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")

ROLES = {
    "officer": "Directorate / agency officer",
    "rsim": "RSIM staff",
    "executive": "Executive (Minister / Chief Director)",
    "admin": "System administrator",
}
UNIT_KINDS = ("Directorate", "Agency", "Unit")
PERIOD_TYPES = ("Monthly", "Quarterly", "Annual")
PERIOD_COUNTS = {"Monthly": 12, "Quarterly": 4, "Annual": 1}
STATUSES = ("draft", "submitted", "returned", "approved")
STATUS_LABELS = {
    "draft": "Draft",
    "submitted": "Awaiting review",
    "returned": "Returned",
    "approved": "Approved",
    "none": "Not started",
}

PBKDF2_ITERATIONS = 600_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS units (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    short_name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('Directorate','Agency','Unit')),
    sort_order INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('officer','rsim','executive','admin')),
    unit_id INTEGER REFERENCES units(id),
    active INTEGER NOT NULL DEFAULT 1,
    must_change INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL,
    flash TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY,
    unit_id INTEGER NOT NULL REFERENCES units(id),
    author_id INTEGER NOT NULL REFERENCES users(id),
    period_type TEXT NOT NULL CHECK (period_type IN ('Monthly','Quarterly','Annual')),
    period_year INTEGER NOT NULL,
    period_index INTEGER NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    activities TEXT NOT NULL DEFAULT '',
    achievements TEXT NOT NULL DEFAULT '',
    challenges TEXT NOT NULL DEFAULT '',
    recommendations TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','submitted','returned','approved')),
    review_comment TEXT NOT NULL DEFAULT '',
    reviewer_id INTEGER REFERENCES users(id),
    reviewed_at TEXT,
    submitted_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (unit_id, period_type, period_year, period_index)
);

CREATE TABLE IF NOT EXISTS metrics (
    id INTEGER PRIMARY KEY,
    report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    value REAL NOT NULL,
    unit_label TEXT NOT NULL DEFAULT '',
    position INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS attachments (
    id INTEGER PRIMARY KEY,
    report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL,
    size INTEGER NOT NULL,
    uploaded_by INTEGER REFERENCES users(id),
    uploaded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    user_id INTEGER,
    username TEXT,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_reports_period ON reports(period_type, period_year, period_index);
CREATE INDEX IF NOT EXISTS idx_reports_unit ON reports(unit_id);
CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status);
CREATE INDEX IF NOT EXISTS idx_metrics_report ON metrics(report_id);
CREATE INDEX IF NOT EXISTS idx_attachments_report ON attachments(report_id);
"""

# Starting list only. The administrator edits it from the Units page.
SEED_UNITS = [
    ("Research, Statistics and Information Management", "RSIM", "Directorate", 10),
    ("Policy Planning, Monitoring and Evaluation", "PPME", "Directorate", 20),
    ("Finance and Administration", "F&A", "Directorate", 30),
    ("Human Resource Management and Development", "HRMD", "Directorate", 40),
    ("National Communications Authority", "NCA", "Agency", 110),
    ("National Information Technology Agency", "NITA", "Agency", 120),
    ("Data Protection Commission", "DPC", "Agency", 130),
    ("Cyber Security Authority", "CSA", "Agency", 140),
    ("Ghana Investment Fund for Electronic Communications", "GIFEC", "Agency", 150),
]


# ---------------------------------------------------------------- connection

def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    conn = connect()
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        if conn.execute("SELECT COUNT(*) FROM units").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO units (name, short_name, kind, sort_order) VALUES (?,?,?,?)",
                SEED_UNITS,
            )
        conn.commit()
    finally:
        conn.close()


def ensure_admin():
    """First run: create an administrator with a random password. Returns (username, password) or None."""
    conn = connect()
    try:
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return None
        password = secrets.token_urlsafe(12)
        conn.execute(
            "INSERT INTO users (username, full_name, password_hash, role, must_change, created_at) "
            "VALUES (?,?,?,?,?,?)",
            ("admin", "System Administrator", hash_password(password), "admin", 1, now()),
        )
        conn.commit()
        return "admin", password
    finally:
        conn.close()


# ----------------------------------------------------------------- passwords

def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    try:
        scheme, iterations, salt_hex, digest_hex = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


_DUMMY_HASH = hash_password("not-a-real-password")


def burn_password_check(password):
    """Spend the same time as a real check so unknown usernames are not distinguishable by timing."""
    verify_password(password, _DUMMY_HASH)


def password_problem(password, username=""):
    if len(password) < 10:
        return "Use at least 10 characters."
    if username and password.lower() == username.lower():
        return "The password cannot be the same as the username."
    if password.isdigit() or password.isalpha():
        return "Mix letters with numbers or symbols."
    return None


# ------------------------------------------------------------------- periods

def period_label(period_type, year, index):
    if period_type == "Monthly":
        return f"{calendar.month_name[index]} {year}"
    if period_type == "Quarterly":
        return f"Q{index} {year}"
    return f"Annual {year}"


def current_period(period_type="Quarterly", today=None):
    today = today or dt.date.today()
    if period_type == "Monthly":
        return today.year, today.month
    if period_type == "Quarterly":
        return today.year, (today.month - 1) // 3 + 1
    return today.year, 1


def valid_period(period_type, year, index):
    return (
        period_type in PERIOD_TYPES
        and 2000 <= year <= 2100
        and 1 <= index <= PERIOD_COUNTS[period_type]
    )


# --------------------------------------------------------------------- audit

def audit(conn, user, action, detail=""):
    conn.execute(
        "INSERT INTO audit (at, user_id, username, action, detail) VALUES (?,?,?,?,?)",
        (now(), user["id"] if user else None, user["username"] if user else None, action, detail),
    )


# ---------------------------------------------------------------- composite

def unit_status_for_period(conn, period_type, year, index):
    """One row per active unit with its report (if any) for the period."""
    return conn.execute(
        """
        SELECT u.id AS unit_id, u.name, u.short_name, u.kind, u.sort_order,
               r.id AS report_id, r.status, r.submitted_at, r.reviewed_at
        FROM units u
        LEFT JOIN reports r
          ON r.unit_id = u.id AND r.period_type = ? AND r.period_year = ? AND r.period_index = ?
        WHERE u.active = 1
        ORDER BY CASE u.kind WHEN 'Directorate' THEN 0 WHEN 'Unit' THEN 1 ELSE 2 END,
                 u.sort_order, u.name
        """,
        (period_type, year, index),
    ).fetchall()


def composite_indicators(conn, period_type, year, index):
    """Combine indicators with the same name and unit across approved reports."""
    rows = conn.execute(
        """
        SELECT m.name, m.unit_label, m.value, u.short_name, u.id AS unit_id
        FROM metrics m
        JOIN reports r ON r.id = m.report_id
        JOIN units u ON u.id = r.unit_id
        WHERE r.status = 'approved' AND r.period_type = ? AND r.period_year = ? AND r.period_index = ?
        ORDER BY m.name COLLATE NOCASE, u.sort_order
        """,
        (period_type, year, index),
    ).fetchall()
    groups = {}
    for row in rows:
        key = (row["name"].strip().lower(), row["unit_label"].strip().lower())
        g = groups.setdefault(
            key, {"name": row["name"].strip(), "unit_label": row["unit_label"].strip(), "parts": []}
        )
        g["parts"].append((row["short_name"], row["value"]))
    result = []
    for g in groups.values():
        values = [v for _, v in g["parts"]]
        g["total"] = sum(values)
        g["average"] = sum(values) / len(values)
        g["low"] = min(values)
        g["high"] = max(values)
        g["count"] = len(values)
        result.append(g)
    result.sort(key=lambda g: g["name"].lower())
    return result


def latest_quarter_with_approved(conn):
    row = conn.execute(
        "SELECT period_year, period_index FROM reports "
        "WHERE status = 'approved' AND period_type = 'Quarterly' "
        "ORDER BY period_year DESC, period_index DESC LIMIT 1"
    ).fetchone()
    return (row["period_year"], row["period_index"]) if row else None


# ---------------------------------------------------------------------- demo

def seed_demo():
    """Sample accounts and reports for trying the portal. Never run this on a live system."""
    conn = connect()
    try:
        if conn.execute("SELECT COUNT(*) FROM users WHERE username = 'rsim.demo'").fetchone()[0]:
            return False
        pw = hash_password("Demo-pass-2026")
        units = {r["short_name"]: r["id"] for r in conn.execute("SELECT id, short_name FROM units")}
        people = [
            ("rsim.demo", "Efua Mensah (RSIM)", "rsim", None),
            ("exec.demo", "Chief Director (demo)", "executive", None),
            ("nca.demo", "Kwame Boateng (NCA)", "officer", units["NCA"]),
            ("nita.demo", "Ama Owusu (NITA)", "officer", units["NITA"]),
            ("dpc.demo", "Yaw Darko (DPC)", "officer", units["DPC"]),
            ("ppme.demo", "Abena Asare (PPME)", "officer", units["PPME"]),
        ]
        ids = {}
        for username, name, role, unit_id in people:
            cur = conn.execute(
                "INSERT INTO users (username, full_name, password_hash, role, unit_id, must_change, created_at) "
                "VALUES (?,?,?,?,?,0,?)",
                (username, name, pw, role, unit_id, now()),
            )
            ids[username] = cur.lastrowid
        reviewer = ids["rsim.demo"]

        def add(short, author, status, comment, achievements, challenges, recs, metrics):
            ts = now()
            cur = conn.execute(
                """INSERT INTO reports (unit_id, author_id, period_type, period_year, period_index, title,
                       summary, activities, achievements, challenges, recommendations, status,
                       review_comment, reviewer_id, reviewed_at, submitted_at, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    units[short], ids[author], "Quarterly", 2026, 3,
                    f"{short} Q3 2026 report",
                    f"{short} delivered its planned activities for the third quarter.",
                    "Routine operations, stakeholder engagements and internal reviews.",
                    achievements, challenges, recs, status, comment,
                    reviewer if status in ("approved", "returned") else None,
                    ts if status in ("approved", "returned") else None,
                    ts if status != "draft" else None, ts, ts,
                ),
            )
            for pos, (n, v, u) in enumerate(metrics):
                conn.execute(
                    "INSERT INTO metrics (report_id, name, value, unit_label, position) VALUES (?,?,?,?,?)",
                    (cur.lastrowid, n, v, u, pos),
                )

        add("NCA", "nca.demo", "approved", "", "Completed spectrum audit in two regions.",
            "Field vehicles overdue for servicing.", "Approve funds for vehicle maintenance.",
            [("Complaints resolved", 412, "cases"), ("Sites inspected", 96, "sites")])
        add("NITA", "nita.demo", "approved", "", "Onboarded 14 more institutions to the shared network.",
            "Delays in equipment clearance.", "Fast-track clearance for network equipment.",
            [("Institutions onboarded", 14, "institutions"), ("Sites inspected", 40, "sites")])
        add("DPC", "dpc.demo", "submitted", "", "Registered 230 new data controllers.",
            "Low compliance in small businesses.", "Run an awareness campaign.",
            [("Controllers registered", 230, "entities")])
        add("PPME", "ppme.demo", "returned", "Add the figures for monitoring visits and resubmit.",
            "Draft quarterly review framework.", "Late data from agencies.", "Set a fixed data deadline.", [])
        conn.commit()
        return True
    finally:
        conn.close()
