"""Data layer for the Ministry reporting portal.

Standard library only (sqlite3, hashlib, secrets), so it runs anywhere Python 3.10+ runs.

Schema versions (PRAGMA user_version), applied in order by init_db():
    1  the original reporting portal: units, users, sessions, reports, metrics, attachments, audit
    2  reports can be research papers or other documents: unit and period become optional,
       and "one report per unit per period" applies to unit reports only
    3  attachments become files, with a SHA-256 checksum (duplicate detection), a role and an
       analysis status
    4  the indicator registry and per-figure verification (figures)
    5  pipeline tables: extracted pages and tables, AI summaries, a jobs queue, presentations
    6  officer-typed key figures (metrics) move into figures

Opening an older database upgrades it automatically. A backup copy is written to
data/backups/ first, and each step runs in its own transaction, so a failed step leaves the
database exactly as it was.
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
BACKUP_DIR = os.path.join(DATA_DIR, "backups")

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

# What a report row is. Only unit reports belong to a unit and a period.
REPORT_KINDS = ("unit_report", "research_paper", "other")
KIND_LABELS = {
    "unit_report": "Unit report",
    "research_paper": "Research paper",
    "other": "Other document",
}
FILE_ROLES = ("main", "supporting")
ANALYSIS_STATUSES = ("none", "queued", "running", "done", "failed")

# A figure is a number with a source. Only verified or edited figures are official.
FIGURE_SOURCES = ("officer", "system")
FIGURE_STATUSES = ("pending", "verified", "edited", "rejected")
OFFICIAL_FIGURE_STATUSES = ("verified", "edited")
FIGURE_STATUS_LABELS = {
    "pending": "Awaiting verification",
    "verified": "Verified",
    "edited": "Edited and verified",
    "rejected": "Rejected",
}
AGGREGATIONS = {
    "sum": "Add up across units",
    "average": "Average across units",
    "latest": "Most recently verified value",
}

# Figures typed into reports before RSIM existed were checked by RSIM when it approved the
# report. Treat those in approved reports as verified so the composite does not go blank.
# Set to False to send every imported figure back through verification instead.
IMPORT_APPROVED_AS_VERIFIED = True

PBKDF2_ITERATIONS = 600_000

# The Ministry's directorates and agencies. The administrator can add or change them from the
# Directorates and agencies page. (full name, short name, type, order)
SEED_UNITS = [
    ("Research, Statistics and Information Management", "RSIM", "Directorate", 10),
    ("General Administration", "GA", "Directorate", 20),
    ("Human Resource Management and Development", "HRMD", "Directorate", 30),
    ("Policy Planning, Budgeting, Monitoring and Evaluation", "PPBME", "Directorate", 40),
    ("Digital Technology", "DT", "Directorate", 50),
    ("Finance", "FIN", "Directorate", 60),
    ("Innovation", "INN", "Directorate", 70),
    ("Ghana Digital Centres Ltd", "GDCL", "Agency", 110),
    ("Ghana India-Kofi Annan Centre of Excellence", "GIKACE", "Agency", 120),
    ("Cybersecurity Authority", "CSA", "Agency", 130),
    ("Ghana Domain Name System", "GDNS", "Agency", 140),
    ("Ghana Post Company Ltd", "GPCL", "Agency", 150),
    ("Ghana Investment Fund for Electronic Communications", "GIFEC", "Agency", 160),
    ("Ghana Meteorological Agency", "GMet", "Agency", 170),
    ("Data Protection Agency", "DPA", "Agency", 180),
    ("National Communication Agency", "NCA", "Agency", 190),
    ("National Information Technology Agency", "NITA", "Agency", 200),
    ("Postal and Courier Services Regulatory Commission", "PCSRC", "Agency", 210),
]
# Short names used by the earlier list, so existing units are renamed in place and keep their reports.
OLD_SHORT_NAMES = {"PPBME": "PPME", "FIN": "F&A", "DPA": "DPC"}

# Starting list only, added once when the indicator registry is created. The Ministry should
# replace it with its own list. (name, unit, how units combine, dashboard group)
#   sum      counts of work done, added across units
#   average  rates and percentages, averaged across units
#   latest   national totals reported by one source, so the newest verified value wins
SEED_INDICATORS = [
    ("Complaints resolved", "cases", "sum", "Regulation"),
    ("Sites inspected", "sites", "sum", "Regulation"),
    ("Complaint resolution rate", "% of cases", "average", "Regulation"),
    ("Institutions onboarded", "institutions", "sum", "Digital government"),
    ("Controllers registered", "entities", "sum", "Data protection"),
    ("Mobile voice subscriptions", "million", "latest", "Subscriptions and access"),
    ("Mobile data subscriptions", "million", "latest", "Subscriptions and access"),
    ("Fixed broadband subscriptions", "thousand", "latest", "Subscriptions and access"),
    ("Internet penetration", "% of population", "latest", "Subscriptions and access"),
]


# ------------------------------------------------------------------- schema
# Migration 1 is the original schema, unchanged. A new database runs every migration in
# order, so a fresh install and an upgrade end up identical.

_BASELINE_SQL = """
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

# 2. SQLite cannot relax NOT NULL in place, so rebuild the table and copy every row across
# with its id. Existing rows all become unit reports.
_REPORTS_SQL = """
CREATE TABLE reports_new (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'unit_report'
        CHECK (kind IN ('unit_report','research_paper','other')),
    unit_id INTEGER REFERENCES units(id),
    author_id INTEGER NOT NULL REFERENCES users(id),
    period_type TEXT CHECK (period_type IN ('Monthly','Quarterly','Annual')),
    period_year INTEGER,
    period_index INTEGER,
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
    CHECK ((period_type IS NULL) = (period_year IS NULL) AND (period_year IS NULL) = (period_index IS NULL)),
    CHECK (kind <> 'unit_report' OR (unit_id IS NOT NULL AND period_type IS NOT NULL))
);

INSERT INTO reports_new (id, kind, unit_id, author_id, period_type, period_year, period_index, title,
        summary, activities, achievements, challenges, recommendations, status, review_comment,
        reviewer_id, reviewed_at, submitted_at, created_at, updated_at)
    SELECT id, 'unit_report', unit_id, author_id, period_type, period_year, period_index, title,
        summary, activities, achievements, challenges, recommendations, status, review_comment,
        reviewer_id, reviewed_at, submitted_at, created_at, updated_at
    FROM reports;

DROP TABLE reports;
ALTER TABLE reports_new RENAME TO reports;

CREATE INDEX idx_reports_period ON reports(period_type, period_year, period_index);
CREATE INDEX idx_reports_unit ON reports(unit_id);
CREATE INDEX idx_reports_status ON reports(status);
CREATE INDEX idx_reports_kind ON reports(kind);
CREATE UNIQUE INDEX uq_reports_unit_period
    ON reports(unit_id, period_type, period_year, period_index) WHERE kind = 'unit_report';
"""

# 3. Files replace attachments. The checksum is not unique: RSIM may choose to keep a file
# that matches an earlier one, so duplicates are found by a lookup, not blocked here.
_FILES_SQL = """
CREATE TABLE files (
    id INTEGER PRIMARY KEY,
    report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT,
    role TEXT NOT NULL DEFAULT 'supporting' CHECK (role IN ('main','supporting')),
    page_count INTEGER,
    analysis_status TEXT NOT NULL DEFAULT 'none'
        CHECK (analysis_status IN ('none','queued','running','done','failed')),
    analysis_error TEXT NOT NULL DEFAULT '',
    uploaded_by INTEGER REFERENCES users(id),
    uploaded_at TEXT NOT NULL
);
CREATE INDEX idx_files_report ON files(report_id);
CREATE INDEX idx_files_sha256 ON files(sha256);
"""

# TRANSITIONAL. The portal's current code still reads and writes "attachments". This view
# keeps it working until app.py and views.py move to "files", then it can be dropped.
_ATTACHMENTS_COMPAT_SQL = """
CREATE VIEW attachments AS
    SELECT id, report_id, original_name, stored_name, size, uploaded_by, uploaded_at FROM files;

CREATE TRIGGER attachments_insert INSTEAD OF INSERT ON attachments
BEGIN
    INSERT INTO files (report_id, original_name, stored_name, size, uploaded_by, uploaded_at)
    VALUES (NEW.report_id, NEW.original_name, NEW.stored_name, NEW.size, NEW.uploaded_by, NEW.uploaded_at);
END;

CREATE TRIGGER attachments_delete INSTEAD OF DELETE ON attachments
BEGIN
    DELETE FROM files WHERE id = OLD.id;
END;
"""

# 4. The indicator registry says what each official number is: one name, one unit, one rule
# for combining units. Figures are every number the system found or an officer typed, with
# where it came from. Only verified or edited ones may be used, and only once they are tied
# to an indicator and a period.
_REGISTRY_SQL = """
CREATE TABLE indicators (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    unit_label TEXT NOT NULL DEFAULT '',
    aggregation TEXT NOT NULL DEFAULT 'sum' CHECK (aggregation IN ('sum','average','latest')),
    category TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE indicator_aliases (
    id INTEGER PRIMARY KEY,
    indicator_id INTEGER NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
    alias TEXT NOT NULL UNIQUE COLLATE NOCASE
);

CREATE TABLE figures (
    id INTEGER PRIMARY KEY,
    report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    file_id INTEGER REFERENCES files(id) ON DELETE SET NULL,
    indicator_id INTEGER REFERENCES indicators(id),
    label TEXT NOT NULL,
    unit_label TEXT NOT NULL DEFAULT '',
    value REAL NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('officer','system')),
    page INTEGER CHECK (page IS NULL OR page >= 1),
    locator TEXT NOT NULL DEFAULT '',
    confidence REAL CHECK (confidence IS NULL OR (confidence >= 0 AND confidence <= 1)),
    model_version TEXT NOT NULL DEFAULT '',
    period_type TEXT CHECK (period_type IN ('Monthly','Quarterly','Annual')),
    period_year INTEGER,
    period_index INTEGER,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','verified','edited','rejected')),
    original_value REAL,
    reject_reason TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    verified_by INTEGER REFERENCES users(id),
    verified_at TEXT,
    position INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    CHECK ((period_type IS NULL) = (period_year IS NULL) AND (period_year IS NULL) = (period_index IS NULL)),
    CHECK (status NOT IN ('verified','edited') OR (indicator_id IS NOT NULL AND period_type IS NOT NULL)),
    CHECK (status <> 'edited' OR original_value IS NOT NULL)
);

CREATE INDEX idx_figures_report ON figures(report_id);
CREATE INDEX idx_figures_status ON figures(status);
CREATE INDEX idx_figures_series ON figures(indicator_id, period_type, period_year, period_index)
    WHERE status IN ('verified','edited');
"""

# 5. What the background worker produces and consumes.
_PIPELINE_SQL = """
CREATE TABLE document_pages (
    id INTEGER PRIMARY KEY,
    file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    page_number INTEGER NOT NULL CHECK (page_number >= 1),
    text TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT 'text' CHECK (method IN ('text','ocr')),
    UNIQUE (file_id, page_number)
);

CREATE TABLE document_tables (
    id INTEGER PRIMARY KEY,
    file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    page_number INTEGER CHECK (page_number IS NULL OR page_number >= 1),
    position INTEGER NOT NULL DEFAULT 0,
    caption TEXT NOT NULL DEFAULT '',
    rows_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX idx_document_tables_file ON document_tables(file_id);

CREATE TABLE summaries (
    id INTEGER PRIMARY KEY,
    report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    file_id INTEGER REFERENCES files(id) ON DELETE CASCADE,
    detail TEXT NOT NULL DEFAULT 'standard' CHECK (detail IN ('brief','standard','detailed')),
    body TEXT NOT NULL,
    model_version TEXT NOT NULL DEFAULT '',
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);
CREATE INDEX idx_summaries_report ON summaries(report_id);

CREATE TABLE presentations (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    created_by INTEGER NOT NULL REFERENCES users(id),
    source TEXT NOT NULL DEFAULT 'reports' CHECK (source IN ('reports','topic','indicators')),
    topic TEXT NOT NULL DEFAULT '',
    settings TEXT NOT NULL DEFAULT '{}',
    outline TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','generating','ready','failed')),
    stored_name TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE presentation_reports (
    presentation_id INTEGER NOT NULL REFERENCES presentations(id) ON DELETE CASCADE,
    report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    PRIMARY KEY (presentation_id, report_id)
);

CREATE TABLE jobs (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('analyse_file','make_presentation')),
    file_id INTEGER REFERENCES files(id) ON DELETE CASCADE,
    report_id INTEGER REFERENCES reports(id) ON DELETE CASCADE,
    presentation_id INTEGER REFERENCES presentations(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','failed','cancelled')),
    step TEXT NOT NULL DEFAULT '',
    progress INTEGER NOT NULL DEFAULT 0 CHECK (progress >= 0 AND progress <= 100),
    attempts INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL DEFAULT '{}',
    run_after TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);
CREATE INDEX idx_jobs_queue ON jobs(status, run_after, id);
CREATE INDEX idx_jobs_file ON jobs(file_id);
"""

# TRANSITIONAL. The portal's current code still reads and writes "metrics". Figures typed by
# officers appear here and new ones arrive as pending, so they must be verified before the
# composite counts them. Drop this once app.py writes figures directly.
_METRICS_COMPAT_SQL = """
CREATE VIEW metrics AS
    SELECT id, report_id, label AS name, value, unit_label, position
    FROM figures WHERE source = 'officer';

CREATE TRIGGER metrics_insert INSTEAD OF INSERT ON metrics
BEGIN
    INSERT INTO figures (report_id, label, unit_label, value, source, period_type, period_year,
                         period_index, status, position, created_at)
    VALUES (NEW.report_id, NEW.name, NEW.unit_label, NEW.value, 'officer',
            (SELECT period_type FROM reports WHERE id = NEW.report_id),
            (SELECT period_year FROM reports WHERE id = NEW.report_id),
            (SELECT period_index FROM reports WHERE id = NEW.report_id),
            'pending', NEW.position, strftime('%Y-%m-%d %H:%M:%S', 'now'));
END;

CREATE TRIGGER metrics_delete INSTEAD OF DELETE ON metrics
BEGIN
    DELETE FROM figures WHERE id = OLD.id AND source = 'officer';
END;
"""


# ---------------------------------------------------------------- connection

def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def normalise_name(text):
    """Collapse runs of spaces so 'Sites  inspected ' and 'Sites inspected' are the same name."""
    return " ".join((text or "").split())


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    """Checksum of a file on disk, or None if it is missing. Reads in chunks, so size is no problem."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


# ---------------------------------------------------------------- migrations

def _run_script(conn, script):
    """Run a multi-statement script on a connection that is inside a transaction.

    executescript() would commit first, which would break the all-or-nothing guarantee,
    so split the script and run it one statement at a time.
    """
    buf = ""
    for line in script.splitlines(keepends=True):
        buf += line
        if sqlite3.complete_statement(buf):
            conn.execute(buf.strip())
            buf = ""
    if buf.strip():
        raise RuntimeError("Incomplete SQL statement in migration: " + buf.strip()[:80])


def guess_aggregation(name, unit_label=""):
    """First guess for an indicator imported from free text. An administrator should review it."""
    text = f"{name} {unit_label}".lower()
    if any(word in text for word in ("%", "percent", "per cent", "rate", "ratio", "penetration")):
        return "average"
    return "sum"


def match_indicator(conn, name):
    """Registry id for a name or one of its aliases (ignoring case and spacing), else None."""
    name = normalise_name(name)
    if not name:
        return None
    row = conn.execute("SELECT id FROM indicators WHERE name = ?", (name,)).fetchone()
    if row:
        return row["id"]
    row = conn.execute("SELECT indicator_id FROM indicator_aliases WHERE alias = ?", (name,)).fetchone()
    return row["indicator_id"] if row else None


def ensure_indicator(conn, name, unit_label="", aggregation=None, category=""):
    """Registry id for a name, creating the indicator if it is new."""
    found = match_indicator(conn, name)
    if found:
        return found
    name, unit_label = normalise_name(name), normalise_name(unit_label)
    order = conn.execute("SELECT COALESCE(MAX(sort_order), 0) + 10 FROM indicators").fetchone()[0]
    cur = conn.execute(
        "INSERT INTO indicators (name, unit_label, aggregation, category, sort_order, created_at) "
        "VALUES (?,?,?,?,?,?)",
        (name, unit_label, aggregation or guess_aggregation(name, unit_label), category, order, now()),
    )
    return cur.lastrowid


def _m1_baseline(conn):
    _run_script(conn, _BASELINE_SQL)


def _m2_report_kinds(conn):
    _run_script(conn, _REPORTS_SQL)


def _m3_files(conn):
    _run_script(conn, _FILES_SQL)
    legacy = conn.execute("SELECT * FROM attachments ORDER BY id").fetchall()
    for a in legacy:
        conn.execute(
            "INSERT INTO files (id, report_id, original_name, stored_name, size, sha256, uploaded_by, uploaded_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (a["id"], a["report_id"], a["original_name"], a["stored_name"], a["size"],
             sha256_file(os.path.join(UPLOAD_DIR, a["stored_name"])), a["uploaded_by"], a["uploaded_at"]),
        )
    # The first file on each report is its main document.
    conn.execute("UPDATE files SET role = 'main' WHERE id IN (SELECT MIN(id) FROM files GROUP BY report_id)")
    if conn.execute("SELECT COUNT(*) FROM files").fetchone()[0] != len(legacy):
        raise RuntimeError("Not every attachment was copied to files.")
    conn.execute("DROP TABLE attachments")
    _run_script(conn, _ATTACHMENTS_COMPAT_SQL)


def _m4_registry(conn):
    _run_script(conn, _REGISTRY_SQL)
    for order, (name, unit, rule, group) in enumerate(SEED_INDICATORS, start=1):
        conn.execute(
            "INSERT INTO indicators (name, unit_label, aggregation, category, sort_order, created_at) "
            "VALUES (?,?,?,?,?,?)",
            (name, unit, rule, group, order * 10, now()),
        )


def _m5_pipeline(conn):
    _run_script(conn, _PIPELINE_SQL)


def _m6_import_metrics(conn):
    legacy = conn.execute(
        """
        SELECT m.id, m.report_id, m.name, m.value, m.unit_label, m.position,
               r.status, r.reviewer_id, r.reviewed_at, r.created_at,
               r.period_type, r.period_year, r.period_index
        FROM metrics m JOIN reports r ON r.id = m.report_id
        ORDER BY m.id
        """
    ).fetchall()
    if len(legacy) != conn.execute("SELECT COUNT(*) FROM metrics").fetchone()[0]:
        raise RuntimeError("Some key figures belong to no report.")
    units_seen = {}  # indicator id -> set of lower-case units already noted
    for row in legacy:
        name, unit = normalise_name(row["name"]), normalise_name(row["unit_label"])
        indicator_id = ensure_indicator(conn, name, unit)
        # Two units reporting the same indicator in different words is worth a human look.
        known = units_seen.setdefault(
            indicator_id, {normalise_name(conn.execute(
                "SELECT unit_label FROM indicators WHERE id = ?", (indicator_id,)).fetchone()[0]).lower()})
        if unit and unit.lower() not in known:
            known.add(unit.lower())
            conn.execute(
                "UPDATE indicators SET description = TRIM(description || ' Also reported in: ' || ? || '.') WHERE id = ?",
                (unit, indicator_id),
            )
        verified = IMPORT_APPROVED_AS_VERIFIED and row["status"] == "approved"
        conn.execute(
            """INSERT INTO figures (report_id, indicator_id, label, unit_label, value, source, period_type,
                   period_year, period_index, status, verified_by, verified_at, note, position, created_at)
               VALUES (?,?,?,?,?,'officer',?,?,?,?,?,?,?,?,?)""",
            (row["report_id"], indicator_id, name, unit, row["value"],
             row["period_type"], row["period_year"], row["period_index"],
             "verified" if verified else "pending",
             row["reviewer_id"] if verified else None,
             row["reviewed_at"] if verified else None,
             "Imported from the earlier portal. Counted as verified because RSIM approved the report."
             if verified else "",
             row["position"], row["created_at"]),
        )
    if conn.execute("SELECT COUNT(*) FROM figures WHERE source = 'officer'").fetchone()[0] != len(legacy):
        raise RuntimeError("Not every key figure was copied to figures.")
    conn.execute("DROP TABLE metrics")
    _run_script(conn, _METRICS_COMPAT_SQL)


def _m7_units(conn):
    """Bring the units table in line with the Ministry's list. Existing units are renamed in place."""
    for name, short, kind, order in SEED_UNITS:
        row = conn.execute("SELECT id FROM units WHERE short_name = ?", (short,)).fetchone()
        if not row and short in OLD_SHORT_NAMES:
            row = conn.execute("SELECT id FROM units WHERE short_name = ?", (OLD_SHORT_NAMES[short],)).fetchone()
        if not row:
            row = conn.execute("SELECT id FROM units WHERE name = ?", (name,)).fetchone()
        if row:
            conn.execute("UPDATE units SET name = ?, short_name = ?, kind = ?, sort_order = ? WHERE id = ?",
                         (name, short, kind, order, row["id"]))
        else:
            conn.execute("INSERT INTO units (name, short_name, kind, sort_order) VALUES (?,?,?,?)",
                         (name, short, kind, order))


MIGRATIONS = [
    (1, "original reporting portal", _m1_baseline),
    (2, "report kinds: optional unit and period", _m2_report_kinds),
    (3, "files with checksums", _m3_files),
    (4, "indicator registry and figures", _m4_registry),
    (5, "extraction, summaries, jobs, presentations", _m5_pipeline),
    (6, "move key figures into figures", _m6_import_metrics),
    (7, "the Ministry's directorates and agencies", _m7_units),
]
LATEST_VERSION = MIGRATIONS[-1][0]


def schema_version():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    try:
        return conn.execute("PRAGMA user_version").fetchone()[0]
    finally:
        conn.close()


def backup_database(label):
    """Copy the live database to data/backups/ and return the path."""
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    path = os.path.join(BACKUP_DIR, f"reports-{label}-{stamp}.db")
    source, target = sqlite3.connect(DB_PATH, timeout=15), sqlite3.connect(path)
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()
    return path


def migrate(migrations=None):
    """Bring the database up to the latest schema. Returns the version it ends on.

    Each migration runs in its own transaction together with its version bump. Foreign keys
    are switched off while tables are rebuilt (otherwise dropping the old reports table
    would cascade-delete everything that points at it) and checked afterwards.
    """
    migrations = migrations or MIGRATIONS
    latest = migrations[-1][0]
    conn = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        current = conn.execute("PRAGMA user_version").fetchone()[0]
        if current > latest:
            raise RuntimeError(
                f"This database is at version {current}, newer than this program understands ({latest}). "
                "Update the program instead of opening the database with an older copy."
            )
        pending = [m for m in migrations if m[0] > current]
        if not pending:
            return current
        has_data = conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'").fetchone()[0] > 0
        if has_data:
            backup_database(f"before-v{latest}")
        conn.execute("PRAGMA foreign_keys = OFF")
        known_violations = len(conn.execute("PRAGMA foreign_key_check").fetchall())
        for version, _description, run in pending:
            conn.execute("BEGIN IMMEDIATE")
            try:
                run(conn)
                if len(conn.execute("PRAGMA foreign_key_check").fetchall()) > known_violations:
                    raise RuntimeError(f"Migration {version} left broken references between tables.")
                conn.execute(f"PRAGMA user_version = {int(version)}")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        if has_data:
            conn.execute(
                "INSERT INTO audit (at, user_id, username, action, detail) VALUES (?, NULL, NULL, ?, ?)",
                (now(), "schema_migrated", f"version {current} to {latest}"),
            )
        return latest
    finally:
        conn.close()


def init_db():
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    migrate()
    conn = connect()
    try:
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
    if not period_type or not year:
        return "No period"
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


# --------------------------------------------------------------------- files

def find_duplicate_file(conn, sha256, exclude_report_id=None):
    """The earliest stored file with this checksum, with its report, or None.

    Returns a row with file_id, original_name, report_id and report_title.
    """
    sql = (
        "SELECT f.id AS file_id, f.original_name, f.report_id, r.title AS report_title "
        "FROM files f JOIN reports r ON r.id = f.report_id WHERE f.sha256 = ?"
    )
    params = [sha256]
    if exclude_report_id is not None:
        sql += " AND f.report_id != ?"
        params.append(exclude_report_id)
    return conn.execute(sql + " ORDER BY f.id LIMIT 1", params).fetchone()


# ---------------------------------------------------------------- composite

def unit_status_for_period(conn, period_type, year, index):
    """One row per active unit with its report (if any) for the period."""
    return conn.execute(
        """
        SELECT u.id AS unit_id, u.name, u.short_name, u.kind, u.sort_order,
               r.id AS report_id, r.status, r.submitted_at, r.reviewed_at
        FROM units u
        LEFT JOIN reports r
          ON r.unit_id = u.id AND r.kind = 'unit_report'
         AND r.period_type = ? AND r.period_year = ? AND r.period_index = ?
        WHERE u.active = 1
        ORDER BY CASE u.kind WHEN 'Directorate' THEN 0 WHEN 'Unit' THEN 1 ELSE 2 END,
                 u.sort_order, u.name
        """,
        (period_type, year, index),
    ).fetchall()


def composite_indicators(conn, period_type, year, index, indicator_id=None):
    """Combine verified figures for one period, using each indicator's own rule.

    A figure counts only if all of these hold:
      * RSIM has verified it (verified or edited), so it is tied to a registry indicator
      * it belongs to the period asked for
      * its report is an approved unit report (returning a report takes its figures out again)
    If a unit has several verified figures for the same indicator and period, only the most
    recently verified one counts, so a correction replaces rather than doubles.

    Each result has the keys the page already uses (name, unit_label, parts, total, average,
    low, high, count) plus rule and result, the number the indicator's rule produces.
    """
    rows = conn.execute(
        """
        SELECT f.id AS figure_id, f.value, f.verified_at,
               i.id AS indicator_id, i.name, i.unit_label, i.aggregation,
               u.id AS unit_id, u.short_name
        FROM figures f
        JOIN indicators i ON i.id = f.indicator_id
        JOIN reports r ON r.id = f.report_id
        JOIN units u ON u.id = r.unit_id
        WHERE f.status IN ('verified','edited')
          AND r.status = 'approved' AND r.kind = 'unit_report'
          AND f.period_type = ? AND f.period_year = ? AND f.period_index = ?
          AND (? IS NULL OR f.indicator_id = ?)
        ORDER BY i.sort_order, i.name COLLATE NOCASE, u.sort_order, u.short_name,
                 f.verified_at, f.id
        """,
        (period_type, year, index, indicator_id, indicator_id),
    ).fetchall()
    newest = {}
    for row in rows:  # later rows are newer, and assigning keeps the first row's place in the order
        newest[(row["indicator_id"], row["unit_id"])] = row
    groups = {}
    for row in newest.values():
        g = groups.setdefault(row["indicator_id"], {
            "indicator_id": row["indicator_id"], "name": row["name"],
            "unit_label": row["unit_label"], "rule": row["aggregation"], "parts": [], "_rows": [],
        })
        g["parts"].append((row["short_name"], row["value"]))
        g["_rows"].append(row)
    result = []
    for g in groups.values():
        values = [v for _, v in g["parts"]]
        g["total"] = sum(values)
        g["average"] = sum(values) / len(values)
        g["low"], g["high"], g["count"] = min(values), max(values), len(values)
        if g["rule"] == "sum":
            g["result"] = g["total"]
        elif g["rule"] == "average":
            g["result"] = g["average"]
        else:
            g["result"] = max(g["_rows"], key=lambda r: (r["verified_at"] or "", r["figure_id"]))["value"]
        del g["_rows"]
        result.append(g)
    return result


def latest_quarter_with_approved(conn):
    row = conn.execute(
        "SELECT period_year, period_index FROM reports "
        "WHERE status = 'approved' AND kind = 'unit_report' AND period_type = 'Quarterly' "
        "ORDER BY period_year DESC, period_index DESC LIMIT 1"
    ).fetchone()
    return (row["period_year"], row["period_index"]) if row else None


def indicators_with_data(conn, period_type):
    """Indicators that have at least one official figure in an approved unit report, for a period type."""
    return conn.execute(
        """
        SELECT i.id, i.name, i.unit_label, i.aggregation, i.category
        FROM indicators i
        WHERE i.active = 1 AND EXISTS (
            SELECT 1 FROM figures f JOIN reports r ON r.id = f.report_id
            WHERE f.indicator_id = i.id AND f.status IN ('verified','edited')
              AND r.status = 'approved' AND r.kind = 'unit_report' AND f.period_type = ?)
        ORDER BY i.sort_order, i.name COLLATE NOCASE
        """,
        (period_type,),
    ).fetchall()


def indicator_series(conn, indicator_id, period_type):
    """One indicator over time: [{year, index, result, count, rule}] for every period that has official data."""
    periods = conn.execute(
        """
        SELECT DISTINCT f.period_year, f.period_index
        FROM figures f JOIN reports r ON r.id = f.report_id
        WHERE f.indicator_id = ? AND f.period_type = ? AND f.status IN ('verified','edited')
          AND r.status = 'approved' AND r.kind = 'unit_report'
        ORDER BY 1, 2
        """,
        (indicator_id, period_type),
    ).fetchall()
    series = []
    for p in periods:
        found = composite_indicators(conn, period_type, p[0], p[1], indicator_id=indicator_id)
        if found:
            series.append({"year": p[0], "index": p[1], "result": found[0]["result"],
                           "count": found[0]["count"], "rule": found[0]["rule"]})
    return series


def enqueue_analysis(conn, file_id, report_id):
    """Queue a file for the background worker (text extraction, summary, candidate figures)."""
    conn.execute("UPDATE files SET analysis_status = 'queued', analysis_error = '' WHERE id = ?", (file_id,))
    conn.execute(
        "INSERT INTO jobs (kind, file_id, report_id, status, step, created_at) VALUES ('analyse_file', ?, ?, 'queued', 'Waiting', ?)",
        (file_id, report_id, now()),
    )


def link_pending_figures(conn, indicator_id, name):
    """Attach waiting figures with this label to an indicator. They stay pending: a person still verifies them."""
    conn.execute(
        "UPDATE figures SET indicator_id = ? WHERE status = 'pending' AND indicator_id IS NULL AND label = ? COLLATE NOCASE",
        (indicator_id, normalise_name(name)),
    )


# ---------------------------------------------------------------------- demo

DEMO_PASSWORD = "Demo-pass-2026"
# People with their own names in the demo. Every other unit gets a generic officer account.
DEMO_NAMED = {"NCA": "Kwame Boateng", "NITA": "Ama Owusu", "DPA": "Yaw Darko", "PPBME": "Abena Asare"}
DEMO_STAFF = [
    ("rsim.demo", "Efua Mensah (RSIM staff)", "rsim"),
    ("exec.demo", "Chief Director (demo)", "executive"),
    ("admin.demo", "Administrator (demo)", "admin"),
]


def demo_username(short_name):
    """nca.demo, gmet.demo, and so on. The RSIM directorate's officer cannot take rsim.demo (RSIM staff)."""
    name = "".join(c for c in short_name.lower() if c.isalnum()) + ".demo"
    return "rsim.unit.demo" if name == "rsim.demo" else name


def demo_accounts(conn):
    """Every demo account, for printing: (username, role, unit short name or '')."""
    return conn.execute(
        "SELECT u.username, u.role, COALESCE(un.short_name, '') AS unit FROM users u "
        "LEFT JOIN units un ON un.id = u.unit_id WHERE u.username LIKE '%.demo' "
        "ORDER BY CASE u.role WHEN 'admin' THEN 0 WHEN 'rsim' THEN 1 WHEN 'executive' THEN 2 ELSE 3 END, un.sort_order, u.username"
    ).fetchall()


# Demo accounts from before the units were renamed: old username -> the account that replaces it.
LEGACY_DEMO_USERS = {"ppme.demo": "ppbme.demo", "dpc.demo": "dpa.demo"}


def remove_legacy_demo_users(conn):
    """Delete the old demo accounts, handing anything they own to the account that replaces them."""
    for old, new in LEGACY_DEMO_USERS.items():
        gone = conn.execute("SELECT id FROM users WHERE username = ?", (old,)).fetchone()
        keep = conn.execute("SELECT id FROM users WHERE username = ?", (new,)).fetchone()
        if not gone or not keep:
            continue
        for table, column in (("reports", "author_id"), ("reports", "reviewer_id"), ("files", "uploaded_by"),
                              ("figures", "verified_by"), ("summaries", "created_by"), ("presentations", "created_by")):
            conn.execute(f"UPDATE {table} SET {column} = ? WHERE {column} = ?", (keep["id"], gone["id"]))
        conn.execute("DELETE FROM users WHERE id = ?", (gone["id"],))


def seed_demo():
    """Sample accounts and reports for trying the portal. Never run this on a live system.

    Creates a staff account for each role and one officer account for every directorate and agency.
    Safe to run again: it only adds what is missing. Returns True if it added anything.
    """
    conn = connect()
    try:
        pw = hash_password(DEMO_PASSWORD)
        units = {r["short_name"]: r["id"] for r in conn.execute("SELECT id, short_name FROM units ORDER BY sort_order")}
        legacy_present = [u for u in LEGACY_DEMO_USERS if conn.execute("SELECT 1 FROM users WHERE username = ?", (u,)).fetchone()]
        wanted = [(u, n, r, None) for u, n, r in DEMO_STAFF]
        for short, unit_id in units.items():
            who = DEMO_NAMED.get(short)
            wanted.append((demo_username(short), f"{who} ({short})" if who else f"{short} officer (demo)", "officer", unit_id))
        ids, added = {}, False
        for username, name, role, unit_id in wanted:
            row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            if row:
                ids[username] = row["id"]
                continue
            cur = conn.execute(
                "INSERT INTO users (username, full_name, password_hash, role, unit_id, must_change, created_at) "
                "VALUES (?,?,?,?,?,0,?)",
                (username, name, pw, role, unit_id, now()),
            )
            ids[username] = cur.lastrowid
            added = True
        remove_legacy_demo_users(conn)
        added = added or bool(legacy_present)
        if conn.execute("SELECT COUNT(*) FROM reports WHERE title LIKE '% Q3 2026 report'").fetchone()[0]:
            conn.commit()
            return added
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
            # Typed figures in an approved report are shown as already verified, so the demo
            # composite has numbers. In every other report they wait for verification.
            verified = status == "approved"
            for pos, (n, v, u) in enumerate(metrics):
                conn.execute(
                    """INSERT INTO figures (report_id, indicator_id, label, unit_label, value, source,
                           period_type, period_year, period_index, status, verified_by, verified_at,
                           position, created_at)
                       VALUES (?,?,?,?,?,'officer','Quarterly',2026,3,?,?,?,?,?)""",
                    (cur.lastrowid, ensure_indicator(conn, n, u), n, u, v,
                     "verified" if verified else "pending",
                     reviewer if verified else None, ts if verified else None, pos, ts),
                )

        add("NCA", "nca.demo", "approved", "", "Completed spectrum audit in two regions.",
            "Field vehicles overdue for servicing.", "Approve funds for vehicle maintenance.",
            [("Complaints resolved", 412, "cases"), ("Sites inspected", 96, "sites")])
        add("NITA", "nita.demo", "approved", "", "Onboarded 14 more institutions to the shared network.",
            "Delays in equipment clearance.", "Fast-track clearance for network equipment.",
            [("Institutions onboarded", 14, "institutions"), ("Sites inspected", 40, "sites")])
        add("DPA", "dpa.demo", "submitted", "", "Registered 230 new data controllers.",
            "Low compliance in small businesses.", "Run an awareness campaign.",
            [("Controllers registered", 230, "entities")])
        add("PPBME", "ppbme.demo", "returned", "Add the figures for monitoring visits and resubmit.",
            "Draft quarterly review framework.", "Late data from agencies.", "Set a fixed data deadline.", [])
        conn.commit()
        return True
    finally:
        conn.close()