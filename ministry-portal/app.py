#!/usr/bin/env python3
"""Ministry reporting portal: web server, routing and request handlers.

Run:  python3 app.py            (http://127.0.0.1:8000)
      python3 app.py --demo     (also loads sample accounts and reports)
"""
import argparse
import hashlib
import hmac
import math
import mimetypes
import os
import re
import secrets
import sys
import threading
import time
import traceback
from email import policy
from email.parser import BytesParser
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import zip_longest
from urllib.parse import parse_qs, quote, urlsplit

import db
import views

STATIC_DIR = os.path.join(db.BASE_DIR, "static")
COOKIE_NAME = "moc_session"
SESSION_SECONDS = 8 * 3600
MAX_BODY = 60 * 1024 * 1024
MAX_FILE = 15 * 1024 * 1024
MAX_FILES_PER_REPORT = 10
MAX_TEXT = 20000
MAX_METRICS = 40
PAGE_SIZE = 25
ALLOWED_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".ppt", ".pptx",
    ".txt", ".png", ".jpg", ".jpeg", ".zip",
}
SECURE_COOKIES = False


# ------------------------------------------------------------------ plumbing

class HTTPError(Exception):
    def __init__(self, status, message=""):
        super().__init__(message)
        self.status = status
        self.message = message


class Response:
    def __init__(self, body=b"", status=200, content_type="text/html; charset=utf-8", headers=None):
        self.body = body.encode("utf-8") if isinstance(body, str) else body
        self.status = status
        self.headers = [("Content-Type", content_type)] + list(headers or [])


def redirect(location, headers=None):
    return Response(b"", 303, headers=[("Location", location)] + list(headers or []))


class Throttle:
    def __init__(self, limit, window):
        self.limit, self.window = limit, window
        self.hits = {}
        self.lock = threading.Lock()

    def _recent(self, key):
        cutoff = time.time() - self.window
        self.hits[key] = [t for t in self.hits.get(key, []) if t > cutoff]
        return self.hits[key]

    def blocked(self, key):
        with self.lock:
            return len(self._recent(key)) >= self.limit

    def add(self, key):
        with self.lock:
            self._recent(key).append(time.time())

    def clear(self, key):
        with self.lock:
            self.hits.pop(key, None)


LOGIN_BY_USER = Throttle(6, 600)
LOGIN_BY_IP = Throttle(50, 600)


class Request:
    def __init__(self, conn, method, path, query, cookies, form, files, ip):
        self.conn, self.method, self.path = conn, method, path
        self.query, self.cookies, self.form, self.files, self.ip = query, cookies, form, files, ip
        self.user = None
        self.session = None
        self.new_cookie = None

    def arg(self, name, default=""):
        return (self.query.get(name) or [default])[0]

    def field(self, name, default=""):
        return (self.form.get(name) or [default])[0]

    def fields(self, name):
        return self.form.get(name, [])

    @property
    def csrf(self):
        return self.session["csrf"] if self.session else ""

    def set_flash(self, kind, text):
        if self.session:
            self.conn.execute(
                "UPDATE sessions SET flash = ? WHERE token_hash = ?",
                (f"{kind}|{text}", self.session["token_hash"]),
            )

    def take_flash(self):
        if not self.session or not self.session["flash"]:
            return None
        raw = self.session["flash"]
        self.conn.execute("UPDATE sessions SET flash = NULL WHERE token_hash = ?", (self.session["token_hash"],))
        self.conn.commit()
        kind, _, text = raw.partition("|")
        return kind, text

    def render(self, html, status=200):
        return Response(html, status)


def parse_multipart(content_type, body):
    header = b"Content-Type: " + content_type.encode("latin-1", "replace") + b"\r\nMIME-Version: 1.0\r\n\r\n"
    msg = BytesParser(policy=policy.default).parsebytes(header + body)
    fields, files = {}, []
    if not msg.is_multipart():
        return fields, files
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        name = str(name)
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if filename is not None:
            files.append((name, filename, payload))
        else:
            fields.setdefault(name, []).append(payload.decode("utf-8", "replace"))
    return fields, files


# --------------------------------------------------------------------- routes

ROUTES = []


def route(method, pattern, access=None):
    """access: 'public', None (any signed-in user) or a tuple of allowed roles."""
    def deco(fn):
        ROUTES.append((method, re.compile(pattern + r"\Z"), fn, access))
        return fn
    return deco


def load_session(req):
    token = req.cookies.get(COOKIE_NAME)
    if not token:
        return
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    sess = req.conn.execute(
        "SELECT * FROM sessions WHERE token_hash = ? AND expires_at > ?", (token_hash, db.now())
    ).fetchone()
    if not sess:
        return
    user = req.conn.execute(
        "SELECT u.*, un.name AS unit_name, un.short_name AS unit_short "
        "FROM users u LEFT JOIN units un ON un.id = u.unit_id WHERE u.id = ? AND u.active = 1",
        (sess["user_id"],),
    ).fetchone()
    if user:
        req.session, req.user = sess, user


def dispatch(req):
    if req.method == "GET" and req.path.startswith("/static/"):
        return serve_static(req.path[len("/static/"):])
    if req.path == "/favicon.ico":
        return Response(b"", 204)
    load_session(req)

    path_matched = False
    for method, rx, fn, access in ROUTES:
        m = rx.match(req.path)
        if not m:
            continue
        path_matched = True
        if method != req.method:
            continue
        if access != "public":
            if not req.user:
                return redirect("/login")
            if req.user["must_change"] and req.path not in ("/password", "/logout"):
                return redirect("/password")
            if access and req.user["role"] not in access:
                raise HTTPError(403, "Your role does not have access to this page.")
        if req.method == "POST" and req.user:
            sent = req.field("csrf")
            if not sent or not hmac.compare_digest(sent, req.csrf):
                raise HTTPError(403, "This form has expired. Go back, reload the page and try again.")
        return fn(req, *m.groups())
    if path_matched:
        raise HTTPError(405, "That action is not supported.")
    raise HTTPError(404, "We could not find that page.")


def serve_static(name):
    if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
        raise HTTPError(404)
    path = os.path.join(STATIC_DIR, name)
    if not os.path.isfile(path):
        raise HTTPError(404)
    with open(path, "rb") as fh:
        data = fh.read()
    ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
    if ctype.startswith("text/"):
        ctype += "; charset=utf-8"
    return Response(data, 200, ctype, [("Cache-Control", "public, max-age=300")])


# ----------------------------------------------------------- public + account

@route("GET", r"/", "public")
def home(req):
    if req.user:
        return redirect("/dashboard")
    units = req.conn.execute(
        "SELECT name, short_name, kind FROM units WHERE active = 1 "
        "ORDER BY CASE kind WHEN 'Directorate' THEN 0 WHEN 'Unit' THEN 1 ELSE 2 END, sort_order, name"
    ).fetchall()
    return req.render(views.page_home(req, units))


@route("GET", r"/login", "public")
def login_form(req):
    if req.user:
        return redirect("/dashboard")
    notice = "You have been signed out." if req.arg("msg") == "out" else ""
    return req.render(views.page_login(req, notice=notice))


@route("POST", r"/login", "public")
def login_submit(req):
    username = req.field("username").strip()[:80]
    password = req.field("password")[:200]
    ukey, ikey = f"u:{username.lower()}", f"ip:{req.ip}"
    if LOGIN_BY_USER.blocked(ukey) or LOGIN_BY_IP.blocked(ikey):
        return req.render(
            views.page_login(req, error="Too many sign-in attempts. Wait 10 minutes and try again.", username=username),
            429,
        )
    row = req.conn.execute("SELECT * FROM users WHERE username = ? AND active = 1", (username,)).fetchone()
    if row and db.verify_password(password, row["password_hash"]):
        LOGIN_BY_USER.clear(ukey)
        token = secrets.token_urlsafe(32)
        expires = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() + SESSION_SECONDS))
        req.conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (db.now(),))
        req.conn.execute(
            "INSERT INTO sessions (token_hash, user_id, csrf, created_at, expires_at) VALUES (?,?,?,?,?)",
            (hashlib.sha256(token.encode()).hexdigest(), row["id"], secrets.token_urlsafe(24), db.now(), expires),
        )
        db.audit(req.conn, row, "login")
        cookie = f"{COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_SECONDS}"
        if SECURE_COOKIES:
            cookie += "; Secure"
        return redirect("/password" if row["must_change"] else "/dashboard", [("Set-Cookie", cookie)])
    if not row:
        db.burn_password_check(password)
    LOGIN_BY_USER.add(ukey)
    LOGIN_BY_IP.add(ikey)
    return req.render(
        views.page_login(req, error="That username and password do not match.", username=username), 401
    )


@route("POST", r"/logout")
def logout(req):
    req.conn.execute("DELETE FROM sessions WHERE token_hash = ?", (req.session["token_hash"],))
    db.audit(req.conn, req.user, "logout")
    cookie = f"{COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
    return redirect("/login?msg=out", [("Set-Cookie", cookie)])


@route("GET", r"/password")
def password_form(req):
    return req.render(views.page_password(req))


@route("POST", r"/password")
def password_submit(req):
    current, new, again = req.field("current"), req.field("new"), req.field("again")
    error = None
    if not db.verify_password(current, req.user["password_hash"]):
        error = "The current password is not correct."
    elif new != again:
        error = "The two new passwords do not match."
    elif new == current:
        error = "Choose a password you have not used for this account."
    else:
        error = db.password_problem(new, req.user["username"])
    if error:
        return req.render(views.page_password(req, error=error), 400)
    req.conn.execute(
        "UPDATE users SET password_hash = ?, must_change = 0 WHERE id = ?", (db.hash_password(new), req.user["id"])
    )
    # End every other session for this account.
    req.conn.execute(
        "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", (req.user["id"], req.session["token_hash"])
    )
    db.audit(req.conn, req.user, "password_changed")
    req.set_flash("ok", "Your password has been changed.")
    return redirect("/dashboard")


# ------------------------------------------------------------------ dashboard

def to_int(text, default):
    try:
        return int(text)
    except (TypeError, ValueError):
        return default


def status_counts(rows):
    counts = {"approved": 0, "submitted": 0, "returned": 0, "draft": 0, "none": 0}
    for r in rows:
        counts[r["status"] or "none"] += 1
    return counts


@route("GET", r"/dashboard")
def dashboard(req):
    conn, user = req.conn, req.user
    cy, ci = db.current_period("Quarterly")
    ctx = {"year": cy, "index": ci, "label": db.period_label("Quarterly", cy, ci)}
    role = user["role"]
    if role == "officer":
        if not user["unit_id"]:
            raise HTTPError(403, "Your account is not linked to a directorate or agency. Ask an administrator to fix this.")
        ctx["current"] = conn.execute(
            "SELECT id, status FROM reports WHERE unit_id = ? AND period_type = 'Quarterly' "
            "AND period_year = ? AND period_index = ?", (user["unit_id"], cy, ci)
        ).fetchone()
        ctx["returned"] = conn.execute(
            "SELECT id, title, review_comment FROM reports WHERE unit_id = ? AND status = 'returned' "
            "ORDER BY updated_at DESC", (user["unit_id"],)
        ).fetchall()
        ctx["recent"] = conn.execute(
            "SELECT r.*, u.short_name AS unit_short FROM reports r JOIN units u ON u.id = r.unit_id "
            "WHERE r.unit_id = ? ORDER BY r.period_year DESC, r.period_index DESC, r.id DESC LIMIT 8",
            (user["unit_id"],),
        ).fetchall()
    elif role == "rsim":
        ctx["awaiting"] = conn.execute(
            "SELECT r.id, r.title, r.period_type, r.period_year, r.period_index, r.submitted_at, "
            "u.short_name AS unit_short FROM reports r JOIN units u ON u.id = r.unit_id "
            "WHERE r.status = 'submitted' ORDER BY r.submitted_at LIMIT 10"
        ).fetchall()
        ctx["awaiting_total"] = conn.execute("SELECT COUNT(*) FROM reports WHERE status = 'submitted'").fetchone()[0]
        rows = db.unit_status_for_period(conn, "Quarterly", cy, ci)
        ctx["rows"], ctx["counts"] = rows, status_counts(rows)
    elif role == "executive":
        latest = db.latest_quarter_with_approved(conn) or (cy, ci)
        ctx["year"], ctx["index"] = latest
        ctx["label"] = db.period_label("Quarterly", *latest)
        rows = db.unit_status_for_period(conn, "Quarterly", *latest)
        ctx["rows"], ctx["counts"] = rows, status_counts(rows)
        ctx["recent"] = conn.execute(
            "SELECT r.*, u.short_name AS unit_short FROM reports r JOIN units u ON u.id = r.unit_id "
            "WHERE r.status = 'approved' ORDER BY r.reviewed_at DESC LIMIT 8"
        ).fetchall()
    else:
        ctx["users"] = conn.execute("SELECT COUNT(*) FROM users WHERE active = 1").fetchone()[0]
        ctx["units"] = conn.execute("SELECT COUNT(*) FROM units WHERE active = 1").fetchone()[0]
        ctx["audit"] = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 8").fetchall()
    return req.render(views.page_dashboard(req, ctx))


# -------------------------------------------------------------------- reports

REPORT_SELECT = (
    "SELECT r.*, u.name AS unit_name, u.short_name AS unit_short, u.kind AS unit_kind, "
    "a.full_name AS author_name, rv.full_name AS reviewer_name "
    "FROM reports r JOIN units u ON u.id = r.unit_id JOIN users a ON a.id = r.author_id "
    "LEFT JOIN users rv ON rv.id = r.reviewer_id "
)


def get_report(conn, report_id):
    return conn.execute(REPORT_SELECT + "WHERE r.id = ?", (report_id,)).fetchone()


def can_view(user, r):
    role = user["role"]
    if role in ("rsim", "admin"):
        return True
    if role == "executive":
        return r["status"] == "approved"
    return role == "officer" and r["unit_id"] == user["unit_id"]


def can_edit(user, r):
    return (
        user["role"] == "officer"
        and r["unit_id"] == user["unit_id"]
        and r["status"] in ("draft", "returned")
    )


def load_report_or_404(req, report_id):
    r = get_report(req.conn, int(report_id))
    # A report the person may not see looks the same as one that does not exist.
    if not r or not can_view(req.user, r):
        raise HTTPError(404, "We could not find that report.")
    return r


def report_data_from_row(conn, r):
    data = {k: r[k] for k in r.keys()}
    data["label"] = db.period_label(r["period_type"], r["period_year"], r["period_index"])
    data["metrics"] = [
        {"name": m["name"], "value": format_number(m["value"]), "unit_label": m["unit_label"]}
        for m in conn.execute("SELECT * FROM metrics WHERE report_id = ? ORDER BY position, id", (r["id"],))
    ]
    return data


def format_number(v):
    return str(int(v)) if float(v).is_integer() else f"{v:g}"


def parse_report_form(req, unit):
    """Read the report form. Returns (data, errors)."""
    errors = {}
    ptype = req.field("period_type") or "Quarterly"
    try:
        year, index = int(req.field("period_year")), int(req.field("period_index"))
    except ValueError:
        year, index = 0, 0
    if not db.valid_period(ptype, year, index):
        errors["period"] = "Choose a valid reporting period."
    data = {
        "period_type": ptype, "period_year": year, "period_index": index,
        "unit_id": unit["id"], "unit_name": unit["name"], "unit_short": unit["short_name"],
    }
    data["label"] = db.period_label(ptype, year, index) if "period" not in errors else ""
    for key in ("title", "summary", "activities", "achievements", "challenges", "recommendations"):
        text = req.field(key).replace("\r\n", "\n").replace("\r", "\n").strip()
        if len(text) > (200 if key == "title" else MAX_TEXT):
            errors[key] = f"This is too long. The limit is {200 if key == 'title' else MAX_TEXT:,} characters."
        data[key] = text
    if not data["title"]:
        errors["title"] = "Give the report a title."
    metrics = []
    rows = zip_longest(req.fields("metric_name"), req.fields("metric_value"), req.fields("metric_unit"), fillvalue="")
    for name, raw, unit_label in rows:
        name, raw, unit_label = name.strip(), raw.strip(), unit_label.strip()
        if not (name or raw):
            continue
        entry = {"name": name[:120], "value": raw, "unit_label": unit_label[:30]}
        try:
            number = float(raw.replace(",", "").replace(" ", ""))
            if not math.isfinite(number) or abs(number) >= 1e15:
                raise ValueError
            entry["number"] = number
        except ValueError:
            errors["metrics"] = "Each indicator needs a name and a number, for example 412."
        if not name:
            errors["metrics"] = "Each indicator needs a name and a number, for example 412."
        metrics.append(entry)
    if len(metrics) > MAX_METRICS:
        errors["metrics"] = f"You can add up to {MAX_METRICS} indicators."
    data["metrics"] = metrics
    return data, errors


def submit_problems(data):
    missing = [label for key, label in (("summary", "summary"), ("activities", "activities"),
                                        ("achievements", "achievements")) if not data[key]]
    return missing


def collect_uploads(req, existing_count):
    """Validate uploaded files. Returns (files, error)."""
    files = [(n, f, b) for n, f, b in req.files if n == "files" and f]
    if existing_count + len(files) > MAX_FILES_PER_REPORT:
        return [], f"A report can have up to {MAX_FILES_PER_REPORT} attachments."
    clean = []
    for _, filename, payload in files:
        name = os.path.basename(filename.replace("\\", "/")).strip()[:150] or "file"
        ext = os.path.splitext(name)[1].lower()
        if ext not in ALLOWED_EXTENSIONS:
            return [], f"“{name}” is not an accepted file type. Attach PDF, Word, Excel, PowerPoint, CSV, text, image or ZIP files."
        if len(payload) > MAX_FILE:
            return [], f"“{name}” is larger than {MAX_FILE // (1024 * 1024)} MB."
        if not payload:
            continue
        clean.append((name, ext, payload))
    return clean, None


def store_uploads(req, report_id, uploads):
    for name, ext, payload in uploads:
        stored = secrets.token_hex(16) + ext
        with open(os.path.join(db.UPLOAD_DIR, stored), "wb") as fh:
            fh.write(payload)
        req.conn.execute(
            "INSERT INTO attachments (report_id, original_name, stored_name, size, uploaded_by, uploaded_at) "
            "VALUES (?,?,?,?,?,?)", (report_id, name, stored, len(payload), req.user["id"], db.now()),
        )


def remove_attachments(req, report_id, ids):
    for raw in ids:
        if not raw.isdigit():
            continue
        row = req.conn.execute(
            "SELECT * FROM attachments WHERE id = ? AND report_id = ?", (int(raw), report_id)
        ).fetchone()
        if row:
            req.conn.execute("DELETE FROM attachments WHERE id = ?", (row["id"],))
            try:
                os.remove(os.path.join(db.UPLOAD_DIR, row["stored_name"]))
            except OSError:
                pass


def write_metrics(conn, report_id, metrics):
    conn.execute("DELETE FROM metrics WHERE report_id = ?", (report_id,))
    for pos, m in enumerate(metrics):
        conn.execute(
            "INSERT INTO metrics (report_id, name, value, unit_label, position) VALUES (?,?,?,?,?)",
            (report_id, m["name"], m["number"], m["unit_label"], pos),
        )


def attachments_for(conn, report_id):
    return conn.execute("SELECT * FROM attachments WHERE report_id = ? ORDER BY id", (report_id,)).fetchall()


def require_unit(req):
    if not req.user["unit_id"]:
        raise HTTPError(403, "Your account is not linked to a directorate or agency. Ask an administrator to fix this.")
    return req.conn.execute("SELECT * FROM units WHERE id = ?", (req.user["unit_id"],)).fetchone()


@route("GET", r"/reports")
def reports_list(req):
    user = req.user
    where, params = [], []
    if user["role"] == "officer":
        where.append("r.unit_id = ?")
        params.append(user["unit_id"] or 0)
    elif user["role"] == "executive":
        where.append("r.status = 'approved'")
    f = {k: req.arg(k).strip() for k in ("unit", "type", "year", "status", "q")}
    if f["unit"].isdigit() and user["role"] != "officer":
        where.append("r.unit_id = ?")
        params.append(int(f["unit"]))
    if f["type"] in db.PERIOD_TYPES:
        where.append("r.period_type = ?")
        params.append(f["type"])
    if f["year"].isdigit():
        where.append("r.period_year = ?")
        params.append(int(f["year"]))
    if f["status"] in db.STATUSES and user["role"] != "executive":
        where.append("r.status = ?")
        params.append(f["status"])
    if f["q"]:
        like = "%" + f["q"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(r.title LIKE ? ESCAPE '\\' OR u.name LIKE ? ESCAPE '\\' OR u.short_name LIKE ? ESCAPE '\\')")
        params += [like, like, like]
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    total = req.conn.execute(
        f"SELECT COUNT(*) FROM reports r JOIN units u ON u.id = r.unit_id {clause}", params
    ).fetchone()[0]
    page = max(1, int(req.arg("page", "1")) if req.arg("page", "1").isdigit() else 1)
    rows = req.conn.execute(
        f"SELECT r.*, u.name AS unit_name, u.short_name AS unit_short FROM reports r "
        f"JOIN units u ON u.id = r.unit_id {clause} "
        f"ORDER BY r.period_year DESC, r.period_index DESC, u.sort_order, r.id DESC LIMIT ? OFFSET ?",
        params + [PAGE_SIZE, (page - 1) * PAGE_SIZE],
    ).fetchall()
    units = req.conn.execute("SELECT id, short_name, name FROM units ORDER BY sort_order, name").fetchall()
    years = [r[0] for r in req.conn.execute("SELECT DISTINCT period_year FROM reports ORDER BY 1 DESC")]
    return req.render(views.page_reports(req, rows, f, units, years, total, page, PAGE_SIZE))


@route("GET", r"/reports/new", ("officer",))
def report_new_form(req):
    unit = require_unit(req)
    ptype = req.arg("type") or "Quarterly"
    if ptype not in db.PERIOD_TYPES:
        ptype = "Quarterly"
    cy, ci = db.current_period(ptype)
    year, index = to_int(req.arg("year"), cy), to_int(req.arg("index"), ci)
    if not db.valid_period(ptype, year, index):
        year, index = (year, ci) if db.valid_period(ptype, year, ci) else (cy, ci)
    existing = req.conn.execute(
        "SELECT id FROM reports WHERE unit_id = ? AND period_type = ? AND period_year = ? AND period_index = ?",
        (unit["id"], ptype, year, index),
    ).fetchone()
    if existing:
        req.set_flash("info", f"{unit['short_name']} already has a report for {db.period_label(ptype, year, index)}.")
        return redirect(f"/reports/{existing['id']}")
    label = db.period_label(ptype, year, index)
    data = {
        "period_type": ptype, "period_year": year, "period_index": index, "label": label,
        "unit_id": unit["id"], "unit_name": unit["name"], "unit_short": unit["short_name"],
        "title": f"{unit['short_name']} {label} report",
        "summary": "", "activities": "", "achievements": "", "challenges": "", "recommendations": "",
        "metrics": [], "status": "draft", "review_comment": "",
    }
    return req.render(views.page_report_form(req, data, {}, [], is_new=True))


@route("POST", r"/reports/new", ("officer",))
def report_new_submit(req):
    unit = require_unit(req)
    data, errors = parse_report_form(req, unit)
    uploads, upload_error = collect_uploads(req, 0)
    if upload_error:
        errors["files"] = upload_error
    action = req.field("action")
    if action == "submit":
        missing = submit_problems(data)
        if missing:
            errors["submit"] = "Before submitting, fill in: " + ", ".join(missing) + "."
    if "period" not in errors:
        dup = req.conn.execute(
            "SELECT id FROM reports WHERE unit_id = ? AND period_type = ? AND period_year = ? AND period_index = ?",
            (unit["id"], data["period_type"], data["period_year"], data["period_index"]),
        ).fetchone()
        if dup:
            req.set_flash("info", f"{unit['short_name']} already has a report for {data['label']}.")
            return redirect(f"/reports/{dup['id']}")
    if errors:
        data.update(status="draft", review_comment="")
        return req.render(views.page_report_form(req, data, errors, [], is_new=True), 400)
    submitting = action == "submit"
    ts = db.now()
    cur = req.conn.execute(
        """INSERT INTO reports (unit_id, author_id, period_type, period_year, period_index, title, summary,
               activities, achievements, challenges, recommendations, status, submitted_at, created_at, updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (unit["id"], req.user["id"], data["period_type"], data["period_year"], data["period_index"],
         data["title"], data["summary"], data["activities"], data["achievements"], data["challenges"],
         data["recommendations"], "submitted" if submitting else "draft", ts if submitting else None, ts, ts),
    )
    rid = cur.lastrowid
    write_metrics(req.conn, rid, data["metrics"])
    store_uploads(req, rid, uploads)
    db.audit(req.conn, req.user, "report_submitted" if submitting else "report_created", f"report {rid}")
    req.set_flash("ok", "Report submitted to RSIM for review." if submitting else "Draft saved.")
    return redirect(f"/reports/{rid}")


@route("GET", r"/reports/(\d+)")
def report_view(req, rid):
    r = load_report_or_404(req, rid)
    return req.render(views.page_report_view(
        req, report_data_from_row(req.conn, r), attachments_for(req.conn, r["id"]),
        can_edit(req.user, r), req.user["role"] == "rsim" and r["status"] in ("submitted", "approved"),
    ))


@route("GET", r"/reports/(\d+)/edit", ("officer",))
def report_edit_form(req, rid):
    r = load_report_or_404(req, rid)
    if not can_edit(req.user, r):
        raise HTTPError(403, "This report is locked. Only drafts and returned reports can be edited.")
    return req.render(views.page_report_form(
        req, report_data_from_row(req.conn, r), {}, attachments_for(req.conn, r["id"]), is_new=False
    ))


@route("POST", r"/reports/(\d+)/edit", ("officer",))
def report_edit_submit(req, rid):
    r = load_report_or_404(req, rid)
    if not can_edit(req.user, r):
        raise HTTPError(403, "This report is locked. Only drafts and returned reports can be edited.")
    unit = require_unit(req)
    data, errors = parse_report_form(req, unit)
    data.update(period_type=r["period_type"], period_year=r["period_year"], period_index=r["period_index"])
    data["label"] = db.period_label(r["period_type"], r["period_year"], r["period_index"])
    errors.pop("period", None)
    keep_ids = set(req.fields("remove_attachment"))
    existing = attachments_for(req.conn, r["id"])
    remaining = len([a for a in existing if str(a["id"]) not in keep_ids])
    uploads, upload_error = collect_uploads(req, remaining)
    if upload_error:
        errors["files"] = upload_error
    action = req.field("action")
    if action == "submit":
        missing = submit_problems(data)
        if missing:
            errors["submit"] = "Before submitting, fill in: " + ", ".join(missing) + "."
    if errors:
        data.update(id=r["id"], status=r["status"], review_comment=r["review_comment"])
        return req.render(views.page_report_form(req, data, errors, existing, is_new=False), 400)
    submitting = action == "submit"
    ts = db.now()
    req.conn.execute(
        """UPDATE reports SET title=?, summary=?, activities=?, achievements=?, challenges=?, recommendations=?,
               status=?, submitted_at=?, updated_at=? WHERE id=?""",
        (data["title"], data["summary"], data["activities"], data["achievements"], data["challenges"],
         data["recommendations"], "submitted" if submitting else r["status"],
         ts if submitting else r["submitted_at"], ts, r["id"]),
    )
    write_metrics(req.conn, r["id"], data["metrics"])
    remove_attachments(req, r["id"], keep_ids)
    store_uploads(req, r["id"], uploads)
    db.audit(req.conn, req.user, "report_submitted" if submitting else "report_updated", f"report {r['id']}")
    req.set_flash("ok", "Report submitted to RSIM for review." if submitting else "Changes saved.")
    return redirect(f"/reports/{r['id']}")


@route("POST", r"/reports/(\d+)/submit", ("officer",))
def report_submit(req, rid):
    r = load_report_or_404(req, rid)
    if not can_edit(req.user, r):
        raise HTTPError(403, "This report cannot be submitted in its current state.")
    data = report_data_from_row(req.conn, r)
    missing = submit_problems(data)
    if missing:
        req.set_flash("error", "Before submitting, fill in: " + ", ".join(missing) + ".")
        return redirect(f"/reports/{r['id']}/edit")
    ts = db.now()
    req.conn.execute(
        "UPDATE reports SET status = 'submitted', submitted_at = ?, updated_at = ? WHERE id = ?", (ts, ts, r["id"])
    )
    db.audit(req.conn, req.user, "report_submitted", f"report {r['id']}")
    req.set_flash("ok", "Report submitted to RSIM for review.")
    return redirect(f"/reports/{r['id']}")


@route("POST", r"/reports/(\d+)/delete", ("officer",))
def report_delete(req, rid):
    r = load_report_or_404(req, rid)
    if r["unit_id"] != req.user["unit_id"] or r["status"] != "draft":
        raise HTTPError(403, "Only drafts can be deleted.")
    for a in attachments_for(req.conn, r["id"]):
        try:
            os.remove(os.path.join(db.UPLOAD_DIR, a["stored_name"]))
        except OSError:
            pass
    req.conn.execute("DELETE FROM reports WHERE id = ?", (r["id"],))
    db.audit(req.conn, req.user, "report_deleted", f"report {r['id']}")
    req.set_flash("ok", "Draft deleted.")
    return redirect("/reports")


@route("POST", r"/reports/(\d+)/review", ("rsim",))
def report_review(req, rid):
    r = load_report_or_404(req, rid)
    decision = req.field("decision")
    comment = req.field("comment").replace("\r\n", "\n").strip()[:2000]
    if decision == "approve" and r["status"] == "submitted":
        new_status, message = "approved", "Report approved. It now counts in the composite."
    elif decision == "return" and r["status"] in ("submitted", "approved"):
        if not comment:
            req.set_flash("error", "Say what needs to change before returning a report.")
            return redirect(f"/reports/{r['id']}")
        new_status, message = "returned", "Report returned to the unit with your comment."
    else:
        raise HTTPError(400, "That decision does not apply to this report.")
    req.conn.execute(
        "UPDATE reports SET status = ?, review_comment = ?, reviewer_id = ?, reviewed_at = ?, updated_at = ? WHERE id = ?",
        (new_status, comment, req.user["id"], db.now(), db.now(), r["id"]),
    )
    db.audit(req.conn, req.user, f"report_{new_status}", f"report {r['id']}")
    req.set_flash("ok", message)
    return redirect(f"/reports/{r['id']}")


@route("GET", r"/review", ("rsim",))
def review_queue(req):
    rows = req.conn.execute(
        "SELECT r.id, r.title, r.period_type, r.period_year, r.period_index, r.submitted_at, "
        "u.name AS unit_name, u.short_name AS unit_short, a.full_name AS author_name "
        "FROM reports r JOIN units u ON u.id = r.unit_id JOIN users a ON a.id = r.author_id "
        "WHERE r.status = 'submitted' ORDER BY r.submitted_at"
    ).fetchall()
    return req.render(views.page_review(req, rows))


@route("GET", r"/files/(\d+)")
def download(req, aid):
    a = req.conn.execute("SELECT * FROM attachments WHERE id = ?", (int(aid),)).fetchone()
    r = get_report(req.conn, a["report_id"]) if a else None
    if not a or not r or not can_view(req.user, r):
        raise HTTPError(404, "We could not find that file.")
    path = os.path.join(db.UPLOAD_DIR, a["stored_name"])
    if not os.path.isfile(path):
        raise HTTPError(404, "That file is no longer on the server.")
    with open(path, "rb") as fh:
        data = fh.read()
    fallback = re.sub(r"[^A-Za-z0-9._-]", "_", a["original_name"]) or "file"
    disposition = f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(a['original_name'])}"
    return Response(data, 200, "application/octet-stream", [("Content-Disposition", disposition)])


# ------------------------------------------------------------------ composite

@route("GET", r"/composite", ("rsim", "executive", "admin"))
def composite(req):
    conn = req.conn
    ptype = req.arg("type") if req.arg("type") in db.PERIOD_TYPES else "Quarterly"
    default = db.latest_quarter_with_approved(conn) if ptype == "Quarterly" else None
    if ptype != "Quarterly" or not default:
        default = db.current_period(ptype)
    year, index = to_int(req.arg("year"), default[0]), to_int(req.arg("index"), default[1])
    if not db.valid_period(ptype, year, index):
        year, index = (year, default[1]) if db.valid_period(ptype, year, default[1]) else default
    rows = db.unit_status_for_period(conn, ptype, year, index)
    approved = conn.execute(
        "SELECT r.*, u.name AS unit_name, u.short_name AS unit_short, u.kind AS unit_kind "
        "FROM reports r JOIN units u ON u.id = r.unit_id "
        "WHERE r.status = 'approved' AND r.period_type = ? AND r.period_year = ? AND r.period_index = ? "
        "ORDER BY CASE u.kind WHEN 'Directorate' THEN 0 WHEN 'Unit' THEN 1 ELSE 2 END, u.sort_order, u.name",
        (ptype, year, index),
    ).fetchall()
    years = {r[0] for r in conn.execute("SELECT DISTINCT period_year FROM reports")}
    years.add(db.current_period("Quarterly")[0])
    years.add(year)
    ctx = {
        "type": ptype, "year": year, "index": index, "label": db.period_label(ptype, year, index),
        "rows": rows, "counts": status_counts(rows), "approved": approved,
        "indicators": db.composite_indicators(conn, ptype, year, index),
        "years": sorted(years, reverse=True),
    }
    return req.render(views.page_composite(req, ctx))


# ---------------------------------------------------------------------- admin

def last_admin_guard(conn, user_id, new_role, new_active):
    """True if this change would leave the portal without an active administrator."""
    if new_role == "admin" and new_active:
        return False
    others = conn.execute(
        "SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1 AND id != ?", (user_id,)
    ).fetchone()[0]
    return others == 0


def units_for_form(conn):
    return conn.execute("SELECT id, name, short_name, kind FROM units WHERE active = 1 ORDER BY sort_order, name").fetchall()


@route("GET", r"/admin/users", ("admin",))
def admin_users(req):
    users = req.conn.execute(
        "SELECT u.*, un.short_name AS unit_short FROM users u LEFT JOIN units un ON un.id = u.unit_id "
        "ORDER BY u.active DESC, u.role, u.full_name"
    ).fetchall()
    return req.render(views.page_admin_users(req, users))


@route("GET", r"/admin/users/new", ("admin",))
def admin_user_new_form(req):
    data = {"username": "", "full_name": "", "role": "officer", "unit_id": "", "active": 1}
    return req.render(views.page_user_form(req, data, units_for_form(req.conn), {}, editing=False))


def read_user_form(req, editing):
    data = {
        "username": req.field("username").strip(),
        "full_name": req.field("full_name").strip()[:120],
        "role": req.field("role"),
        "unit_id": req.field("unit_id"),
        "active": 1 if (not editing or req.field("active") == "1") else 0,
    }
    errors = {}
    if not editing and not re.fullmatch(r"[A-Za-z0-9._-]{3,40}", data["username"]):
        errors["username"] = "Use 3 to 40 letters, numbers, dots, dashes or underscores."
    if not data["full_name"]:
        errors["full_name"] = "Enter the person's full name."
    if data["role"] not in db.ROLES:
        errors["role"] = "Choose a role."
    if data["role"] == "officer":
        if not data["unit_id"].isdigit() or not req.conn.execute(
            "SELECT 1 FROM units WHERE id = ?", (int(data["unit_id"] or 0),)
        ).fetchone():
            errors["unit_id"] = "Officers must belong to a directorate or agency."
    else:
        data["unit_id"] = ""
    return data, errors


@route("POST", r"/admin/users/new", ("admin",))
def admin_user_new_submit(req):
    data, errors = read_user_form(req, editing=False)
    if "username" not in errors and req.conn.execute(
        "SELECT 1 FROM users WHERE username = ?", (data["username"],)
    ).fetchone():
        errors["username"] = "That username is taken."
    if errors:
        return req.render(views.page_user_form(req, data, units_for_form(req.conn), errors, editing=False), 400)
    temp = secrets.token_urlsafe(9)
    req.conn.execute(
        "INSERT INTO users (username, full_name, password_hash, role, unit_id, must_change, created_at) "
        "VALUES (?,?,?,?,?,1,?)",
        (data["username"], data["full_name"], db.hash_password(temp), data["role"],
         int(data["unit_id"]) if data["unit_id"] else None, db.now()),
    )
    db.audit(req.conn, req.user, "user_created", data["username"])
    req.set_flash("secret", f"Account created for {data['username']}. Temporary password: {temp} "
                            "Share it privately. It is shown once and must be changed at first sign-in.")
    return redirect("/admin/users")


@route("GET", r"/admin/users/(\d+)", ("admin",))
def admin_user_edit_form(req, uid):
    row = req.conn.execute("SELECT * FROM users WHERE id = ?", (int(uid),)).fetchone()
    if not row:
        raise HTTPError(404, "We could not find that user.")
    data = {k: row[k] for k in row.keys()}
    data["unit_id"] = str(row["unit_id"] or "")
    return req.render(views.page_user_form(req, data, units_for_form(req.conn), {}, editing=True))


@route("POST", r"/admin/users/(\d+)", ("admin",))
def admin_user_edit_submit(req, uid):
    row = req.conn.execute("SELECT * FROM users WHERE id = ?", (int(uid),)).fetchone()
    if not row:
        raise HTTPError(404, "We could not find that user.")
    data, errors = read_user_form(req, editing=True)
    data["id"], data["username"] = row["id"], row["username"]
    if not errors and last_admin_guard(req.conn, row["id"], data["role"], data["active"]):
        errors["role"] = "At least one active administrator must remain."
    if errors:
        return req.render(views.page_user_form(req, data, units_for_form(req.conn), errors, editing=True), 400)
    req.conn.execute(
        "UPDATE users SET full_name = ?, role = ?, unit_id = ?, active = ? WHERE id = ?",
        (data["full_name"], data["role"], int(data["unit_id"]) if data["unit_id"] else None, data["active"], row["id"]),
    )
    if not data["active"]:
        req.conn.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
    db.audit(req.conn, req.user, "user_updated", row["username"])
    req.set_flash("ok", f"Saved changes for {row['username']}.")
    return redirect("/admin/users")


@route("POST", r"/admin/users/(\d+)/reset", ("admin",))
def admin_user_reset(req, uid):
    row = req.conn.execute("SELECT * FROM users WHERE id = ?", (int(uid),)).fetchone()
    if not row:
        raise HTTPError(404, "We could not find that user.")
    temp = secrets.token_urlsafe(9)
    req.conn.execute("UPDATE users SET password_hash = ?, must_change = 1 WHERE id = ?", (db.hash_password(temp), row["id"]))
    req.conn.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
    db.audit(req.conn, req.user, "password_reset", row["username"])
    req.set_flash("secret", f"New temporary password for {row['username']}: {temp} "
                            "Share it privately. It is shown once and must be changed at next sign-in.")
    return redirect("/admin/users")


@route("GET", r"/admin/units", ("admin",))
def admin_units(req):
    units = req.conn.execute(
        "SELECT u.*, (SELECT COUNT(*) FROM reports r WHERE r.unit_id = u.id) AS report_count "
        "FROM units u ORDER BY u.active DESC, u.sort_order, u.name"
    ).fetchall()
    return req.render(views.page_admin_units(req, units))


@route("GET", r"/admin/units/new", ("admin",))
def admin_unit_new_form(req):
    data = {"name": "", "short_name": "", "kind": "Agency", "sort_order": 200, "active": 1}
    return req.render(views.page_unit_form(req, data, {}, editing=False))


def read_unit_form(req, unit_id=None):
    data = {
        "name": req.field("name").strip()[:200],
        "short_name": req.field("short_name").strip()[:20],
        "kind": req.field("kind"),
        "sort_order": req.field("sort_order").strip(),
        "active": 1 if (unit_id is None or req.field("active") == "1") else 0,
    }
    errors = {}
    if not data["name"]:
        errors["name"] = "Enter the full name."
    if not data["short_name"]:
        errors["short_name"] = "Enter a short name, such as NCA."
    if data["kind"] not in db.UNIT_KINDS:
        errors["kind"] = "Choose a type."
    try:
        data["sort_order"] = int(data["sort_order"] or 0)
    except ValueError:
        errors["sort_order"] = "Enter a whole number."
    if "name" not in errors:
        dup = req.conn.execute(
            "SELECT id FROM units WHERE name = ? AND id != ?", (data["name"], unit_id or 0)
        ).fetchone()
        if dup:
            errors["name"] = "A directorate or agency with this name already exists."
    return data, errors


@route("POST", r"/admin/units/new", ("admin",))
def admin_unit_new_submit(req):
    data, errors = read_unit_form(req)
    if errors:
        return req.render(views.page_unit_form(req, data, errors, editing=False), 400)
    req.conn.execute(
        "INSERT INTO units (name, short_name, kind, sort_order) VALUES (?,?,?,?)",
        (data["name"], data["short_name"], data["kind"], data["sort_order"]),
    )
    db.audit(req.conn, req.user, "unit_created", data["short_name"])
    req.set_flash("ok", f"Added {data['short_name']}.")
    return redirect("/admin/units")


@route("GET", r"/admin/units/(\d+)", ("admin",))
def admin_unit_edit_form(req, uid):
    row = req.conn.execute("SELECT * FROM units WHERE id = ?", (int(uid),)).fetchone()
    if not row:
        raise HTTPError(404, "We could not find that directorate or agency.")
    return req.render(views.page_unit_form(req, {k: row[k] for k in row.keys()}, {}, editing=True))


@route("POST", r"/admin/units/(\d+)", ("admin",))
def admin_unit_edit_submit(req, uid):
    row = req.conn.execute("SELECT * FROM units WHERE id = ?", (int(uid),)).fetchone()
    if not row:
        raise HTTPError(404, "We could not find that directorate or agency.")
    data, errors = read_unit_form(req, row["id"])
    data["id"] = row["id"]
    if errors:
        return req.render(views.page_unit_form(req, data, errors, editing=True), 400)
    req.conn.execute(
        "UPDATE units SET name = ?, short_name = ?, kind = ?, sort_order = ?, active = ? WHERE id = ?",
        (data["name"], data["short_name"], data["kind"], data["sort_order"], data["active"], row["id"]),
    )
    db.audit(req.conn, req.user, "unit_updated", data["short_name"])
    req.set_flash("ok", f"Saved changes for {data['short_name']}.")
    return redirect("/admin/units")


@route("GET", r"/admin/audit", ("admin",))
def admin_audit(req):
    rows = req.conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 300").fetchall()
    return req.render(views.page_audit(req, rows))


# --------------------------------------------------------------------- server

SECURITY_HEADERS = [
    ("Content-Security-Policy",
     "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
     "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "same-origin"),
]


class Handler(BaseHTTPRequestHandler):
    server_version = "MinistryPortal"
    sys_version = ""
    timeout = 30

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.log_date_time_string(), fmt % args))

    def do_GET(self):
        self.handle_request("GET")

    def do_POST(self):
        self.handle_request("POST")

    def same_origin(self):
        origin = self.headers.get("Origin") or self.headers.get("Referer")
        if not origin:
            return True
        if origin == "null":
            return False
        return urlsplit(origin).netloc == self.headers.get("Host", "")

    def handle_request(self, method):
        conn = db.connect()
        req = None
        try:
            parts = urlsplit(self.path)
            cookies = SimpleCookie()
            try:
                cookies.load(self.headers.get("Cookie", ""))
            except Exception:
                cookies = SimpleCookie()
            form, files = {}, []
            if method == "POST":
                if not self.same_origin():
                    raise HTTPError(403, "This request came from another site and was blocked.")
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    raise HTTPError(400, "The request was not valid.")
                if length < 0 or length > MAX_BODY:
                    raise HTTPError(413, "That upload is too large. The limit is 60 MB per form.")
                body = self.rfile.read(length)
                ctype = self.headers.get("Content-Type", "")
                if ctype.startswith("multipart/form-data"):
                    form, files = parse_multipart(ctype, body)
                else:
                    form = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
            req = Request(
                conn, method, parts.path, parse_qs(parts.query, keep_blank_values=True),
                {k: v.value for k, v in cookies.items()}, form, files, self.client_address[0],
            )
            resp = dispatch(req)
            conn.commit()
        except HTTPError as err:
            conn.rollback()
            resp = Response(views.page_error(req or Request(conn, method, "", {}, {}, {}, [], ""), err.status, err.message), err.status)
        except Exception:
            conn.rollback()
            traceback.print_exc()
            resp = Response(
                views.page_error(req or Request(conn, method, "", {}, {}, {}, [], ""), 500,
                                 "Something went wrong on our side. Try again, and tell an administrator if it keeps happening."),
                500,
            )
        finally:
            conn.close()
        self.send_response(resp.status)
        names = {h[0].lower() for h in resp.headers}
        for k, v in resp.headers:
            self.send_header(k, v)
        for k, v in SECURITY_HEADERS:
            self.send_header(k, v)
        if "cache-control" not in names:
            self.send_header("Cache-Control", "no-store")
        if SECURE_COOKIES:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Content-Length", str(len(resp.body)))
        self.end_headers()
        if resp.status != 204:
            self.wfile.write(resp.body)


def main():
    global SECURE_COOKIES
    parser = argparse.ArgumentParser(description="Ministry reporting portal")
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--secure-cookies", action="store_true", help="mark cookies Secure (use behind HTTPS)")
    parser.add_argument("--demo", action="store_true", help="load sample accounts and reports (not for live use)")
    args = parser.parse_args()
    SECURE_COOKIES = args.secure_cookies

    db.init_db()
    created = db.ensure_admin()
    if created:
        print("\nFirst run: administrator account created.")
        print(f"  username: {created[0]}\n  password: {created[1]}")
        print("  Sign in and change the password now. This is shown once.\n")
    if args.demo and db.seed_demo():
        print("Demo data loaded. Demo accounts (password Demo-pass-2026): "
              "rsim.demo, exec.demo, nca.demo, nita.demo, dpc.demo, ppme.demo\n")

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    print(f"Portal running at http://{args.host}:{args.port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
