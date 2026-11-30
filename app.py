#!/usr/bin/env python3
"""Ministry reporting portal: web server, routing and request handlers.

Run:  python3 app.py            (http://127.0.0.1:8000)
      python3 app.py --demo     (also loads sample accounts and reports)
      python3 app.py --dev      (restarts by itself when you save a change; for working on the code)

What this file does, in the order it appears:
  plumbing      requests, responses, sessions, the streaming upload reader
  account       sign in, sign out, password
  dashboard     the landing page for each role
  reports       unit reports: form, files, key figures, submit, review, download
  documents     research papers and other documents (no unit, optional period)
  verification  RSIM checks every figure before it can reach the statistics
  composite     one period across all units
  statistics    indicators compared across years
  admin         users, directorates and agencies, indicators, activity log
  server        the HTTP handler and start-up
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
from collections import namedtuple
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import zip_longest
from urllib.parse import parse_qs, quote, urlsplit

import db
import views

STATIC_DIR = os.path.join(db.BASE_DIR, "static")
COOKIE_NAME = "moc_session"
SESSION_SECONDS = 8 * 3600
MB = 1024 * 1024
MAX_FILE = 200 * MB              # one file
MAX_REQUEST = 1024 * MB          # one form, all its files together
MAX_FORM = 2 * MB                # a form with no files
MAX_FIELD = 400 * 1024           # one text field inside an upload form
MAX_FILES_PER_REPORT = 25
MAX_TEXT = 20000
MAX_METRICS = 40
PAGE_SIZE = 25
CHUNK = 256 * 1024
ALLOWED_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".ppt", ".pptx",
    ".txt", ".png", ".jpg", ".jpeg", ".zip",
}
SECURE_COOKIES = False
DEV = os.environ.get("MOC_DEV") == "1"  # set by --dev: no caching of CSS and JS

# A file that was streamed to disk but not yet attached to a report.
Upload = namedtuple("Upload", "field filename path size sha256")


# ------------------------------------------------------------------ plumbing

class HTTPError(Exception):
    def __init__(self, status, message=""):
        super().__init__(message)
        self.status = status
        self.message = message


class Response:
    def __init__(self, body=b"", status=200, content_type="text/html; charset=utf-8", headers=None, stream_path=None):
        self.body = body.encode("utf-8") if isinstance(body, str) else body
        self.status = status
        self.headers = [("Content-Type", content_type)] + list(headers or [])
        self.stream_path = stream_path  # send this file from disk instead of body (large downloads)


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


def stream_multipart(rfile, content_type, length, expected_csrf=None):
    """Read a multipart form from the socket without holding the files in memory.

    Each file is written to a temporary file in the uploads folder while its SHA-256 and size
    are worked out on the way past. Text fields are collected in memory. Returns
    (fields, uploads). If anything goes wrong the temporary files are removed first.
    """
    m = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type)
    if not m:
        raise HTTPError(400, "The upload was not valid. Reload the page and try again.")
    delim = b"\r\n--" + (m.group(1) or m.group(2)).encode("latin-1", "replace")
    remaining = [length]
    buf = bytearray(b"\r\n")  # a leading CRLF lets the first boundary match like every other one
    fields, uploads, made = {}, [], []
    cut_off = "The upload was cut off before it finished. Check the connection and try again."

    def fill():
        if remaining[0] <= 0:
            return False
        chunk = rfile.read(min(CHUNK, remaining[0]))
        if not chunk:
            remaining[0] = 0
            return False
        remaining[0] -= len(chunk)
        buf.extend(chunk)
        return True

    try:
        # Skip anything before the first boundary.
        while True:
            i = buf.find(delim)
            if i >= 0:
                del buf[: i + len(delim)]
                break
            keep = len(delim) - 1
            if len(buf) > keep:
                del buf[: len(buf) - keep]
            if not fill():
                raise HTTPError(400, cut_off)
        while True:
            while len(buf) < 2:
                if not fill():
                    raise HTTPError(400, cut_off)
            if buf[:2] == b"--":
                break  # the closing boundary
            while True:  # rest of the boundary line
                i = buf.find(b"\r\n")
                if i >= 0:
                    del buf[: i + 2]
                    break
                if len(buf) > 1024 or not fill():
                    raise HTTPError(400, cut_off)
            while True:  # the part's headers
                i = buf.find(b"\r\n\r\n")
                if i >= 0:
                    break
                if len(buf) > 16384:
                    raise HTTPError(400, "The upload was not valid.")
                if not fill():
                    raise HTTPError(400, cut_off)
            head = bytes(buf[:i]).decode("utf-8", "replace")
            del buf[: i + 4]
            disposition = next((ln for ln in head.split("\r\n") if ln.lower().startswith("content-disposition:")), "")
            nm = re.search(r'\bname="([^"]*)"', disposition)
            fn = re.search(r'filename="([^"]*)"', disposition)
            name = nm.group(1) if nm else ""
            filename = fn.group(1) if fn else None

            sink = hasher = collected = tmp = None
            size = 0
            if filename is None:
                collected = bytearray()
            elif filename != "":  # an empty filename is a file box left empty: read it and drop it
                tmp = os.path.join(db.UPLOAD_DIR, ".part-" + secrets.token_hex(12))
                made.append(tmp)
                sink = open(tmp, "wb")
                hasher = hashlib.sha256()
            try:
                while True:
                    i = buf.find(delim)
                    if i >= 0:
                        data, found = bytes(buf[:i]), True
                        del buf[: i + len(delim)]
                    else:
                        cut = max(0, len(buf) - (len(delim) - 1))
                        data, found = bytes(buf[:cut]), False
                        del buf[:cut]
                    if data:
                        if sink is not None:
                            size += len(data)
                            if size > MAX_FILE:
                                raise HTTPError(413, f"A file is larger than {MAX_FILE // MB} MB. Choose a smaller file or split it.")
                            sink.write(data)
                            hasher.update(data)
                        elif collected is not None:
                            collected.extend(data)
                            if len(collected) > MAX_FIELD:
                                raise HTTPError(413, "One of the text boxes is too long.")
                    if found:
                        break
                    if not fill():
                        raise HTTPError(400, cut_off)
            finally:
                if sink is not None:
                    sink.close()
            if sink is not None and name:
                uploads.append(Upload(name, filename, tmp, size, hasher.hexdigest()))
            elif collected is not None and name:
                value = collected.decode("utf-8", "replace")
                fields.setdefault(name, []).append(value)
                if name == "csrf" and expected_csrf is not None and not hmac.compare_digest(value, expected_csrf):
                    raise HTTPError(403, "This form has expired. Go back, reload the page and try again.")
        while remaining[0] > 0:  # read and ignore whatever follows the closing boundary
            rest = rfile.read(min(CHUNK, remaining[0]))
            if not rest:
                break
            remaining[0] -= len(rest)
    except BaseException:
        for path in made:
            try:
                os.remove(path)
            except OSError:
                pass
        raise
    return fields, uploads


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
    return Response(data, 200, ctype, [("Cache-Control", "no-store" if DEV else "public, max-age=300")])


def safe_next(target, default):
    """Only follow a redirect target that stays on this site."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return default


# ----------------------------------------------------------- public + account

@route("GET", r"/", "public")
def home(req):
    return req.render(views.page_home(req))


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


def pending_figure_count(conn):
    """Figures waiting for RSIM, not counting those in reports still being drafted."""
    return conn.execute(
        "SELECT COUNT(*) FROM figures f JOIN reports r ON r.id = f.report_id "
        "WHERE f.status = 'pending' AND r.status != 'draft'"
    ).fetchone()[0]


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
            "SELECT id, status FROM reports WHERE unit_id = ? AND kind = 'unit_report' AND period_type = 'Quarterly' "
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
        ctx["figures_waiting"] = pending_figure_count(conn)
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

# LEFT JOIN on units: research papers and other documents belong to no unit.
REPORT_SELECT = (
    "SELECT r.*, u.name AS unit_name, u.short_name AS unit_short, u.kind AS unit_kind, "
    "a.full_name AS author_name, rv.full_name AS reviewer_name "
    "FROM reports r LEFT JOIN units u ON u.id = r.unit_id JOIN users a ON a.id = r.author_id "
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
    return role == "officer" and r["unit_id"] is not None and r["unit_id"] == user["unit_id"]


def can_edit(user, r):
    return (
        user["role"] == "officer"
        and r["unit_id"] is not None
        and r["unit_id"] == user["unit_id"]
        and r["status"] in ("draft", "returned")
    )


def load_report_or_404(req, report_id):
    r = get_report(req.conn, int(report_id))
    # A report the person may not see looks the same as one that does not exist.
    if not r or not can_view(req.user, r):
        raise HTTPError(404, "We could not find that report.")
    return r


def format_number(v):
    return str(int(v)) if float(v).is_integer() else f"{v:g}"


def figures_for(conn, report_id, role):
    """Figures on a report, as the person is allowed to see them.

    Executives see only official figures. Everyone else who can open the report sees all of them,
    so officers can follow what RSIM did with each number.
    """
    sql = (
        "SELECT f.*, i.name AS indicator_name, fl.original_name AS file_name "
        "FROM figures f LEFT JOIN indicators i ON i.id = f.indicator_id LEFT JOIN files fl ON fl.id = f.file_id "
        "WHERE f.report_id = ? "
    )
    if role == "executive":
        sql += "AND f.status IN ('verified','edited') "
    return conn.execute(sql + "ORDER BY f.source DESC, f.position, f.id", (report_id,)).fetchall()


def duplicate_notes(conn, files):
    """For each file whose checksum matches a file in another report: file id -> that other file and report."""
    notes = {}
    for f in files:
        if f["sha256"]:
            dup = db.find_duplicate_file(conn, f["sha256"], exclude_report_id=f["report_id"])
            if dup:
                notes[f["id"]] = dup
    return notes


def report_data_from_row(conn, r):
    data = {k: r[k] for k in r.keys()}
    data["label"] = db.period_label(r["period_type"], r["period_year"], r["period_index"])
    data["unit_name"] = r["unit_name"] or ""
    data["unit_short"] = r["unit_short"] or ""
    data["kind_label"] = db.KIND_LABELS[r["kind"]]
    data["metrics"] = [
        {"name": m["label"], "value": format_number(m["value"]), "unit_label": m["unit_label"]}
        for m in conn.execute(
            "SELECT * FROM figures WHERE report_id = ? AND source = 'officer' ORDER BY position, id", (r["id"],))
    ]
    return data


def parse_text_fields(req, data, errors):
    for key in ("title", "summary", "activities", "achievements", "challenges", "recommendations"):
        text = req.field(key).replace("\r\n", "\n").replace("\r", "\n").strip()
        if len(text) > (200 if key == "title" else MAX_TEXT):
            errors[key] = f"This is too long. The limit is {200 if key == 'title' else MAX_TEXT:,} characters."
        data[key] = text
    if not data["title"]:
        errors["title"] = "Give the report a title."


def parse_report_form(req, unit):
    """Read the unit report form. Returns (data, errors)."""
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
    parse_text_fields(req, data, errors)
    metrics = []
    rows = zip_longest(req.fields("metric_name"), req.fields("metric_value"), req.fields("metric_unit"), fillvalue="")
    for name, raw, unit_label in rows:
        name, raw, unit_label = name.strip(), raw.strip(), unit_label.strip()
        if not (name or raw):
            continue
        entry = {"name": db.normalise_name(name)[:120], "value": raw, "unit_label": db.normalise_name(unit_label)[:30]}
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


def submit_problems(data, file_count):
    """What is still missing before a unit report can go to RSIM. Only the file is compulsory."""
    problems = []
    if file_count < 1:
        problems.append("attach at least one file")
    if not data.get("title"):
        problems.append("a title")
    return problems


def submit_message(problems):
    return "Before submitting, " + " and ".join(problems) + "."


def files_for(conn, report_id):
    return conn.execute("SELECT * FROM files WHERE report_id = ? ORDER BY id", (report_id,)).fetchall()


def collect_uploads(req, report_id, remove_ids=()):
    """Check the files that arrived with a form. Returns (uploads, error); the temporary files
    of rejected uploads are removed when the request ends."""
    incoming = [u for u in req.files if u.field == "files" and u.filename]
    existing = [f for f in files_for(req.conn, report_id) if str(f["id"]) not in set(remove_ids)] if report_id else []
    if len(existing) + len(incoming) > MAX_FILES_PER_REPORT:
        return [], f"A report can have up to {MAX_FILES_PER_REPORT} files."
    seen = {f["sha256"] for f in existing if f["sha256"]}
    clean = []
    for u in incoming:
        name = os.path.basename(u.filename.replace("\\", "/")).strip()[:150] or "file"
        ext = os.path.splitext(name)[1].lower()
        if ext not in ALLOWED_EXTENSIONS:
            return [], f"“{name}” is not an accepted file type. Attach PDF, Word, Excel, PowerPoint, CSV, text, image or ZIP files."
        if u.size == 0:
            continue
        if u.sha256 in seen:
            return [], f"“{name}” has the same content as a file already attached to this report."
        seen.add(u.sha256)
        clean.append((name, ext, u))
    return clean, None


def store_uploads(req, report_id, uploads):
    """Move checked uploads into place, record them and queue them for analysis.
    Returns the names of files that match a file uploaded to some other report."""
    repeats = []
    has_main = req.conn.execute(
        "SELECT 1 FROM files WHERE report_id = ? AND role = 'main'", (report_id,)).fetchone() is not None
    for name, ext, u in uploads:
        stored = secrets.token_hex(16) + ext
        os.replace(u.path, os.path.join(db.UPLOAD_DIR, stored))
        cur = req.conn.execute(
            "INSERT INTO files (report_id, original_name, stored_name, size, sha256, role, uploaded_by, uploaded_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (report_id, name, stored, u.size, u.sha256, "supporting" if has_main else "main", req.user["id"], db.now()),
        )
        has_main = True
        db.enqueue_analysis(req.conn, cur.lastrowid, report_id)
        if db.find_duplicate_file(req.conn, u.sha256, exclude_report_id=report_id):
            repeats.append(name)
    return repeats


def remove_files(req, report_id, ids):
    for raw in ids:
        if not raw.isdigit():
            continue
        row = req.conn.execute("SELECT * FROM files WHERE id = ? AND report_id = ?", (int(raw), report_id)).fetchone()
        if row:
            # Numbers the system pulled from this file go with it. Typed figures stay.
            req.conn.execute("DELETE FROM figures WHERE file_id = ? AND source = 'system'", (row["id"],))
            req.conn.execute("DELETE FROM files WHERE id = ?", (row["id"],))
            try:
                os.remove(os.path.join(db.UPLOAD_DIR, row["stored_name"]))
            except OSError:
                pass
    # Keep exactly one main file while any file is left.
    req.conn.execute(
        "UPDATE files SET role = 'main' WHERE id = (SELECT MIN(id) FROM files WHERE report_id = ?) "
        "AND NOT EXISTS (SELECT 1 FROM files WHERE report_id = ? AND role = 'main')", (report_id, report_id))


def write_figures(conn, report, metrics):
    """Save the figures an officer typed. They arrive as pending: RSIM verifies them.

    A figure that is unchanged from the last save keeps its decision, so saving a draft twice
    does not send RSIM back over numbers it has already checked.
    """
    old = conn.execute("SELECT * FROM figures WHERE report_id = ? AND source = 'officer' ORDER BY id", (report["id"],)).fetchall()
    kept = set()
    for pos, m in enumerate(metrics):
        match = next((o for o in old if o["id"] not in kept and o["label"] == m["name"]
                      and o["value"] == m["number"] and o["unit_label"] == m["unit_label"]), None)
        if match:
            kept.add(match["id"])
            conn.execute("UPDATE figures SET position = ? WHERE id = ?", (pos, match["id"]))
            continue
        conn.execute(
            """INSERT INTO figures (report_id, indicator_id, label, unit_label, value, source, period_type,
                   period_year, period_index, status, position, created_at)
               VALUES (?,?,?,?,?,'officer',?,?,?,'pending',?,?)""",
            (report["id"], db.match_indicator(conn, m["name"]), m["name"], m["unit_label"], m["number"],
             report["period_type"], report["period_year"], report["period_index"], pos, db.now()),
        )
    for o in old:
        if o["id"] not in kept:
            conn.execute("DELETE FROM figures WHERE id = ?", (o["id"],))


def require_unit(req):
    if not req.user["unit_id"]:
        raise HTTPError(403, "Your account is not linked to a directorate or agency. Ask an administrator to fix this.")
    return req.conn.execute("SELECT * FROM units WHERE id = ?", (req.user["unit_id"],)).fetchone()


def repeats_note(repeats):
    if not repeats:
        return ""
    names = ", ".join(f"“{n}”" for n in repeats)
    return f" Note: {names} matches a file uploaded to another report. RSIM will check it."


@route("GET", r"/reports")
def reports_list(req):
    user = req.user
    where, params = ["r.kind = 'unit_report'"], []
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
    clause = "WHERE " + " AND ".join(where)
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
    years = [r[0] for r in req.conn.execute(
        "SELECT DISTINCT period_year FROM reports WHERE kind = 'unit_report' ORDER BY 1 DESC")]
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
        "SELECT id FROM reports WHERE unit_id = ? AND kind = 'unit_report' "
        "AND period_type = ? AND period_year = ? AND period_index = ?",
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
    uploads, upload_error = collect_uploads(req, None)
    if upload_error:
        errors["files"] = upload_error
    action = req.field("action")
    if action == "submit":
        problems = submit_problems(data, len(uploads))
        if problems:
            errors["submit"] = submit_message(problems)
    if "period" not in errors:
        dup = req.conn.execute(
            "SELECT id FROM reports WHERE unit_id = ? AND kind = 'unit_report' "
            "AND period_type = ? AND period_year = ? AND period_index = ?",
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
        """INSERT INTO reports (kind, unit_id, author_id, period_type, period_year, period_index, title, summary,
               activities, achievements, challenges, recommendations, status, submitted_at, created_at, updated_at)
           VALUES ('unit_report',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (unit["id"], req.user["id"], data["period_type"], data["period_year"], data["period_index"],
         data["title"], data["summary"], data["activities"], data["achievements"], data["challenges"],
         data["recommendations"], "submitted" if submitting else "draft", ts if submitting else None, ts, ts),
    )
    rid = cur.lastrowid
    write_figures(req.conn, {"id": rid, "period_type": data["period_type"], "period_year": data["period_year"],
                             "period_index": data["period_index"]}, data["metrics"])
    repeats = store_uploads(req, rid, uploads)
    db.audit(req.conn, req.user, "report_submitted" if submitting else "report_created", f"report {rid}")
    req.set_flash("ok", ("Report submitted to RSIM for review." if submitting else "Draft saved.") + repeats_note(repeats))
    return redirect(f"/reports/{rid}")


@route("GET", r"/reports/(\d+)")
def report_view(req, rid):
    r = load_report_or_404(req, rid)
    files = files_for(req.conn, r["id"])
    is_rsim = req.user["role"] in ("rsim", "admin")
    return req.render(views.page_report_view(
        req, report_data_from_row(req.conn, r), files,
        can_edit(req.user, r), req.user["role"] == "rsim" and r["status"] in ("submitted", "approved"),
        figures=figures_for(req.conn, r["id"], req.user["role"]),
        duplicates=duplicate_notes(req.conn, files) if is_rsim else {},
        can_verify=req.user["role"] == "rsim",
    ))


@route("GET", r"/reports/(\d+)/edit", ("officer",))
def report_edit_form(req, rid):
    r = load_report_or_404(req, rid)
    if not can_edit(req.user, r):
        raise HTTPError(403, "This report is locked. Only drafts and returned reports can be edited.")
    return req.render(views.page_report_form(
        req, report_data_from_row(req.conn, r), {}, files_for(req.conn, r["id"]), is_new=False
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
    drop_ids = set(req.fields("remove_attachment"))
    existing = files_for(req.conn, r["id"])
    uploads, upload_error = collect_uploads(req, r["id"], drop_ids)
    if upload_error:
        errors["files"] = upload_error
    action = req.field("action")
    if action == "submit":
        kept = len([f for f in existing if str(f["id"]) not in drop_ids])
        problems = submit_problems(data, kept + len(uploads))
        if problems:
            errors["submit"] = submit_message(problems)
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
    write_figures(req.conn, r, data["metrics"])
    remove_files(req, r["id"], drop_ids)
    repeats = store_uploads(req, r["id"], uploads)
    db.audit(req.conn, req.user, "report_submitted" if submitting else "report_updated", f"report {r['id']}")
    req.set_flash("ok", ("Report submitted to RSIM for review." if submitting else "Changes saved.") + repeats_note(repeats))
    return redirect(f"/reports/{r['id']}")


@route("POST", r"/reports/(\d+)/submit", ("officer",))
def report_submit(req, rid):
    r = load_report_or_404(req, rid)
    if not can_edit(req.user, r):
        raise HTTPError(403, "This report cannot be submitted in its current state.")
    problems = submit_problems({"title": r["title"]}, len(files_for(req.conn, r["id"])))
    if problems:
        req.set_flash("error", submit_message(problems))
        return redirect(f"/reports/{r['id']}/edit")
    ts = db.now()
    req.conn.execute(
        "UPDATE reports SET status = 'submitted', submitted_at = ?, updated_at = ? WHERE id = ?", (ts, ts, r["id"])
    )
    db.audit(req.conn, req.user, "report_submitted", f"report {r['id']}")
    req.set_flash("ok", "Report submitted to RSIM for review.")
    return redirect(f"/reports/{r['id']}")


def delete_stored_files(conn, report_id):
    for f in files_for(conn, report_id):
        try:
            os.remove(os.path.join(db.UPLOAD_DIR, f["stored_name"]))
        except OSError:
            pass


@route("POST", r"/reports/(\d+)/delete", ("officer",))
def report_delete(req, rid):
    r = load_report_or_404(req, rid)
    if r["unit_id"] != req.user["unit_id"] or r["status"] != "draft":
        raise HTTPError(403, "Only drafts can be deleted.")
    delete_stored_files(req.conn, r["id"])
    req.conn.execute("DELETE FROM reports WHERE id = ?", (r["id"],))
    db.audit(req.conn, req.user, "report_deleted", f"report {r['id']}")
    req.set_flash("ok", "Draft deleted.")
    return redirect("/reports")


@route("POST", r"/reports/(\d+)/review", ("rsim",))
def report_review(req, rid):
    r = load_report_or_404(req, rid)
    decision = req.field("decision")
    comment = req.field("comment").replace("\r\n", "\n").strip()[:2000]
    if r["kind"] != "unit_report":
        raise HTTPError(400, "Only unit reports go through review.")
    if decision == "approve" and r["status"] == "submitted":
        new_status, message = "approved", "Report approved. It now counts in the composite."
        waiting = req.conn.execute(
            "SELECT COUNT(*) FROM figures WHERE report_id = ? AND status = 'pending'", (r["id"],)).fetchone()[0]
        if waiting:
            message += (f" {views.plural(waiting, 'figure')} still need verifying and stay off the statistics until you do.")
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
def download(req, fid):
    f = req.conn.execute("SELECT * FROM files WHERE id = ?", (int(fid),)).fetchone()
    r = get_report(req.conn, f["report_id"]) if f else None
    if not f or not r or not can_view(req.user, r):
        raise HTTPError(404, "We could not find that file.")
    path = os.path.join(db.UPLOAD_DIR, f["stored_name"])
    if not os.path.isfile(path):
        raise HTTPError(404, "That file is no longer on the server.")
    fallback = re.sub(r"[^A-Za-z0-9._-]", "_", f["original_name"]) or "file"
    disposition = f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(f['original_name'])}"
    return Response(b"", 200, "application/octet-stream", [("Content-Disposition", disposition)], stream_path=path)


# ------------------------------------------------------------------ documents

@route("GET", r"/documents", ("rsim", "executive", "admin"))
def documents_list(req):
    q = req.arg("q").strip()
    kind = req.arg("kind") if req.arg("kind") in ("research_paper", "other") else ""
    where, params = ["r.kind != 'unit_report'"], []
    if req.user["role"] == "executive":
        where.append("r.status = 'approved'")
    if kind:
        where.append("r.kind = ?")
        params.append(kind)
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(r.title LIKE ? ESCAPE '\\' OR r.summary LIKE ? ESCAPE '\\')")
        params += [like, like]
    rows = req.conn.execute(
        "SELECT r.*, a.full_name AS author_name FROM reports r JOIN users a ON a.id = r.author_id "
        "WHERE " + " AND ".join(where) + " ORDER BY r.created_at DESC, r.id DESC LIMIT 200", params
    ).fetchall()
    return req.render(views.page_documents(req, rows, {"q": q, "kind": kind}))


def blank_document():
    return {"kind": "research_paper", "title": "", "summary": "", "period_type": "", "period_year": "", "period_index": ""}


@route("GET", r"/documents/new", ("rsim", "admin"))
def document_new_form(req):
    return req.render(views.page_document_form(req, blank_document(), {}))


@route("POST", r"/documents/new", ("rsim", "admin"))
def document_new_submit(req):
    errors = {}
    data = blank_document()
    data["kind"] = req.field("kind") if req.field("kind") in ("research_paper", "other") else "research_paper"
    parse_text_fields(req, data, errors)
    for key in ("achievements", "activities", "challenges", "recommendations"):
        data.pop(key, None)
    # The period is optional, but if it is given it must be complete and valid.
    ptype, year_raw, index_raw = req.field("period_type"), req.field("period_year").strip(), req.field("period_index").strip()
    period = (None, None, None)
    if ptype or year_raw or index_raw:
        year, index = to_int(year_raw, 0), to_int(index_raw, 0)
        if db.valid_period(ptype, year, index):
            period = (ptype, year, index)
        else:
            errors["period"] = "Give the period type, year and period, or leave all three empty."
    data.update(period_type=ptype, period_year=year_raw, period_index=index_raw)
    uploads, upload_error = collect_uploads(req, None)
    if upload_error:
        errors["files"] = upload_error
    elif not uploads:
        errors["files"] = "Attach at least one file."
    if errors:
        return req.render(views.page_document_form(req, data, errors), 400)
    ts = db.now()
    cur = req.conn.execute(
        """INSERT INTO reports (kind, unit_id, author_id, period_type, period_year, period_index, title, summary,
               status, reviewer_id, reviewed_at, submitted_at, created_at, updated_at)
           VALUES (?,NULL,?,?,?,?,?,?,'approved',?,?,?,?,?)""",
        (data["kind"], req.user["id"], *period, data["title"], data["summary"], req.user["id"], ts, ts, ts, ts),
    )
    repeats = store_uploads(req, cur.lastrowid, uploads)
    db.audit(req.conn, req.user, "document_added", f"report {cur.lastrowid}")
    req.set_flash("ok", "Document added." + repeats_note(repeats))
    return redirect(f"/reports/{cur.lastrowid}")


# --------------------------------------------------------------- verification

@route("GET", r"/verify", ("rsim",))
def verify_queue(req):
    where, params = ["f.status = 'pending'", "r.status != 'draft'"], []
    report_id = req.arg("report")
    if report_id.isdigit():
        where.append("f.report_id = ?")
        params.append(int(report_id))
    if req.arg("source") in db.FIGURE_SOURCES:
        where.append("f.source = ?")
        params.append(req.arg("source"))
    rows = req.conn.execute(
        "SELECT f.*, r.title AS report_title, r.kind AS report_kind, r.status AS report_status, "
        "r.period_type AS rep_ptype, r.period_year AS rep_pyear, r.period_index AS rep_pindex, "
        "u.short_name AS unit_short, i.name AS indicator_name, fl.original_name AS file_name "
        "FROM figures f JOIN reports r ON r.id = f.report_id LEFT JOIN units u ON u.id = r.unit_id "
        "LEFT JOIN indicators i ON i.id = f.indicator_id LEFT JOIN files fl ON fl.id = f.file_id "
        "WHERE " + " AND ".join(where) + " ORDER BY r.id, f.source DESC, f.position, f.id LIMIT 300", params
    ).fetchall()
    indicators = req.conn.execute(
        "SELECT id, name, unit_label FROM indicators WHERE active = 1 ORDER BY sort_order, name COLLATE NOCASE").fetchall()
    return req.render(views.page_verify(req, rows, indicators, pending_figure_count(req.conn),
                                        {"report": report_id if report_id.isdigit() else "", "source": req.arg("source")}))


def parse_number(text):
    try:
        number = float(text.replace(",", "").replace(" ", ""))
    except ValueError:
        return None
    return number if math.isfinite(number) and abs(number) < 1e15 else None


@route("POST", r"/figures/(\d+)/decide", ("rsim",))
def figure_decide(req, fid):
    f = req.conn.execute("SELECT * FROM figures WHERE id = ?", (int(fid),)).fetchone()
    if not f:
        raise HTTPError(404, "We could not find that figure.")
    back = redirect(safe_next(req.field("next"), "/verify"))
    decision = req.field("decision")
    who, when = req.user["id"], db.now()

    if decision == "reject":
        reason = req.field("reject_reason").strip()[:300]
        if not reason:
            req.set_flash("error", "Say why the figure is rejected, so the unit can see it.")
            return back
        req.conn.execute(
            "UPDATE figures SET status = 'rejected', reject_reason = ?, verified_by = ?, verified_at = ? WHERE id = ?",
            (reason, who, when, f["id"]))
        db.audit(req.conn, req.user, "figure_rejected", f"figure {f['id']} report {f['report_id']}")
        req.set_flash("ok", f"Rejected “{f['label']}”.")
        return back

    if decision == "reopen":
        req.conn.execute(
            "UPDATE figures SET status = 'pending', value = COALESCE(original_value, value), original_value = NULL, "
            "reject_reason = '', verified_by = NULL, verified_at = NULL WHERE id = ?", (f["id"],))
        db.audit(req.conn, req.user, "figure_reopened", f"figure {f['id']} report {f['report_id']}")
        req.set_flash("ok", f"“{f['label']}” is awaiting verification again.")
        return back

    if decision != "verify":
        raise HTTPError(400, "That decision does not apply to a figure.")

    # Verify, or verify with a corrected value (recorded as edited, keeping the original).
    value = parse_number(req.field("value") or str(f["value"]))
    if value is None:
        req.set_flash("error", "Enter the value as a number, for example 412.")
        return back
    indicator_raw = req.field("indicator").strip()
    new_name = db.normalise_name(req.field("indicator_new"))[:120]
    unit_label = db.normalise_name(req.field("unit_label") or f["unit_label"])[:30]
    if indicator_raw.isdigit() and req.conn.execute("SELECT 1 FROM indicators WHERE id = ?", (int(indicator_raw),)).fetchone():
        indicator_id = int(indicator_raw)
    elif new_name:
        indicator_id = db.ensure_indicator(req.conn, new_name, unit_label)
    elif f["indicator_id"]:
        indicator_id = f["indicator_id"]
    else:
        req.set_flash("error", "Choose which indicator this figure belongs to, or type a new one.")
        return back
    ptype = req.field("period_type") or f["period_type"]
    year, index = to_int(req.field("period_year"), f["period_year"] or 0), to_int(req.field("period_index"), f["period_index"] or 0)
    if not db.valid_period(ptype, year, index):
        req.set_flash("error", "Give the period this figure is for: type, year and period.")
        return back
    original = f["original_value"] if f["original_value"] is not None else f["value"]
    status = "edited" if value != original else "verified"
    req.conn.execute(
        """UPDATE figures SET indicator_id = ?, value = ?, unit_label = ?, status = ?, original_value = ?,
               period_type = ?, period_year = ?, period_index = ?, reject_reason = '', verified_by = ?, verified_at = ?
           WHERE id = ?""",
        (indicator_id, value, unit_label, status, original if status == "edited" else f["original_value"],
         ptype, year, index, who, when, f["id"]))
    db.audit(req.conn, req.user, f"figure_{status}", f"figure {f['id']} report {f['report_id']}")
    req.set_flash("ok", f"{'Corrected and verified' if status == 'edited' else 'Verified'} “{f['label']}”.")
    return back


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
        "WHERE r.status = 'approved' AND r.kind = 'unit_report' "
        "AND r.period_type = ? AND r.period_year = ? AND r.period_index = ? "
        "ORDER BY CASE u.kind WHEN 'Directorate' THEN 0 WHEN 'Unit' THEN 1 ELSE 2 END, u.sort_order, u.name",
        (ptype, year, index),
    ).fetchall()
    years = {r[0] for r in conn.execute("SELECT DISTINCT period_year FROM reports WHERE kind = 'unit_report'")}
    years.add(db.current_period("Quarterly")[0])
    years.add(year)
    ctx = {
        "type": ptype, "year": year, "index": index, "label": db.period_label(ptype, year, index),
        "rows": rows, "counts": status_counts(rows), "approved": approved,
        "indicators": db.composite_indicators(conn, ptype, year, index),
        "years": sorted(years, reverse=True),
    }
    return req.render(views.page_composite(req, ctx))


# ----------------------------------------------------------------- statistics

@route("GET", r"/statistics", ("rsim", "executive", "admin"))
def statistics(req):
    """One indicator across years, each year a bar series. Only verified figures from approved reports."""
    conn = req.conn
    ptype = req.arg("type") if req.arg("type") in db.PERIOD_TYPES else "Quarterly"
    available = db.indicators_with_data(conn, ptype)
    chosen = next((i for i in available if str(i["id"]) == req.arg("indicator")), available[0] if available else None)
    series = db.indicator_series(conn, chosen["id"], ptype) if chosen else []
    by_year = {}
    for point in series:
        by_year.setdefault(point["year"], {})[point["index"]] = point
    ctx = {
        "type": ptype, "available": available, "chosen": chosen, "series": series, "by_year": by_year,
        "years": sorted(by_year), "slots": db.PERIOD_COUNTS[ptype],
        "waiting": pending_figure_count(conn),
    }
    return req.render(views.page_statistics(req, ctx))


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
    data = {"name": "", "short_name": "", "kind": "Agency", "active": 1}
    return req.render(views.page_unit_form(req, data, {}, editing=False))


def read_unit_form(req, unit_id=None):
    data = {
        "name": req.field("name").strip()[:200],
        "short_name": req.field("short_name").strip()[:20],
        "kind": req.field("kind"),
        "active": 1 if (unit_id is None or req.field("active") == "1") else 0,
    }
    errors = {}
    if not data["name"]:
        errors["name"] = "Enter the full name."
    if not data["short_name"]:
        errors["short_name"] = "Enter a short name, such as NCA."
    if data["kind"] not in db.UNIT_KINDS:
        errors["kind"] = "Choose a type."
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
    # New units go to the end of their type; nobody has to choose a position.
    last = req.conn.execute("SELECT COALESCE(MAX(sort_order), 0) FROM units WHERE kind = ?", (data["kind"],)).fetchone()[0]
    req.conn.execute(
        "INSERT INTO units (name, short_name, kind, sort_order) VALUES (?,?,?,?)",
        (data["name"], data["short_name"], data["kind"], last + 10),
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
        "UPDATE units SET name = ?, short_name = ?, kind = ?, active = ? WHERE id = ?",
        (data["name"], data["short_name"], data["kind"], data["active"], row["id"]),
    )
    db.audit(req.conn, req.user, "unit_updated", data["short_name"])
    req.set_flash("ok", f"Saved changes for {data['short_name']}.")
    return redirect("/admin/units")


# ----------------------------------------------------------------- indicators

INDICATOR_ROLES = ("admin", "rsim")


@route("GET", r"/admin/indicators", INDICATOR_ROLES)
def admin_indicators(req):
    rows = req.conn.execute(
        """SELECT i.*,
              (SELECT COUNT(*) FROM figures f WHERE f.indicator_id = i.id AND f.status IN ('verified','edited')) AS official_count,
              (SELECT group_concat(alias, ', ') FROM indicator_aliases a WHERE a.indicator_id = i.id) AS aliases
           FROM indicators i ORDER BY i.active DESC, i.sort_order, i.name COLLATE NOCASE"""
    ).fetchall()
    return req.render(views.page_indicators(req, rows))


def blank_indicator():
    return {"name": "", "unit_label": "", "aggregation": "sum", "category": "", "description": "",
            "sort_order": 500, "active": 1, "aliases": ""}


@route("GET", r"/admin/indicators/new", INDICATOR_ROLES)
def admin_indicator_new_form(req):
    return req.render(views.page_indicator_form(req, blank_indicator(), {}, editing=False))


def read_indicator_form(req, indicator_id=None):
    data = {
        "name": db.normalise_name(req.field("name"))[:120],
        "unit_label": db.normalise_name(req.field("unit_label"))[:40],
        "aggregation": req.field("aggregation"),
        "category": db.normalise_name(req.field("category"))[:60],
        "description": req.field("description").strip()[:500],
        "sort_order": req.field("sort_order").strip(),
        "active": 1 if (indicator_id is None or req.field("active") == "1") else 0,
        "aliases": req.field("aliases"),
    }
    errors = {}
    if not data["name"]:
        errors["name"] = "Enter the indicator's name."
    if data["aggregation"] not in db.AGGREGATIONS:
        errors["aggregation"] = "Choose how units are combined."
    try:
        data["sort_order"] = int(data["sort_order"] or 0)
    except ValueError:
        errors["sort_order"] = "Enter a whole number."
    aliases = []
    for line in data["aliases"].splitlines():
        alias = db.normalise_name(line)[:120]
        if alias and alias.lower() not in [a.lower() for a in aliases] and alias.lower() != data["name"].lower():
            aliases.append(alias)
    data["alias_list"] = aliases
    if "name" not in errors:
        clash = req.conn.execute(
            "SELECT id FROM indicators WHERE name = ? AND id != ?", (data["name"], indicator_id or 0)).fetchone()
        clash = clash or req.conn.execute(
            "SELECT indicator_id FROM indicator_aliases WHERE alias = ? AND indicator_id != ?",
            (data["name"], indicator_id or 0)).fetchone()
        if clash:
            errors["name"] = "Another indicator already uses this name."
    for alias in aliases:
        taken = req.conn.execute("SELECT id FROM indicators WHERE name = ? AND id != ?", (alias, indicator_id or 0)).fetchone()
        taken = taken or req.conn.execute(
            "SELECT indicator_id FROM indicator_aliases WHERE alias = ? AND indicator_id != ?", (alias, indicator_id or 0)).fetchone()
        if taken:
            errors["aliases"] = f"“{alias}” already belongs to another indicator."
            break
    return data, errors


def save_aliases(conn, indicator_id, aliases):
    conn.execute("DELETE FROM indicator_aliases WHERE indicator_id = ?", (indicator_id,))
    for alias in aliases:
        conn.execute("INSERT INTO indicator_aliases (indicator_id, alias) VALUES (?,?)", (indicator_id, alias))
        db.link_pending_figures(conn, indicator_id, alias)


@route("POST", r"/admin/indicators/new", INDICATOR_ROLES)
def admin_indicator_new_submit(req):
    data, errors = read_indicator_form(req)
    if errors:
        return req.render(views.page_indicator_form(req, data, errors, editing=False), 400)
    cur = req.conn.execute(
        "INSERT INTO indicators (name, unit_label, aggregation, category, description, sort_order, created_at) "
        "VALUES (?,?,?,?,?,?,?)",
        (data["name"], data["unit_label"], data["aggregation"], data["category"], data["description"],
         data["sort_order"], db.now()))
    save_aliases(req.conn, cur.lastrowid, data["alias_list"])
    db.link_pending_figures(req.conn, cur.lastrowid, data["name"])
    db.audit(req.conn, req.user, "indicator_created", data["name"])
    req.set_flash("ok", f"Added the indicator “{data['name']}”.")
    return redirect("/admin/indicators")


@route("GET", r"/admin/indicators/(\d+)", INDICATOR_ROLES)
def admin_indicator_edit_form(req, iid):
    row = req.conn.execute("SELECT * FROM indicators WHERE id = ?", (int(iid),)).fetchone()
    if not row:
        raise HTTPError(404, "We could not find that indicator.")
    data = {k: row[k] for k in row.keys()}
    data["aliases"] = "\n".join(
        a["alias"] for a in req.conn.execute("SELECT alias FROM indicator_aliases WHERE indicator_id = ? ORDER BY id", (row["id"],)))
    return req.render(views.page_indicator_form(req, data, {}, editing=True))


@route("POST", r"/admin/indicators/(\d+)", INDICATOR_ROLES)
def admin_indicator_edit_submit(req, iid):
    row = req.conn.execute("SELECT * FROM indicators WHERE id = ?", (int(iid),)).fetchone()
    if not row:
        raise HTTPError(404, "We could not find that indicator.")
    data, errors = read_indicator_form(req, row["id"])
    data["id"] = row["id"]
    if errors:
        return req.render(views.page_indicator_form(req, data, errors, editing=True), 400)
    req.conn.execute(
        "UPDATE indicators SET name = ?, unit_label = ?, aggregation = ?, category = ?, description = ?, "
        "sort_order = ?, active = ? WHERE id = ?",
        (data["name"], data["unit_label"], data["aggregation"], data["category"], data["description"],
         data["sort_order"], data["active"], row["id"]))
    save_aliases(req.conn, row["id"], data["alias_list"])
    db.link_pending_figures(req.conn, row["id"], data["name"])
    db.audit(req.conn, req.user, "indicator_updated", data["name"])
    req.set_flash("ok", f"Saved changes to “{data['name']}”.")
    return redirect("/admin/indicators")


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


def session_csrf(conn, cookies):
    """The CSRF token of a live session, or None. Checked before an upload is read at all."""
    token = cookies.get(COOKIE_NAME)
    if not token:
        return None
    row = conn.execute(
        "SELECT csrf FROM sessions WHERE token_hash = ? AND expires_at > ?",
        (hashlib.sha256(token.encode()).hexdigest(), db.now())).fetchone()
    return row["csrf"] if row else None


class Handler(BaseHTTPRequestHandler):
    server_version = "MinistryPortal"
    sys_version = ""
    timeout = 60  # seconds without data from the browser; a big upload keeps sending, so it is not cut off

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
        uploads = []
        try:
            parts = urlsplit(self.path)
            cookies = SimpleCookie()
            try:
                cookies.load(self.headers.get("Cookie", ""))
            except Exception:
                cookies = SimpleCookie()
            cookie_map = {k: v.value for k, v in cookies.items()}
            form = {}
            if method == "POST":
                if not self.same_origin():
                    raise HTTPError(403, "This request came from another site and was blocked.")
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    raise HTTPError(400, "The request was not valid.")
                ctype = self.headers.get("Content-Type", "")
                if length < 0:
                    raise HTTPError(400, "The request was not valid.")
                if ctype.startswith("multipart/form-data"):
                    if length > MAX_REQUEST:
                        raise HTTPError(413, f"That upload is too large. The limit is {MAX_REQUEST // MB // 1024} GB per form.")
                    expected = session_csrf(conn, cookie_map)
                    if expected is None:
                        raise HTTPError(403, "Your session has ended. Sign in again and retry the upload.")
                    form, uploads = stream_multipart(self.rfile, ctype, length, expected)
                else:
                    if length > MAX_FORM:
                        raise HTTPError(413, "That form is too large.")
                    form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"), keep_blank_values=True)
            req = Request(
                conn, method, parts.path, parse_qs(parts.query, keep_blank_values=True),
                cookie_map, form, uploads, self.client_address[0],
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
            for u in uploads:  # anything not moved into place (a rejected or failed upload)
                try:
                    os.remove(u.path)
                except OSError:
                    pass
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
        if resp.stream_path:
            self.send_header("Content-Length", str(os.path.getsize(resp.stream_path)))
            self.end_headers()
            with open(resp.stream_path, "rb") as fh:
                while True:
                    block = fh.read(CHUNK)
                    if not block:
                        break
                    self.wfile.write(block)
            return
        self.send_header("Content-Length", str(len(resp.body)))
        self.end_headers()
        if resp.status != 204:
            self.wfile.write(resp.body)


def watched_files():
    """Modification times of the code and static files. The data folder is left out: it changes all the time."""
    seen = {}
    for folder, dirs, names in os.walk(db.BASE_DIR):
        dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git") and os.path.join(folder, d) != db.DATA_DIR]
        for name in names:
            if name.endswith((".py", ".css", ".js", ".svg")):
                path = os.path.join(folder, name)
                try:
                    seen[path] = os.stat(path).st_mtime
                except OSError:
                    pass
    return seen


def run_with_reload(args):
    """Development mode: run the server as a child process and start it again whenever a file changes."""
    import subprocess
    env = dict(os.environ, MOC_DEV="1", MOC_DEV_CHILD="1")
    command = [sys.executable, os.path.abspath(__file__)] + [a for a in args if a != "--dev"]
    print("Development mode: the server restarts by itself when you save a change. Ctrl+C to stop.")
    while True:
        before = watched_files()
        child = subprocess.Popen(command, env=env)
        try:
            while child.poll() is None and watched_files() == before:
                time.sleep(0.6)
            if child.poll() is None:
                print("\nChange detected. Restarting...\n")
                child.terminate()
                child.wait()
            else:
                print("\nThe server stopped (see the error above). Waiting for you to save a fix...\n")
                while watched_files() == before:
                    time.sleep(0.6)
        except KeyboardInterrupt:
            child.terminate()
            child.wait()
            return


def main():
    global SECURE_COOKIES
    parser = argparse.ArgumentParser(description="Ministry reporting portal")
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--secure-cookies", action="store_true", help="mark cookies Secure (use behind HTTPS)")
    parser.add_argument("--demo", action="store_true", help="load sample accounts and reports (not for live use)")
    parser.add_argument("--dev", action="store_true", help="restart automatically when you change a file (not for live use)")
    args = parser.parse_args()
    if args.dev and not os.environ.get("MOC_DEV_CHILD"):
        return run_with_reload(sys.argv[1:])
    SECURE_COOKIES = args.secure_cookies

    db.init_db()
    created = db.ensure_admin()
    if created:
        print("\nFirst run: administrator account created.")
        print(f"  username: {created[0]}\n  password: {created[1]}")
        print("  Sign in and change the password now. This is shown once.\n")
    if args.demo:
        db.seed_demo()
        conn = db.connect()
        accounts = db.demo_accounts(conn)
        conn.close()
        print(f"Demo accounts. Every password is {db.DEMO_PASSWORD}")
        print(f"  {'Username':<20}Role")
        for a in accounts:
            role = db.ROLES[a["role"]] if not a["unit"] else f"Officer, {a['unit']}"
            print(f"  {a['username']:<20}{role}")
        print()

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    print(f"Portal running at http://{args.host}:{args.port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()