"""End-to-end smoke test: starts the server on a temporary database and walks each role through the flow.

Run:  python3 tests/smoke_test.py
"""
import http.cookiejar
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid

TMP = tempfile.mkdtemp(prefix="portal-test-")
os.environ["MOC_DATA_DIR"] = TMP
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app  # noqa: E402
import db  # noqa: E402


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, base):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), NoRedirect()
        )

    def request(self, path, data=None, headers=None, follow=True):
        req = urllib.request.Request(self.base + path, data=data, headers=headers or {})
        try:
            resp = self.opener.open(req)
        except urllib.error.HTTPError as err:
            resp = err
        status, body, loc = resp.status, resp.read().decode("utf-8", "replace"), resp.headers.get("Location")
        if follow and status in (301, 302, 303) and loc:
            return self.request(loc)
        return status, body

    def get(self, path):
        return self.request(path)

    def post(self, path, fields, follow=True):
        data = urllib.parse.urlencode(fields, doseq=True).encode()
        return self.request(path, data, {"Content-Type": "application/x-www-form-urlencoded"}, follow)

    def post_multipart(self, path, fields, files=()):
        boundary = uuid.uuid4().hex
        parts = []
        for name, values in fields.items():
            for v in (values if isinstance(values, list) else [values]):
                parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{v}\r\n'.encode())
        for name, filename, payload in files:
            parts.append(
                f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
                f"Content-Type: application/octet-stream\r\n\r\n".encode() + payload + b"\r\n"
            )
        parts.append(f"--{boundary}--\r\n".encode())
        return self.request(
            path, b"".join(parts), {"Content-Type": f"multipart/form-data; boundary={boundary}"}
        )

    def csrf(self, page_html):
        m = re.search(r'name="csrf" value="([^"]+)"', page_html)
        return m.group(1) if m else ""

    def login(self, username, password):
        return self.post("/login", {"username": username, "password": password})


class PortalTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.db.PBKDF2_ITERATIONS = 1000  # keep tests fast
        db.PBKDF2_ITERATIONS = 1000
        db.init_db()
        db.seed_demo()
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.server.daemon_threads = True
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def client(self, user):
        c = Client(self.base)
        status, body = c.login(user, "Demo-pass-2026")
        self.assertEqual(status, 200, body[:200])
        return c

    # -- access control ------------------------------------------------
    def test_public_home_and_redirects(self):
        c = Client(self.base)
        status, body = c.get("/")
        self.assertEqual(status, 200)
        self.assertIn("National Communications Authority", body)
        status, body = c.get("/reports")
        self.assertIn("Sign in", body)  # redirected to login

    def test_bad_login_rejected(self):
        c = Client(self.base)
        status, body = c.login("nca.demo", "wrong-password")
        self.assertEqual(status, 401)
        self.assertIn("do not match", body)

    def test_security_headers(self):
        c = Client(self.base)
        req = urllib.request.Request(self.base + "/login")
        resp = urllib.request.urlopen(req)
        self.assertIn("default-src 'self'", resp.headers["Content-Security-Policy"])
        self.assertEqual(resp.headers["X-Content-Type-Options"], "nosniff")

    def test_officer_cannot_see_other_unit_or_admin(self):
        c = self.client("dpc.demo")
        status, body = c.get("/reports")
        self.assertIn("DPC", body)
        self.assertNotIn("NCA Q3 2026 report", body)
        conn = db.connect()
        nca_id = conn.execute("SELECT r.id FROM reports r JOIN units u ON u.id=r.unit_id WHERE u.short_name='NCA'").fetchone()[0]
        conn.close()
        status, _ = c.get(f"/reports/{nca_id}")
        self.assertEqual(status, 404)
        status, _ = c.get("/admin/users")
        self.assertEqual(status, 403)
        status, _ = c.get("/composite")
        self.assertEqual(status, 403)

    def test_csrf_required(self):
        c = self.client("rsim.demo")
        status, body = c.post("/logout", {})
        self.assertEqual(status, 403)

    # -- report lifecycle ----------------------------------------------
    def test_full_report_flow(self):
        officer = self.client("nca.demo")
        # start a new monthly report for a period nobody has used
        status, form = officer.get("/reports/new?type=Monthly&year=2026&index=10")
        self.assertEqual(status, 200)
        self.assertIn("October 2026", form)
        token = officer.csrf(form)
        fields = {
            "csrf": token, "period_type": "Monthly", "period_year": "2026", "period_index": "10",
            "title": "NCA October report", "summary": "A good month.", "activities": "Inspections.",
            "achievements": "Resolved cases <b>x</b>", "challenges": "", "recommendations": "",
            "metric_name": ["Complaints resolved", "Sites inspected", ""],
            "metric_value": ["100", "20", ""], "metric_unit": ["cases", "sites", ""],
            "action": "save",
        }
        status, body = officer.post_multipart("/reports/new", fields, [("files", "evidence.pdf", b"%PDF-1.4 test")])
        self.assertEqual(status, 200, body[:300])
        self.assertIn("Draft saved", body)
        self.assertIn("evidence.pdf", body)
        self.assertIn("Resolved cases &lt;b&gt;x&lt;/b&gt;", body)  # escaped, not rendered
        rid = int(re.search(r"/reports/(\d+)/edit", body).group(1))

        # a bad file type is refused with a clear message
        status, form = officer.get(f"/reports/{rid}/edit")
        fields["csrf"] = officer.csrf(form)
        status, body = officer.post_multipart(f"/reports/{rid}/edit", fields, [("files", "run.exe", b"MZ")])
        self.assertEqual(status, 400)
        self.assertIn("not an accepted file type", body)

        # submit
        status, view = officer.get(f"/reports/{rid}")
        status, body = officer.post(f"/reports/{rid}/submit", {"csrf": officer.csrf(view)})
        self.assertIn("submitted to RSIM", body)
        # locked after submission
        status, _ = officer.get(f"/reports/{rid}/edit")
        self.assertEqual(status, 403)

        # RSIM returns without a comment (refused), then with a comment
        rsim = self.client("rsim.demo")
        status, queue = rsim.get("/review")
        self.assertIn("NCA October report", queue)
        status, view = rsim.get(f"/reports/{rid}")
        tok = rsim.csrf(view)
        status, body = rsim.post(f"/reports/{rid}/review", {"csrf": tok, "decision": "return", "comment": ""})
        self.assertIn("Say what needs to change", body)
        status, body = rsim.post(f"/reports/{rid}/review", {"csrf": tok, "decision": "return", "comment": "Add the regional split."})
        self.assertIn("returned to the unit", body)

        # officer sees the comment and can edit again, then resubmit
        status, body = officer.get(f"/reports/{rid}/edit")
        self.assertEqual(status, 200)
        self.assertIn("Add the regional split.", body)
        status, view = officer.get(f"/reports/{rid}")
        status, body = officer.post(f"/reports/{rid}/submit", {"csrf": officer.csrf(view)})
        self.assertIn("submitted to RSIM", body)

        # RSIM approves; executive can now read it; composite counts it
        status, view = rsim.get(f"/reports/{rid}")
        status, body = rsim.post(f"/reports/{rid}/review", {"csrf": rsim.csrf(view), "decision": "approve", "comment": ""})
        self.assertIn("Report approved", body)
        execu = self.client("exec.demo")
        status, body = execu.get(f"/reports/{rid}")
        self.assertEqual(status, 200)
        status, body = execu.get("/composite?type=Monthly&year=2026&index=10")
        self.assertIn("Complaints resolved", body)
        self.assertIn("100", body)

        # file download is permission checked and forced to download
        aid = db.connect().execute("SELECT id FROM attachments WHERE report_id=?", (rid,)).fetchone()[0]
        status, body = execu.get(f"/files/{aid}")
        self.assertEqual(status, 200)
        self.assertIn("%PDF-1.4", body)
        other = self.client("dpc.demo")
        status, _ = other.get(f"/files/{aid}")
        self.assertEqual(status, 404)

    def test_composite_combines_indicators(self):
        rsim = self.client("rsim.demo")
        status, body = rsim.get("/composite?type=Quarterly&year=2026&index=3")
        self.assertEqual(status, 200)
        self.assertIn("2 of 9 directorates and agencies approved", body)
        # "Sites inspected" is reported by NCA (96) and NITA (40): total 136
        self.assertIn("136", body)
        self.assertIn("Sites inspected", body)
        # DPC is only submitted, so its 230 controllers are left out
        self.assertNotIn("Controllers registered", body)

    def test_duplicate_period_redirects_to_existing(self):
        officer = self.client("nca.demo")
        status, body = officer.get("/reports/new?type=Quarterly&year=2026&index=3")
        self.assertIn("already has a report", body)

    # -- admin ----------------------------------------------------------
    def test_admin_creates_user_and_forced_password_change(self):
        admin = Client(self.base)
        conn = db.connect()
        conn.execute(
            "INSERT OR REPLACE INTO users (id, username, full_name, password_hash, role, must_change, created_at) "
            "VALUES (100, 'admin.test', 'Admin Test', ?, 'admin', 0, ?)",
            (db.hash_password("Admin-pass-2026"), db.now()),
        )
        conn.commit()
        conn.close()
        status, _ = admin.login("admin.test", "Admin-pass-2026")
        status, form = admin.get("/admin/users/new")
        self.assertEqual(status, 200)
        status, body = admin.post("/admin/users/new", {
            "csrf": admin.csrf(form), "username": "new.officer", "full_name": "New Officer",
            "role": "officer", "unit_id": "",
        })
        self.assertEqual(status, 400)
        self.assertIn("must belong to a directorate", body)
        unit_id = db.connect().execute("SELECT id FROM units WHERE short_name='NITA'").fetchone()[0]
        status, body = admin.post("/admin/users/new", {
            "csrf": admin.csrf(form), "username": "new.officer", "full_name": "New Officer",
            "role": "officer", "unit_id": str(unit_id),
        })
        self.assertIn("Temporary password:", body)
        temp = re.search(r"Temporary password: (\S+)", body).group(1)

        newbie = Client(self.base)
        status, body = newbie.login("new.officer", temp)
        self.assertIn("Change password", body)  # forced to change before anything else
        status, body = newbie.get("/reports")
        self.assertIn("Change password", body)
        status, body = newbie.post("/password", {
            "csrf": newbie.csrf(body), "current": temp, "new": "short", "again": "short"})
        self.assertEqual(status, 400)
        status, page = newbie.get("/password")
        status, body = newbie.post("/password", {
            "csrf": newbie.csrf(page), "current": temp, "new": "Brand-new-pass-77", "again": "Brand-new-pass-77"})
        self.assertIn("Hello, New", body)

    def test_last_admin_cannot_be_removed(self):
        conn = db.connect()
        conn.execute("DELETE FROM users WHERE role = 'admin' AND username != 'admin.guard'")
        conn.execute(
            "INSERT OR REPLACE INTO users (id, username, full_name, password_hash, role, must_change, created_at) "
            "VALUES (101, 'admin.guard', 'Guard', ?, 'admin', 0, ?)",
            (db.hash_password("Guard-pass-2026"), db.now()),
        )
        conn.commit()
        conn.close()
        c = Client(self.base)
        c.login("admin.guard", "Guard-pass-2026")
        status, form = c.get("/admin/users/101")
        status, body = c.post("/admin/users/101", {
            "csrf": c.csrf(form), "full_name": "Guard", "role": "officer", "unit_id": "1", "active": "1"})
        self.assertEqual(status, 400)
        self.assertIn("At least one active administrator", body)

    def test_login_throttle(self):
        c = Client(self.base)
        for _ in range(6):
            c.login("throttle.user", "nope")
        status, body = c.login("throttle.user", "nope")
        self.assertEqual(status, 429)


if __name__ == "__main__":
    unittest.main(verbosity=2)
