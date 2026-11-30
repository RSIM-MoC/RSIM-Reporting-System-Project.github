"""End-to-end smoke test: starts the server on a temporary database and walks each role through the flow.

Run:  python3 tests/smoke_test.py
"""
import hashlib
import http.cookiejar
import os
import re
import sqlite3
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
        self.assertIn("Sign in", body)
        self.assertNotIn("Ghana Post Company", body)  # the landing page does not list units
        status, body = c.get("/reports")
        self.assertIn("Sign in", body)  # redirected to login

    def test_brand_link_returns_to_the_landing_page_when_signed_in(self):
        c = self.client("nca.demo")
        status, body = c.get("/")
        self.assertEqual(status, 200)  # not bounced to the dashboard
        self.assertIn("Reports, research and statistics in one trusted place", body)
        self.assertIn("Go to your dashboard", body)
        self.assertNotIn('class="sidebar"', body)
        self.assertIn("Sign out", body)  # the account menu is still there to sign out and back in
        self.assertIn('class="brand" href="/"', body)
        self.assertIn("Sign in", Client(self.base).get("/")[1])  # signed out: the Sign in button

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
        c = self.client("dpa.demo")
        status, body = c.get("/reports")
        self.assertIn("DPA", body)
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
        # typed figures are not official until RSIM verifies them, so none show yet
        status, body = execu.get("/composite?type=Monthly&year=2026&index=10")
        self.assertIn("No key figures in the approved reports", body)
        conn = db.connect()
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM figures WHERE report_id=? AND status='pending'", (rid,)).fetchone()[0], 2)
        # verify them (a screen for this comes later, so do it in the database for now)
        rsim_id = conn.execute("SELECT id FROM users WHERE username='rsim.demo'").fetchone()[0]
        for fig in conn.execute("SELECT id, label, unit_label FROM figures WHERE report_id=?", (rid,)).fetchall():
            conn.execute(
                "UPDATE figures SET indicator_id=?, status='verified', verified_by=?, verified_at=? WHERE id=?",
                (db.ensure_indicator(conn, fig["label"], fig["unit_label"]), rsim_id, db.now(), fig["id"]))
        conn.commit()
        conn.close()
        status, body = execu.get("/composite?type=Monthly&year=2026&index=10")
        self.assertIn("Complaints resolved", body)
        self.assertIn("100", body)

        # file download is permission checked and forced to download
        aid = db.connect().execute("SELECT id FROM attachments WHERE report_id=?", (rid,)).fetchone()[0]
        status, body = execu.get(f"/files/{aid}")
        self.assertEqual(status, 200)
        self.assertIn("%PDF-1.4", body)
        other = self.client("dpa.demo")
        status, _ = other.get(f"/files/{aid}")
        self.assertEqual(status, 404)

    def test_composite_combines_indicators(self):
        rsim = self.client("rsim.demo")
        status, body = rsim.get("/composite?type=Quarterly&year=2026&index=3")
        self.assertEqual(status, 200)
        self.assertIn("2 of 18 directorates and agencies approved", body)
        # "Sites inspected" is reported by NCA (96) and NITA (40): total 136
        self.assertIn("136", body)
        self.assertIn("Sites inspected", body)
        # DPA is only submitted, so its 230 controllers are left out
        self.assertNotIn("Controllers registered", body)

    def test_duplicate_period_redirects_to_existing(self):
        officer = self.client("nca.demo")
        status, body = officer.get("/reports/new?type=Quarterly&year=2026&index=3")
        self.assertIn("already has a report", body)

    # -- files, documents and verification (step 3) ----------------------
    def report_id(self, unit, ptype, year, index):
        conn = db.connect()
        row = conn.execute(
            "SELECT r.id FROM reports r JOIN units u ON u.id = r.unit_id WHERE u.short_name=? AND r.period_type=? "
            "AND r.period_year=? AND r.period_index=?", (unit, ptype, year, index)).fetchone()
        conn.close()
        return row[0] if row else None

    def new_report(self, user, ptype, year, index, files=(), metrics=(), action="save"):
        c = self.client(user)
        status, form = c.get(f"/reports/new?type={ptype}&year={year}&index={index}")
        self.assertEqual(status, 200, form[:200])
        fields = {
            "csrf": c.csrf(form), "period_type": ptype, "period_year": str(year), "period_index": str(index),
            "title": f"Test {ptype} {year}-{index}", "summary": "", "activities": "", "achievements": "",
            "challenges": "", "recommendations": "", "action": action,
            "metric_name": [m[0] for m in metrics] + [""], "metric_value": [str(m[1]) for m in metrics] + [""],
            "metric_unit": [m[2] for m in metrics] + [""],
        }
        status, body = c.post_multipart("/reports/new", fields, [("files", n, b) for n, b in files])
        return c, status, body

    def rsim_decide(self, rid, decision, comment=""):
        rsim = self.client("rsim.demo")
        status, view = rsim.get(f"/reports/{rid}")
        return rsim, rsim.post(f"/reports/{rid}/review", {"csrf": rsim.csrf(view), "decision": decision, "comment": comment})

    def decide_figure(self, rsim, fid, **fields):
        status, page = rsim.get("/verify")
        fields.setdefault("decision", "verify")
        return rsim.post(f"/figures/{fid}/decide", {"csrf": rsim.csrf(page), **fields})

    def figures(self, rid):
        conn = db.connect()
        rows = conn.execute("SELECT * FROM figures WHERE report_id=? ORDER BY id", (rid,)).fetchall()
        conn.close()
        return rows

    def stray_parts(self):
        return [f for f in os.listdir(db.UPLOAD_DIR) if f.startswith(".part-")]

    def test_files_are_compulsory_to_submit_but_text_is_not(self):
        c, status, body = self.new_report("nca.demo", "Monthly", 2025, 1, action="submit")
        self.assertEqual(status, 400)
        self.assertIn("attach at least one file", body)
        c, status, body = self.new_report("nca.demo", "Monthly", 2025, 1)  # a draft needs no file
        self.assertIn("Draft saved", body)
        rid = self.report_id("NCA", "Monthly", 2025, 1)
        status, view = c.get(f"/reports/{rid}")
        status, body = c.post(f"/reports/{rid}/submit", {"csrf": c.csrf(view)})
        self.assertIn("attach at least one file", body)  # sent back to the form
        status, form = c.get(f"/reports/{rid}/edit")
        fields = {"csrf": c.csrf(form), "title": "NCA Jan", "summary": "", "activities": "", "achievements": "",
                  "challenges": "", "recommendations": "", "action": "submit"}
        status, body = c.post_multipart(f"/reports/{rid}/edit", fields, [("files", "jan.pdf", b"%PDF jan")])
        self.assertIn("submitted to RSIM", body)  # every text box empty, one file: fine

    def test_upload_is_streamed_with_checksum_and_downloads_intact(self):
        payload = os.urandom(3 * 1024 * 1024 + 17)
        c, status, body = self.new_report("nca.demo", "Monthly", 2025, 2, files=[("big.pdf", payload)])
        self.assertEqual(status, 200, body[:200])
        rid = self.report_id("NCA", "Monthly", 2025, 2)
        conn = db.connect()
        f = conn.execute("SELECT * FROM files WHERE report_id=?", (rid,)).fetchone()
        job = conn.execute("SELECT * FROM jobs WHERE file_id=?", (f["id"],)).fetchone()
        conn.close()
        self.assertEqual((f["size"], f["sha256"], f["role"]), (len(payload), hashlib.sha256(payload).hexdigest(), "main"))
        self.assertEqual((f["analysis_status"], job["kind"], job["status"]), ("queued", "analyse_file", "queued"))
        with open(os.path.join(db.UPLOAD_DIR, f["stored_name"]), "rb") as fh:
            self.assertEqual(fh.read(), payload)
        req = urllib.request.Request(self.base + f"/files/{f['id']}")
        resp = c.opener.open(req)
        got = resp.read()
        self.assertEqual(resp.headers["Content-Length"], str(len(payload)))
        self.assertEqual(hashlib.sha256(got).hexdigest(), hashlib.sha256(payload).hexdigest())
        self.assertEqual(self.stray_parts(), [])

    def test_several_files_at_once_first_is_main(self):
        c, status, body = self.new_report("nca.demo", "Monthly", 2025, 7,
                                          files=[("a.pdf", b"AAA"), ("b.docx", b"BBB"), ("c.xlsx", b"CCC")])
        rid = self.report_id("NCA", "Monthly", 2025, 7)
        conn = db.connect()
        roles = [(r["original_name"], r["role"]) for r in conn.execute("SELECT * FROM files WHERE report_id=? ORDER BY id", (rid,))]
        conn.close()
        self.assertEqual(roles, [("a.pdf", "main"), ("b.docx", "supporting"), ("c.xlsx", "supporting")])

    def test_file_over_the_limit_is_refused_and_leaves_nothing_behind(self):
        saved = app.MAX_FILE
        app.MAX_FILE = 1000
        try:
            c, status, body = self.new_report("nca.demo", "Monthly", 2025, 8, files=[("huge.pdf", b"x" * 5000)])
        finally:
            app.MAX_FILE = saved
        self.assertEqual(status, 413)
        self.assertIn("larger than", body)
        self.assertEqual(self.stray_parts(), [])
        self.assertIsNone(self.report_id("NCA", "Monthly", 2025, 8))

    def test_rejected_file_type_leaves_nothing_behind(self):
        c, status, body = self.new_report("nca.demo", "Monthly", 2025, 9, files=[("run.exe", b"MZ")])
        self.assertEqual(status, 400)
        self.assertEqual(self.stray_parts(), [])

    def test_upload_without_a_session_is_refused(self):
        c = Client(self.base)
        status, body = c.post_multipart("/reports/new", {"csrf": "x"}, [("files", "a.pdf", b"x")])
        self.assertEqual(status, 403)
        self.assertEqual(self.stray_parts(), [])

    def test_duplicate_files(self):
        same = b"%PDF identical content"
        self.new_report("nca.demo", "Monthly", 2025, 3, files=[("a.pdf", same)])
        c, status, body = self.new_report("dpa.demo", "Monthly", 2025, 3, files=[("b.pdf", same)])
        self.assertEqual(status, 200)
        self.assertIn("matches a file uploaded to another report", body)  # the officer is told, not blocked
        rsim = self.client("rsim.demo")
        status, view = rsim.get(f"/reports/{self.report_id('DPA', 'Monthly', 2025, 3)}")
        self.assertIn("Same content as", view)  # RSIM sees which report it matches
        # twice in one report is refused
        c, status, body = self.new_report("nita.demo", "Monthly", 2025, 3, files=[("x.pdf", b"one"), ("y.pdf", b"one")])
        self.assertEqual(status, 400)
        self.assertIn("same content as a file already attached", body)

    def test_documents_have_no_unit_and_optional_period(self):
        rsim = self.client("rsim.demo")
        status, form = rsim.get("/documents/new")
        self.assertEqual(status, 200)
        fields = {"csrf": rsim.csrf(form), "kind": "research_paper", "title": "Mobile money study", "summary": "A study."}
        status, body = rsim.post_multipart("/documents/new", fields, [])
        self.assertEqual(status, 400)
        self.assertIn("Attach at least one file", body)
        status, body = rsim.post_multipart("/documents/new", {**fields, "period_year": "2025"}, [("files", "s.pdf", b"%PDF study")])
        self.assertEqual(status, 400)
        self.assertIn("leave all three empty", body)
        status, body = rsim.post_multipart("/documents/new", fields, [("files", "s.pdf", b"%PDF study")])
        self.assertEqual(status, 200, body[:300])
        self.assertIn("Mobile money study", body)
        self.assertIn("Research paper", body)
        conn = db.connect()
        doc = conn.execute("SELECT * FROM reports WHERE title='Mobile money study'").fetchone()
        conn.close()
        self.assertEqual((doc["kind"], doc["unit_id"], doc["period_type"], doc["status"]), ("research_paper", None, None, "approved"))
        # two documents with no period do not clash, and officers cannot reach them
        officer = self.client("nca.demo")
        self.assertEqual(officer.get(f"/reports/{doc['id']}")[0], 404)
        self.assertEqual(officer.get("/documents/new")[0], 403)
        self.assertIn("Mobile money study", self.client("exec.demo").get("/documents")[1])
        self.assertNotIn("Mobile money study", rsim.get("/reports")[1])  # not a unit report

    def test_figures_must_be_verified_before_they_count(self):
        self.new_report("nca.demo", "Monthly", 2025, 4, files=[("r.pdf", b"%PDF apr")],
                        metrics=[("Sites inspected", 30, "sites"), ("Brand new thing", 7, "things")], action="submit")
        rid = self.report_id("NCA", "Monthly", 2025, 4)
        rsim, (status, body) = self.rsim_decide(rid, "approve")
        self.assertIn("Report approved", body)
        self.assertIn("2 figures still need verifying", body)
        status, body = rsim.get("/composite?type=Monthly&year=2025&index=4")
        self.assertIn("No key figures in the approved reports", body)
        status, queue = rsim.get(f"/verify?report={rid}")
        self.assertIn("Sites inspected", queue)
        self.assertIn("Brand new thing", queue)
        sites, new = self.figures(rid)
        self.assertEqual(sites["indicator_id"], db.match_indicator(db.connect(), "Sites inspected"))  # matched, still pending
        self.assertEqual(sites["status"], "pending")

        # verify as typed
        status, body = self.decide_figure(rsim, sites["id"], indicator=str(sites["indicator_id"]), value="30",
                                          period_type="Monthly", period_year="2025", period_index="4")
        self.assertIn("Verified", body)
        status, body = rsim.get("/composite?type=Monthly&year=2025&index=4")
        self.assertIn("Sites inspected", body)
        self.assertNotIn("Brand new thing", body)  # the other one is still waiting

        # verify with a corrected value and a new indicator: recorded as edited, original kept
        status, body = self.decide_figure(rsim, new["id"], indicator="", indicator_new="Brand new thing", value="8",
                                          unit_label="things", period_type="Monthly", period_year="2025", period_index="4")
        self.assertIn("Corrected and verified", body)
        sites, new = self.figures(rid)
        self.assertEqual((new["status"], new["value"], new["original_value"]), ("edited", 8, 7))
        self.assertTrue(new["indicator_id"] and new["verified_by"] and new["verified_at"])
        status, body = rsim.get("/composite?type=Monthly&year=2025&index=4")
        self.assertIn("Brand new thing", body)

        # reject needs a reason; reopen puts the original value back
        status, body = self.decide_figure(rsim, new["id"], decision="reject")
        self.assertIn("Say why", body)
        status, body = self.decide_figure(rsim, new["id"], decision="reject", reject_reason="Not a Ministry measure.")
        self.assertEqual(self.figures(rid)[1]["status"], "rejected")
        self.assertNotIn("Brand new thing", rsim.get("/composite?type=Monthly&year=2025&index=4")[1])
        self.decide_figure(rsim, new["id"], decision="reopen")
        again = self.figures(rid)[1]
        self.assertEqual((again["status"], again["value"], again["original_value"]), ("pending", 7, None))

        # only RSIM can decide
        officer = self.client("nca.demo")
        status, form = officer.get("/reports/new?type=Monthly&year=2025&index=11")
        status, _ = officer.post(f"/figures/{new['id']}/decide", {"csrf": officer.csrf(form), "decision": "verify"})
        self.assertEqual(status, 403)

    def test_saving_again_keeps_decisions_on_unchanged_figures(self):
        self.new_report("nca.demo", "Monthly", 2025, 5, files=[("r.pdf", b"%PDF may")],
                        metrics=[("Sites inspected", 11, "sites")], action="submit")
        rid = self.report_id("NCA", "Monthly", 2025, 5)
        fig = self.figures(rid)[0]
        rsim = self.client("rsim.demo")
        self.decide_figure(rsim, fig["id"], indicator=str(fig["indicator_id"]), value="11",
                           period_type="Monthly", period_year="2025", period_index="5")
        self.rsim_decide(rid, "return", "Please add another figure.")
        officer = self.client("nca.demo")
        status, form = officer.get(f"/reports/{rid}/edit")
        fields = {"csrf": officer.csrf(form), "title": "NCA May", "summary": "", "activities": "", "achievements": "",
                  "challenges": "", "recommendations": "", "action": "save",
                  "metric_name": ["Sites inspected", "Complaints resolved"], "metric_value": ["11", "4"],
                  "metric_unit": ["sites", "cases"]}
        status, body = officer.post_multipart(f"/reports/{rid}/edit", fields, [])
        self.assertIn("Changes saved", body)
        kept, added = self.figures(rid)
        self.assertEqual((kept["id"], kept["status"]), (fig["id"], "verified"))  # the earlier decision stands
        self.assertEqual(added["status"], "pending")

    def test_indicator_registry_and_aliases(self):
        self.new_report("nca.demo", "Monthly", 2025, 6, files=[("r.pdf", b"%PDF jun")],
                        metrics=[("Mast audits", 3, "audits")], action="submit")
        rid = self.report_id("NCA", "Monthly", 2025, 6)
        self.assertIsNone(self.figures(rid)[0]["indicator_id"])
        rsim = self.client("rsim.demo")
        # with no indicator chosen, a figure cannot be verified
        status, body = self.decide_figure(rsim, self.figures(rid)[0]["id"], indicator="", indicator_new="",
                                          period_type="Monthly", period_year="2025", period_index="6")
        self.assertIn("Choose which indicator", body)
        self.assertEqual(self.figures(rid)[0]["status"], "pending")
        status, form = rsim.get("/admin/indicators/new")
        self.assertEqual(status, 200)
        fields = {"csrf": rsim.csrf(form), "name": "Towers audited", "unit_label": "towers", "aggregation": "sum",
                  "category": "Regulation", "description": "", "sort_order": "500", "aliases": "Mast audits\nTower checks"}
        status, body = rsim.post("/admin/indicators/new", fields)
        self.assertIn("Towers audited", body)
        self.assertIsNotNone(self.figures(rid)[0]["indicator_id"])  # the waiting figure was matched
        self.assertEqual(self.figures(rid)[0]["status"], "pending")  # and is still not official
        status, body = rsim.post("/admin/indicators/new", fields)
        self.assertEqual(status, 400)
        self.assertIn("already uses this name", body)
        status, body = rsim.post("/admin/indicators/new", {**fields, "name": "Something else", "aliases": "tower checks"})
        self.assertEqual(status, 400)
        self.assertIn("already belongs to another indicator", body)
        self.assertEqual(self.client("nca.demo").get("/admin/indicators")[0], 403)

    def test_statistics_compares_years(self):
        conn = db.connect()
        uid = conn.execute("SELECT id FROM users WHERE username='rsim.demo'").fetchone()[0]
        unit = conn.execute("SELECT id FROM units WHERE short_name='NCA'").fetchone()[0]
        ind = db.ensure_indicator(conn, "Institutions onboarded")
        for year, value in ((2023, 10), (2024, 25)):
            rid = conn.execute(
                "INSERT INTO reports (kind, unit_id, author_id, period_type, period_year, period_index, title, status, "
                "created_at, updated_at) VALUES ('unit_report', ?, ?, 'Annual', ?, 1, 'Annual', 'approved', ?, ?)",
                (unit, uid, year, db.now(), db.now())).lastrowid
            conn.execute(
                "INSERT INTO figures (report_id, indicator_id, label, value, source, period_type, period_year, period_index, "
                "status, verified_by, verified_at, created_at) VALUES (?,?,?,?,'officer','Annual',?,1,'verified',?,?,?)",
                (rid, ind, "Institutions onboarded", value, year, uid, db.now(), db.now()))
        conn.commit()
        conn.close()
        status, body = self.client("exec.demo").get(f"/statistics?type=Annual&indicator={ind}")
        self.assertEqual(status, 200)
        self.assertIn("<svg", body)
        self.assertIn("Institutions onboarded", body)
        self.assertIn("2023", body)
        self.assertIn("2024", body)
        self.assertEqual(self.client("nca.demo").get("/statistics")[0], 403)
        self.assertEqual(self.client("exec.demo").get("/statistics?type=Monthly")[0], 200)

    def test_unit_list_and_form(self):
        conn = db.connect()
        units = conn.execute("SELECT name, short_name, kind FROM units").fetchall()
        conn.close()
        self.assertEqual(len(units), 18)
        self.assertEqual(sum(u["kind"] == "Directorate" for u in units), 7)
        names = {u["name"] for u in units}
        for expected in ("Ghana Post Company Ltd", "Innovation", "General Administration", "Ghana Meteorological Agency"):
            self.assertIn(expected, names)
        admin = Client(self.base)
        conn = db.connect()
        conn.execute("INSERT OR REPLACE INTO users (id, username, full_name, password_hash, role, must_change, created_at) "
                     "VALUES (102, 'admin.units', 'Units Admin', ?, 'admin', 0, ?)", (db.hash_password("Units-pass-2026"), db.now()))
        conn.commit()
        conn.close()
        admin.login("admin.units", "Units-pass-2026")
        status, form = admin.get("/admin/units/new")
        self.assertNotIn("Display order", form)
        self.assertNotIn("sort_order", form)
        status, body = admin.post("/admin/units/new", {"csrf": admin.csrf(form), "name": "Test Agency", "short_name": "TA", "kind": "Agency"})
        self.assertIn("Added TA", body)
        conn = db.connect()
        order = [r[0] for r in conn.execute("SELECT short_name FROM units WHERE kind='Agency' ORDER BY sort_order")]
        conn.close()
        self.assertEqual(order[-1], "TA")  # a new unit goes to the end of its type
        conn = db.connect()
        conn.execute("DELETE FROM units WHERE short_name='TA'")
        conn.commit()
        conn.close()


    def test_every_unit_has_a_demo_account_that_signs_in(self):
        db.seed_demo()  # tops up anything an earlier test deleted
        conn = db.connect()
        units = [r["short_name"] for r in conn.execute("SELECT short_name FROM units")]
        accounts = db.demo_accounts(conn)
        conn.close()
        names = {a["username"] for a in accounts}
        for short in units:
            self.assertIn(db.demo_username(short), names)
        self.assertEqual(db.demo_username("RSIM"), "rsim.unit.demo")  # rsim.demo is the RSIM staff account
        self.assertEqual(db.demo_username("GMet"), "gmet.demo")
        for name in ("rsim.demo", "exec.demo", "admin.demo", "gmet.demo", "rsim.unit.demo", "pcsrc.demo"):
            self.assertIn(name, names)
            self.client(name)  # signs in
        self.assertFalse(db.seed_demo())  # running it again adds nothing

    def test_navigation_is_a_sidebar_with_sections(self):
        db.seed_demo()
        status, body = self.client("admin.demo").get("/dashboard")
        side = body[body.index('<aside class="sidebar"'):body.index("</aside>")]
        for heading in ("Library", "Insight", "Manage"):
            self.assertIn(heading, side)
        self.assertIn('href="/admin/users"', side)
        self.assertIn('aria-current="page"', side)  # the current page is marked
        self.assertNotIn('<nav class="main-nav"', body)  # no second header row any more
        self.assertIn("Sign out", body)  # the account menu stays in the header
        # an officer sees only their own few links
        status, body = self.client("nca.demo").get("/dashboard")
        side = body[body.index('<aside class="sidebar"'):body.index("</aside>")]
        self.assertIn("New report", side)
        self.assertNotIn("Manage", side)
        # RSIM sees what is waiting on them
        conn = db.connect()
        waiting = conn.execute("SELECT COUNT(*) FROM reports WHERE status='submitted'").fetchone()[0]
        conn.close()
        status, body = self.client("rsim.demo").get("/dashboard")
        side = body[body.index('<aside class="sidebar"'):body.index("</aside>")]
        if waiting:
            self.assertIn("count-pill", side)
        # signed-out pages have no sidebar
        self.assertNotIn('class="sidebar"', Client(self.base).get("/login")[1])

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


class DbTest(unittest.TestCase):
    """Tests of db.py on throwaway databases, separate from the server tests above."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="portal-db-")
        self.saved = (db.DB_PATH, db.UPLOAD_DIR, db.BACKUP_DIR)
        db.DB_PATH = os.path.join(self.dir, "reports.db")
        db.UPLOAD_DIR = os.path.join(self.dir, "uploads")
        db.BACKUP_DIR = os.path.join(self.dir, "backups")
        os.makedirs(db.UPLOAD_DIR)

    def tearDown(self):
        db.DB_PATH, db.UPLOAD_DIR, db.BACKUP_DIR = self.saved

    def fresh(self):
        """A new database with one officer and two units; returns (conn, unit ids, user id)."""
        db.init_db()
        conn = db.connect()
        units = {r["short_name"]: r["id"] for r in conn.execute("SELECT id, short_name FROM units")}
        uid = conn.execute(
            "INSERT INTO users (username, full_name, password_hash, role, unit_id, created_at) "
            "VALUES ('o', 'Officer', 'x', 'officer', ?, ?)", (units["NCA"], db.now())).lastrowid
        conn.commit()
        return conn, units, uid

    def add_report(self, conn, unit, uid, status="approved", kind="unit_report", period=("Quarterly", 2026, 3)):
        pt, py, pi = period if period else (None, None, None)
        return conn.execute(
            "INSERT INTO reports (kind, unit_id, author_id, period_type, period_year, period_index, title, "
            "status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (kind, unit, uid, pt, py, pi, "t", status, db.now(), db.now())).lastrowid

    def add_figure(self, conn, report, label, value, status="verified", period=("Quarterly", 2026, 3),
                   verified_at="2026-10-01 10:00:00"):
        ind = db.ensure_indicator(conn, label)
        return conn.execute(
            "INSERT INTO figures (report_id, indicator_id, label, value, source, period_type, period_year, "
            "period_index, status, verified_at, created_at) VALUES (?,?,?,?,'officer',?,?,?,?,?,?)",
            (report, ind, label, value, *period, status, verified_at, db.now())).lastrowid

    def make_legacy_db(self):
        """A database exactly as the earlier portal left it (schema version 0)."""
        conn = sqlite3.connect(db.DB_PATH)
        conn.executescript(db._BASELINE_SQL)
        conn.execute("INSERT INTO units (id, name, short_name, kind) VALUES (1, 'National Communications Authority', 'NCA', 'Agency')")
        conn.execute("INSERT INTO users (id, username, full_name, password_hash, role, unit_id, created_at) "
                     "VALUES (1, 'o', 'Officer', 'x', 'officer', 1, '2026-01-01 00:00:00')")
        for rid, status, idx in ((1, "approved", 1), (2, "submitted", 2)):
            conn.execute(
                "INSERT INTO reports (id, unit_id, author_id, period_type, period_year, period_index, title, status, "
                "reviewer_id, reviewed_at, created_at, updated_at) VALUES (?,1,1,'Quarterly',2026,?,'t',?,1,'2026-02-01 00:00:00',"
                "'2026-01-01 00:00:00','2026-01-01 00:00:00')", (rid, idx, status))
        conn.executemany("INSERT INTO metrics (report_id, name, value, unit_label, position) VALUES (?,?,?,?,?)",
                         [(1, "Sites inspected", 50, "sites", 0), (1, "Complaint resolution rate", 80, "%", 1),
                          (2, "Sites inspected", 70, "sites", 0)])
        with open(os.path.join(db.UPLOAD_DIR, "abc.pdf"), "wb") as fh:
            fh.write(b"%PDF-1.4 legacy")
        conn.execute("INSERT INTO attachments (report_id, original_name, stored_name, size, uploaded_by, uploaded_at) "
                     "VALUES (1, 'old.pdf', 'abc.pdf', 15, 1, '2026-01-02 00:00:00')")
        conn.commit()
        conn.close()

    # -- upgrade ----------------------------------------------------------
    def test_upgrade_keeps_everything(self):
        self.make_legacy_db()
        db.init_db()
        conn = db.connect()
        self.assertEqual(db.schema_version(), db.LATEST_VERSION)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 2)
        self.assertEqual(conn.execute("SELECT kind FROM reports WHERE id=1").fetchone()[0], "unit_report")
        # the attachment became a main file with a checksum, and the old name still works through the view
        f = conn.execute("SELECT * FROM files").fetchone()
        self.assertEqual((f["original_name"], f["role"]), ("old.pdf", "main"))
        self.assertEqual(f["sha256"], db.sha256_bytes(b"%PDF-1.4 legacy"))
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM attachments").fetchone()[0], 1)
        # figures: approved report's figures verified, submitted report's still pending
        status = {r["report_id"]: r["status"] for r in conn.execute("SELECT report_id, status FROM figures")}
        self.assertEqual(status, {1: "verified", 2: "pending"})
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM figures").fetchone()[0], 3)
        # a rate is averaged, a count is summed
        rules = {r["name"]: r["aggregation"] for r in conn.execute("SELECT name, aggregation FROM indicators")}
        self.assertEqual(rules["Complaint resolution rate"], "average")
        self.assertEqual(rules["Sites inspected"], "sum")
        self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
        # only the approved report's figures reach the composite
        result = {g["name"]: g["result"] for g in db.composite_indicators(conn, "Quarterly", 2026, 1)}
        self.assertEqual(result, {"Sites inspected": 50, "Complaint resolution rate": 80})
        self.assertEqual(db.composite_indicators(conn, "Quarterly", 2026, 2), [])
        conn.close()

    def test_upgrade_renames_units_in_place(self):
        self.make_legacy_db()
        conn = sqlite3.connect(db.DB_PATH)
        conn.execute("INSERT INTO units (id, name, short_name, kind) VALUES (2, 'Finance and Administration', 'F&A', 'Directorate')")
        conn.execute("INSERT INTO units (id, name, short_name, kind) VALUES (3, 'Data Protection Commission', 'DPC', 'Agency')")
        conn.commit()
        conn.close()
        db.init_db()
        conn = db.connect()
        rows = {r["id"]: (r["short_name"], r["name"]) for r in conn.execute("SELECT * FROM units WHERE id <= 3")}
        self.assertEqual(rows[1], ("NCA", "National Communication Agency"))
        self.assertEqual(rows[2], ("FIN", "Finance"))
        self.assertEqual(rows[3], ("DPA", "Data Protection Agency"))
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM units").fetchone()[0], 18)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM reports WHERE unit_id = 1").fetchone()[0], 2)  # reports stay with their unit
        conn.close()

    def test_old_demo_accounts_are_removed_and_their_reports_kept(self):
        conn, units, uid = self.fresh()
        conn.close()
        db.seed_demo()
        conn = db.connect()
        old = conn.execute(
            "INSERT INTO users (username, full_name, password_hash, role, unit_id, created_at) VALUES ('dpc.demo','Old','x','officer',?,?)",
            (units["DPA"], db.now())).lastrowid
        conn.execute("INSERT INTO users (username, full_name, password_hash, role, unit_id, created_at) VALUES ('ppme.demo','Old','x','officer',?,?)",
                     (units["PPBME"], db.now()))
        conn.execute("UPDATE reports SET author_id = ? WHERE title = 'DPA Q3 2026 report'", (old,))
        conn.commit()
        conn.close()
        self.assertTrue(db.seed_demo())  # it cleaned something up
        conn = db.connect()
        names = {r[0] for r in conn.execute("SELECT username FROM users")}
        self.assertNotIn("dpc.demo", names)
        self.assertNotIn("ppme.demo", names)
        self.assertIn("dpa.demo", names)
        author = conn.execute("SELECT u.username FROM reports r JOIN users u ON u.id = r.author_id WHERE r.title = 'DPA Q3 2026 report'").fetchone()[0]
        self.assertEqual(author, "dpa.demo")  # the report was not lost
        self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
        conn.close()

    def test_backup_made_once(self):
        self.make_legacy_db()
        db.init_db()
        db.init_db()
        self.assertEqual(len(os.listdir(db.BACKUP_DIR)), 1)

    def test_failed_migration_leaves_database_unchanged(self):
        self.make_legacy_db()

        def boom(conn):
            conn.execute("CREATE TABLE junk (x)")
            raise RuntimeError("boom")

        with self.assertRaises(RuntimeError):
            db.migrate(db.MIGRATIONS[:5] + [(6, "bad", boom)])
        self.assertEqual(db.schema_version(), 5)  # steps 1 to 5 stand, step 6 undone
        conn = db.connect()
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
        self.assertNotIn("junk", names)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM metrics").fetchone()[0], 3)
        conn.close()
        db.migrate()  # and the real step still applies afterwards
        self.assertEqual(db.schema_version(), db.LATEST_VERSION)

    def test_newer_database_refused(self):
        self.make_legacy_db()
        conn = sqlite3.connect(db.DB_PATH)
        conn.execute("PRAGMA user_version = 99")
        conn.close()
        with self.assertRaises(RuntimeError):
            db.migrate()

    # -- report kinds -------------------------------------------------------
    def test_documents_without_unit_or_period(self):
        conn, units, uid = self.fresh()
        for _ in range(2):  # any number of papers, none tied to a period
            conn.execute(
                "INSERT INTO reports (kind, author_id, title, created_at, updated_at) VALUES ('research_paper', ?, 'Paper', ?, ?)",
                (uid, db.now(), db.now()))
        conn.commit()
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 2)

    def test_unit_report_needs_unit_and_period(self):
        conn, units, uid = self.fresh()
        with self.assertRaises(sqlite3.IntegrityError):
            self.add_report(conn, None, uid)
        with self.assertRaises(sqlite3.IntegrityError):
            self.add_report(conn, units["NCA"], uid, period=None)
        with self.assertRaises(sqlite3.IntegrityError):  # half a period
            conn.execute("INSERT INTO reports (kind, author_id, period_year, title, created_at, updated_at) "
                         "VALUES ('other', ?, 2026, 't', ?, ?)", (uid, db.now(), db.now()))

    def test_one_unit_report_per_unit_and_period(self):
        conn, units, uid = self.fresh()
        self.add_report(conn, units["NCA"], uid)
        with self.assertRaises(sqlite3.IntegrityError):
            self.add_report(conn, units["NCA"], uid)
        self.add_report(conn, units["NCA"], uid, period=("Quarterly", 2026, 4))  # another period is fine
        self.add_report(conn, units["NITA"], uid)  # another unit is fine

    # -- figures ------------------------------------------------------------
    def test_verified_figure_needs_indicator_and_period(self):
        conn, units, uid = self.fresh()
        rid = self.add_report(conn, units["NCA"], uid)
        base = "INSERT INTO figures (report_id, indicator_id, label, value, source, period_type, period_year, period_index, status, original_value, created_at) VALUES (?,?,?,?,'system',?,?,?,?,?,?)"
        with self.assertRaises(sqlite3.IntegrityError):  # no indicator
            conn.execute(base, (rid, None, "x", 1, "Quarterly", 2026, 3, "verified", None, db.now()))
        with self.assertRaises(sqlite3.IntegrityError):  # no period
            conn.execute(base, (rid, db.ensure_indicator(conn, "x"), "x", 1, None, None, None, "verified", None, db.now()))
        with self.assertRaises(sqlite3.IntegrityError):  # edited must keep the original value
            conn.execute(base, (rid, db.ensure_indicator(conn, "x"), "x", 1, "Quarterly", 2026, 3, "edited", None, db.now()))
        # a pending figure with neither is allowed
        conn.execute(base, (rid, None, "x", 1, None, None, None, "pending", None, db.now()))

    def test_indicator_names_and_aliases(self):
        conn, units, uid = self.fresh()
        a = db.ensure_indicator(conn, "Sites inspected")  # already in the starter list
        self.assertEqual(db.ensure_indicator(conn, "  sites   INSPECTED "), a)
        conn.execute("INSERT INTO indicator_aliases (indicator_id, alias) VALUES (?, 'Inspections done')", (a,))
        self.assertEqual(db.match_indicator(conn, "inspections done"), a)
        self.assertIsNone(db.match_indicator(conn, "Something else"))

    # -- duplicates -----------------------------------------------------------
    def test_duplicate_file_found_by_checksum(self):
        conn, units, uid = self.fresh()
        r1 = self.add_report(conn, units["NCA"], uid)
        r2 = self.add_report(conn, units["NITA"], uid)
        digest = db.sha256_bytes(b"same bytes")
        conn.execute("INSERT INTO files (report_id, original_name, stored_name, size, sha256, uploaded_at) "
                     "VALUES (?, 'a.pdf', 's1', 10, ?, ?)", (r1, digest, db.now()))
        dup = db.find_duplicate_file(conn, digest)
        self.assertEqual((dup["original_name"], dup["report_id"]), ("a.pdf", r1))
        self.assertIsNone(db.find_duplicate_file(conn, digest, exclude_report_id=r1))
        self.assertIsNone(db.find_duplicate_file(conn, db.sha256_bytes(b"different")))
        # checksums are not unique: RSIM may choose to keep a duplicate
        conn.execute("INSERT INTO files (report_id, original_name, stored_name, size, sha256, uploaded_at) "
                     "VALUES (?, 'b.pdf', 's2', 10, ?, ?)", (r2, digest, db.now()))

    # -- composite --------------------------------------------------------------
    def test_composite_uses_each_indicators_rule(self):
        conn, units, uid = self.fresh()
        nca, nita = (self.add_report(conn, units[u], uid) for u in ("NCA", "NITA"))
        self.add_figure(conn, nca, "Sites inspected", 96)  # sum
        self.add_figure(conn, nita, "Sites inspected", 40)
        self.add_figure(conn, nca, "Complaint resolution rate", 80)  # average
        self.add_figure(conn, nita, "Complaint resolution rate", 60)
        self.add_figure(conn, nca, "Internet penetration", 70, verified_at="2026-10-01 10:00:00")  # latest
        self.add_figure(conn, nita, "Internet penetration", 75, verified_at="2026-10-02 10:00:00")
        got = {g["name"]: g for g in db.composite_indicators(conn, "Quarterly", 2026, 3)}
        self.assertEqual(got["Sites inspected"]["result"], 136)
        self.assertEqual(got["Sites inspected"]["total"], 136)
        self.assertEqual(got["Complaint resolution rate"]["result"], 70)
        self.assertEqual(got["Internet penetration"]["result"], 75)
        self.assertEqual((got["Sites inspected"]["low"], got["Sites inspected"]["high"], got["Sites inspected"]["count"]), (40, 96, 2))

    def test_composite_leaves_out_unofficial_figures(self):
        conn, units, uid = self.fresh()
        approved = self.add_report(conn, units["NCA"], uid)
        submitted = self.add_report(conn, units["NITA"], uid, status="submitted")
        returned = self.add_report(conn, units["DPA"], uid, status="returned")
        self.add_figure(conn, approved, "Sites inspected", 10)
        self.add_figure(conn, approved, "Complaints resolved", 5, status="pending")
        self.add_figure(conn, approved, "Institutions onboarded", 5, status="rejected")
        self.add_figure(conn, approved, "Controllers registered", 5, period=("Quarterly", 2026, 2))  # other period
        self.add_figure(conn, submitted, "Sites inspected", 99)  # report not approved
        self.add_figure(conn, returned, "Sites inspected", 99)
        got = db.composite_indicators(conn, "Quarterly", 2026, 3)
        self.assertEqual([(g["name"], g["result"]) for g in got], [("Sites inspected", 10)])
        # returning the approved report takes its figures out again
        conn.execute("UPDATE reports SET status='returned' WHERE id=?", (approved,))
        self.assertEqual(db.composite_indicators(conn, "Quarterly", 2026, 3), [])

    def test_correction_replaces_instead_of_doubling(self):
        conn, units, uid = self.fresh()
        rid = self.add_report(conn, units["NCA"], uid)
        self.add_figure(conn, rid, "Sites inspected", 90, verified_at="2026-10-01 10:00:00")
        self.add_figure(conn, rid, "Sites inspected", 96, verified_at="2026-10-05 10:00:00")
        got = db.composite_indicators(conn, "Quarterly", 2026, 3)
        self.assertEqual((got[0]["result"], got[0]["count"]), (96, 1))

    def test_old_code_paths_still_work_through_views(self):
        """app.py still writes to 'attachments' and 'metrics' until it is updated."""
        conn, units, uid = self.fresh()
        rid = self.add_report(conn, units["NCA"], uid, status="draft")
        conn.execute("INSERT INTO metrics (report_id, name, value, unit_label, position) VALUES (?, 'Sites inspected', 5, 'sites', 0)", (rid,))
        row = conn.execute("SELECT * FROM figures WHERE report_id=?", (rid,)).fetchone()
        self.assertEqual((row["status"], row["source"], row["period_year"]), ("pending", "officer", 2026))
        conn.execute("DELETE FROM metrics WHERE report_id=?", (rid,))
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM figures").fetchone()[0], 0)
        conn.execute("INSERT INTO attachments (report_id, original_name, stored_name, size, uploaded_by, uploaded_at) "
                     "VALUES (?, 'a.pdf', 's', 1, ?, ?)", (rid, uid, db.now()))
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM files").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)