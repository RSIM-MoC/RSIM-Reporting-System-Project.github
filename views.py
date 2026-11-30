"""HTML for every page. Plain functions that return strings; all dynamic text goes through esc()."""
import calendar
import datetime as dt
import html
import math
import os

import db

SITE_NAME = os.environ.get("MOC_NAME", "Ministry of Communication")


def esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def fmt_date(ts):
    if not ts:
        return "—"
    try:
        d = dt.datetime.strptime(ts[:10], "%Y-%m-%d")
    except ValueError:
        return esc(ts)
    return f"{d.day} {d.strftime('%b %Y')}"


def fmt_dt(ts):
    if not ts:
        return "—"
    return f"{fmt_date(ts)}, {ts[11:16]}"


def fmt_num(v):
    if float(v).is_integer():
        return f"{int(v):,}"
    return f"{v:,.2f}".rstrip("0").rstrip(".")


def plural(n, one, many=None):
    return f"{n} {one if n == 1 else (many or one + 's')}"


def csrf_field(req):
    return f'<input type="hidden" name="csrf" value="{esc(req.csrf)}">'


def status_badge(status):
    key = status or "none"
    return f'<span class="badge s-{esc(key)}">{esc(db.STATUS_LABELS[key])}</span>'


def prose(text):
    if not text:
        return '<p class="empty">Nothing added.</p>'
    return f'<p class="prose">{esc(text)}</p>'


# ------------------------------------------------------------------- layout

# A plain tuple is a link. ("menu", label, [links]) becomes a drop-down, so the bar stays short.
# The sidebar: sections of links. A section with no heading sits at the top.
NAV = {
    "officer": [
        ("", [("/dashboard", "Dashboard")]),
        ("Reporting", [("/reports", "My reports"), ("/reports/new", "New report")]),
    ],
    "rsim": [
        ("", [("/dashboard", "Dashboard")]),
        ("Work queue", [("/review", "Review queue"), ("/verify", "Verify figures")]),
        ("Library", [("/reports", "Reports"), ("/documents", "Documents")]),
        ("Insight", [("/statistics", "Statistics"), ("/composite", "Composite report")]),
        ("Setup", [("/admin/indicators", "Indicators")]),
    ],
    "executive": [
        ("", [("/dashboard", "Dashboard")]),
        ("Library", [("/reports", "Approved reports"), ("/documents", "Documents")]),
        ("Insight", [("/statistics", "Statistics"), ("/composite", "Composite report")]),
    ],
    "admin": [
        ("", [("/dashboard", "Dashboard")]),
        ("Library", [("/reports", "Reports"), ("/documents", "Documents")]),
        ("Insight", [("/statistics", "Statistics"), ("/composite", "Composite report")]),
        ("Manage", [("/admin/indicators", "Indicators"), ("/admin/users", "Users"),
                    ("/admin/units", "Directorates and agencies"), ("/admin/audit", "Activity log")]),
    ],
}

SPECTRUM = "".join(f'<span class="b{i}"></span>' for i in range(1, 8))


def sidebar(req, active):
    """The side menu for a signed-in person. RSIM staff also see how much is waiting on them."""
    user = req.user
    counts = {}
    if user["role"] == "rsim":
        counts["/review"] = req.conn.execute("SELECT COUNT(*) FROM reports WHERE status = 'submitted'").fetchone()[0]
        counts["/verify"] = req.conn.execute(
            "SELECT COUNT(*) FROM figures f JOIN reports r ON r.id = f.report_id "
            "WHERE f.status = 'pending' AND r.status != 'draft'").fetchone()[0]
    groups = ""
    for heading, links in NAV[user["role"]]:
        items = ""
        for href, label in links:
            current = ' aria-current="page"' if href == active else ""
            pill = f'<span class="count-pill" aria-label="{counts[href]} waiting">{counts[href]}</span>' if counts.get(href) else ""
            items += f'<li><a href="{href}"{current}><span>{esc(label)}</span>{pill}</a></li>'
        title = f'<p class="side-heading">{esc(heading)}</p>' if heading else ""
        groups += f'<div class="side-group">{title}<ul>{items}</ul></div>'
    return f'<aside class="sidebar"><nav aria-label="Main">{groups}</nav></aside>'


def layout(req, title, body, active=""):
    user = req.user
    flash = req.take_flash() if user else None
    flash_html = ""
    if flash:
        kind, text = flash
        role = "alert" if kind == "error" else "status"
        flash_html = f'<div class="flash f-{esc(kind)}" role="{role}">{esc(text)}</div>'
    brand = (f'<a class="brand" href="/"><span class="brand-name">{esc(SITE_NAME)}</span>'
             f'<span class="brand-sub">Reporting portal</span></a>')
    if user:
        account = (
            f'<details class="menu account-menu"><summary class="menu-button">'
            f'<span class="who-name">{esc(user["full_name"])}</span>'
            f'<span class="who-role">{esc(user["unit_short"] or db.ROLES[user["role"]])}</span></summary>'
            f'<div class="menu-list menu-right"><a href="/password">Change password</a>'
            f'<form method="post" action="/logout">{csrf_field(req)}<button class="menu-item" type="submit">Sign out</button></form></div></details>'
        )
        header = f'<header class="site-header signed-in">{brand}{account}</header>'
        if active == "home":  # the landing page has no sidebar, even when signed in
            page = f'<main id="main">\n{flash_html}\n{body}\n</main>'
        else:
            page = (f'<div class="shell">{sidebar(req, active)}'
                    f'<main id="main">\n{flash_html}\n{body}\n</main></div>')
    else:
        header = (f'<header class="site-header">{brand}'
                  f'<div class="account"><a class="brand" href="/login"><span class="brand-sub">Sign in</span></a></div></header>')
        page = f'<main id="main">\n{flash_html}\n{body}\n</main>'
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)} · {esc(SITE_NAME)}</title>
<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/static/style.css">
<script src="/static/app.js" defer></script>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<div class="spectrum" aria-hidden="true">{SPECTRUM}</div>
{header}
{page}
<footer class="site-footer">Research, Statistics and Information Management (RSIM) · {esc(SITE_NAME)}</footer>
</body>
</html>"""


def page_error(req, status, message):
    titles = {403: "You can't open this page", 404: "Page not found", 405: "Action not supported",
              413: "Upload too large", 429: "Too many attempts"}
    title = titles.get(status, "Something went wrong")
    body = f"""<section class="narrow">
<h1>{esc(title)}</h1>
<p>{esc(message)}</p>
<p><a class="btn" href="{'/dashboard' if req.user else '/'}">Go to {'dashboard' if req.user else 'the home page'}</a></p>
</section>"""
    return layout(req, title, body)


# ------------------------------------------------------------------ widgets

def field(label, name, value="", error="", kind="text", hint="", required=False, extra=""):
    hint_html = f'<span class="hint" id="{name}-hint">{esc(hint)}</span>' if hint else ""
    err_html = f'<span class="err" id="{name}-err">{esc(error)}</span>' if error else ""
    describedby = " ".join(x for x in (f"{name}-hint" if hint else "", f"{name}-err" if error else "") if x)
    attrs = f'{" required" if required else ""}{f" aria-describedby=\"{describedby}\"" if describedby else ""}{" aria-invalid=\"true\"" if error else ""}'
    return (
        f'<div class="field{" has-error" if error else ""}"><label for="{name}">{esc(label)}</label>{hint_html}'
        f'<input id="{name}" name="{name}" type="{kind}" value="{esc(value)}"{attrs} {extra}>{err_html}</div>'
    )


def textarea(label, name, value="", error="", rows=5, hint=""):
    hint_html = f'<span class="hint" id="{name}-hint">{esc(hint)}</span>' if hint else ""
    err_html = f'<span class="err" id="{name}-err">{esc(error)}</span>' if error else ""
    describedby = " ".join(x for x in (f"{name}-hint" if hint else "", f"{name}-err" if error else "") if x)
    attrs = f'{f" aria-describedby=\"{describedby}\"" if describedby else ""}{" aria-invalid=\"true\"" if error else ""}'
    return (
        f'<div class="field{" has-error" if error else ""}"><label for="{name}">{esc(label)}</label>{hint_html}'
        f'<textarea id="{name}" name="{name}" rows="{rows}"{attrs}>{esc(value)}</textarea>{err_html}</div>'
    )


def select(label, name, options, selected, error="", extra="", hint=""):
    opts = "".join(
        f'<option value="{esc(v)}"{" selected" if str(v) == str(selected) else ""}>{esc(t)}</option>' for v, t in options
    )
    err_html = f'<span class="err">{esc(error)}</span>' if error else ""
    hint_html = f'<span class="hint">{esc(hint)}</span>' if hint else ""
    return (
        f'<div class="field{" has-error" if error else ""}"><label for="{name}">{esc(label)}</label>{hint_html}'
        f'<select id="{name}" name="{name}" {extra}>{opts}</select>{err_html}</div>'
    )


def index_options(ptype):
    if ptype == "Monthly":
        return [(i, calendar.month_name[i]) for i in range(1, 13)]
    if ptype == "Quarterly":
        return [(i, f"Q{i}") for i in range(1, 5)]
    return [(1, "Full year")]


def period_picker(action, ptype, year, index, years, submit_label):
    year_opts = [(y, y) for y in years]
    return f"""<form class="picker" method="get" action="{esc(action)}">
  {select("Period type", "type", [(t, t) for t in db.PERIOD_TYPES], ptype, extra='data-autosubmit')}
  {select("Year", "year", year_opts, year)}
  {select("Period", "index", index_options(ptype), index)}
  <button class="btn secondary" type="submit">{esc(submit_label)}</button>
</form>"""


def tiles(rows, linkable=True):
    """One tile per directorate or agency, coloured and labelled by reporting status."""
    cells = []
    for r in rows:
        status = r["status"] or "none"
        inner = (
            f'<span class="tile-name">{esc(r["short_name"])}</span>'
            f'<span class="tile-status">{esc(db.STATUS_LABELS[status])}</span>'
        )
        title = f'{r["name"]}: {db.STATUS_LABELS[status]}'
        if linkable and r["report_id"]:
            cells.append(f'<li><a class="tile s-{status}" href="/reports/{r["report_id"]}" title="{esc(title)}">{inner}</a></li>')
        else:
            cells.append(f'<li><span class="tile s-{status}" title="{esc(title)}">{inner}</span></li>')
    return f'<ul class="tiles" aria-label="Reporting status by directorate and agency">{"".join(cells)}</ul>'


def legend(counts):
    parts = []
    for key in ("approved", "submitted", "returned", "draft", "none"):
        parts.append(f'<li><span class="swatch s-{key}"></span>{esc(db.STATUS_LABELS[key])} <b>{counts[key]}</b></li>')
    return f'<ul class="legend">{"".join(parts)}</ul>'


def reports_table(rows, show_unit=True, empty="No reports yet."):
    if not rows:
        return f'<p class="empty">{esc(empty)}</p>'
    head = "<tr><th>Period</th>" + ("<th>Unit</th>" if show_unit else "") + "<th>Title</th><th>Status</th><th>Updated</th></tr>"
    body = ""
    for r in rows:
        label = db.period_label(r["period_type"], r["period_year"], r["period_index"])
        unit_cell = f'<td>{esc(r["unit_short"])}</td>' if show_unit else ""
        body += (
            f'<tr><td data-label="Period">{esc(label)}</td>{unit_cell}'
            f'<td data-label="Title"><a href="/reports/{r["id"]}">{esc(r["title"])}</a></td>'
            f'<td data-label="Status">{status_badge(r["status"])}</td>'
            f'<td data-label="Updated">{fmt_date(r["updated_at"])}</td></tr>'
        )
    return f'<div class="table-wrap"><table class="stack"><thead>{head}</thead><tbody>{body}</tbody></table></div>'


# --------------------------------------------------------------- public pages

HERO_ART = """<svg class="hero-art" viewBox="0 0 520 420" role="img" aria-label="Illustration: report pages feeding a chart, with a verified badge">
  <ellipse class="art-blob" cx="270" cy="250" rx="230" ry="160"/>
  <circle class="art-dot d1" cx="60" cy="110" r="14"/><circle class="art-dot d2" cx="480" cy="150" r="10"/>
  <circle class="art-dot d3" cx="450" cy="330" r="16"/><circle class="art-dot d2" cx="40" cy="300" r="8"/>
  <g class="art-window">
    <rect class="win" x="120" y="30" width="300" height="250" rx="10"/>
    <rect class="win-bar" x="120" y="30" width="300" height="26" rx="10"/>
    <circle class="win-dot" cx="396" cy="43" r="4"/><circle class="win-dot" cx="382" cy="43" r="4"/><circle class="win-dot" cx="368" cy="43" r="4"/>
  </g>
  <g class="art-card">
    <rect class="card-body" x="60" y="80" width="200" height="190" rx="10"/>
    <rect class="card-head" x="60" y="80" width="200" height="30" rx="10"/>
    <rect class="card-head" x="60" y="96" width="200" height="14"/>
    <circle class="donut base" cx="160" cy="190" r="40"/>
    <circle class="donut s1" cx="160" cy="190" r="40" stroke-dasharray="100 251.3" transform="rotate(-90 160 190)"/>
    <circle class="donut s2" cx="160" cy="190" r="40" stroke-dasharray="88 251.3" stroke-dashoffset="-100" transform="rotate(-90 160 190)"/>
    <circle class="donut s3" cx="160" cy="190" r="40" stroke-dasharray="63 251.3" stroke-dashoffset="-188" transform="rotate(-90 160 190)"/>
    <rect class="line" x="80" y="244" width="60" height="6" rx="3"/><rect class="line" x="150" y="244" width="90" height="6" rx="3"/>
  </g>
  <g class="art-card">
    <rect class="card-body" x="250" y="110" width="200" height="190" rx="10"/>
    <rect class="card-head" x="250" y="110" width="200" height="30" rx="10"/>
    <rect class="card-head" x="250" y="126" width="200" height="14"/>
    <rect class="bar b1" x="274" y="215" width="28" height="60" rx="3"/>
    <rect class="bar b2" x="314" y="185" width="28" height="90" rx="3"/>
    <rect class="bar b1" x="354" y="230" width="28" height="45" rx="3"/>
    <rect class="bar b3" x="394" y="160" width="28" height="115" rx="3"/>
    <rect class="axis" x="266" y="276" width="168" height="3" rx="1.5"/>
  </g>
  <g class="art-doc">
    <rect class="doc" x="20" y="250" width="86" height="110" rx="8"/>
    <rect class="line" x="34" y="270" width="58" height="6" rx="3"/><rect class="line" x="34" y="286" width="46" height="6" rx="3"/>
    <rect class="line" x="34" y="302" width="58" height="6" rx="3"/><rect class="line" x="34" y="318" width="38" height="6" rx="3"/>
  </g>
  <g class="art-doc">
    <rect class="doc" x="118" y="288" width="86" height="100" rx="8"/>
    <rect class="line" x="132" y="308" width="58" height="6" rx="3"/><rect class="line" x="132" y="324" width="46" height="6" rx="3"/>
    <rect class="line" x="132" y="340" width="58" height="6" rx="3"/>
  </g>
  <g class="art-badge">
    <circle class="badge-ring" cx="400" cy="325" r="38"/>
    <circle class="badge-fill" cx="400" cy="325" r="30"/>
    <path class="badge-check" d="M386 326 l10 10 l19 -22" />
  </g>
  <rect class="art-base" x="40" y="396" width="440" height="8" rx="4"/>
</svg>"""


def page_home(req):
    cards = [
        ("Submit", "Upload your report", "Directorates and agencies upload the report for the period. Filling in the form is optional."),
        ("Review", "RSIM reviews and verifies", "RSIM approves or returns each report and checks every key figure before it is counted."),
        ("Analyse", "Summaries and figures", "Reports are read for page-cited summaries and candidate statistics, always for a person to confirm."),
        ("Present", "Statistics and decks", "Verified figures feed the ICT sector dashboard and slides for leadership."),
    ]
    tiles = "".join(
        f'<li class="feature"><span class="feature-tag">{esc(tag)}</span><h3>{esc(title)}</h3><p>{esc(text)}</p></li>'
        for tag, title, text in cards)
    steps = [
        ("Sign in", "Use the account your administrator created for your directorate or agency."),
        ("Upload", "Add the report files for the period. Several files at once, up to 200 MB each."),
        ("Follow its review", "See when RSIM approves it or returns it with a comment."),
    ]
    step_html = "".join(f'<li><b>{esc(t)}</b><span>{esc(d)}</span></li>' for t, d in steps)
    enter = ('<a class="btn big" href="/dashboard">Go to your dashboard</a>' if req.user
             else '<a class="btn big" href="/login">Sign in</a>')
    body = f"""<section class="lp-hero">
  <div class="lp-copy">
    <p class="eyebrow">{esc(SITE_NAME)} · RSIM</p>
    <p class="lp-kicker">Quarterly Reporting</p>
    <h1>Reports, research and statistics in one trusted place</h1>
    <p class="lede">Every directorate and agency uploads its report here. RSIM reviews it, verifies the key figures, and turns them into the Ministry's picture of the ICT sector.</p>
    <p class="actions">{enter} <a class="btn big secondary" href="#how">How it works</a></p>
    <ul class="lp-dots" aria-hidden="true"><li></li><li></li><li></li><li></li></ul>
  </div>
  <div class="lp-art">{HERO_ART}</div>
</section>
<section class="landing-section" aria-labelledby="what">
  <h2 id="what">What it does</h2>
  <ul class="features">{tiles}</ul>
</section>
<section class="landing-section band-section" aria-labelledby="how">
  <h2 id="how">How reporting works</h2>
  <ol class="steps">{step_html}</ol>
  <p class="hint">No account yet? Ask your administrator to create one for you.</p>
</section>
<section class="landing-section trust" aria-labelledby="trust">
  
</section>"""
    return layout(req, "Home", body, "home")


def page_login(req, error="", username="", notice=""):
    msg = ""
    if error:
        msg = f'<div class="flash f-error" role="alert">{esc(error)}</div>'
    elif notice:
        msg = f'<div class="flash f-info" role="status">{esc(notice)}</div>'
    body = f"""<section class="narrow">
<h1>Sign in</h1>
<p>Use the account your administrator created for you.</p>
{msg}
<form method="post" action="/login" class="card form">
  {field("Username", "username", username, required=True, extra='autocomplete="username" autofocus')}
  {field("Password", "password", "", kind="password", required=True, extra='autocomplete="current-password"')}
  <button class="btn" type="submit">Sign in</button>
</form>
<p class="hint">Forgot your password? Ask your portal administrator for a new temporary one.</p>
</section>"""
    return layout(req, "Sign in", body)


def page_password(req, error=""):
    forced = bool(req.user["must_change"])
    intro = ("Choose a new password before you continue." if forced else "Choose a new password for your account.")
    err = f'<div class="flash f-error" role="alert">{esc(error)}</div>' if error else ""
    body = f"""<section class="narrow">
<h1>Change password</h1>
<p>{intro} Use at least 10 characters, with letters and numbers or symbols.</p>
{err}
<form method="post" action="/password" class="card form">
  {csrf_field(req)}
  {field("Current password", "current", "", kind="password", required=True, extra='autocomplete="current-password"')}
  {field("New password", "new", "", kind="password", required=True, extra='autocomplete="new-password" minlength="10"')}
  {field("Repeat new password", "again", "", kind="password", required=True, extra='autocomplete="new-password" minlength="10"')}
  <button class="btn" type="submit">Save new password</button>
</form>
</section>"""
    return layout(req, "Change password", body)


# ------------------------------------------------------------------ dashboard

def page_dashboard(req, ctx):
    role = req.user["role"]
    first = req.user["full_name"].split()[0] if req.user["full_name"] else ""
    label = ctx["label"]
    if role == "officer":
        cur = ctx["current"]
        if not cur:
            card = (f'<h2>{esc(label)} report</h2><p>You have not started it yet.</p>'
                    f'<p><a class="btn" href="/reports/new">Start the {esc(label)} report</a></p>')
        else:
            actions = {
                "draft": f'<a class="btn" href="/reports/{cur["id"]}/edit">Continue the draft</a>',
                "returned": f'<a class="btn" href="/reports/{cur["id"]}/edit">Make the requested changes</a>',
                "submitted": f'<a class="btn secondary" href="/reports/{cur["id"]}">View report</a>',
                "approved": f'<a class="btn secondary" href="/reports/{cur["id"]}">View report</a>',
            }
            card = (f'<h2>{esc(label)} report</h2><p>{status_badge(cur["status"])}</p><p>{actions[cur["status"]]}</p>')
        returned = ""
        if ctx["returned"]:
            items = "".join(
                f'<li><a href="/reports/{r["id"]}">{esc(r["title"])}</a><p class="quote">{esc(r["review_comment"])}</p></li>'
                for r in ctx["returned"]
            )
            returned = f'<section class="panel attention"><h2>Returned by RSIM</h2><ul class="plain-list">{items}</ul></section>'
        body = f"""<h1>Hello, {esc(first)}</h1>
<p class="sub">{esc(req.user["unit_name"] or "")}</p>
<section class="panel">{card}</section>
{returned}
<section><h2>Recent reports</h2>{reports_table(ctx["recent"], show_unit=False)}</section>"""
    elif role in ("rsim", "executive"):
        counts = ctx["counts"]
        total = sum(counts.values())
        if role == "rsim":
            n = ctx["awaiting_total"]
            top = (f'<section class="panel{" attention" if n else ""}"><h2>Review queue</h2>'
                   f'<p>{plural(n, "report")} awaiting your review.</p>'
                   f'<p>{plural(ctx["figures_waiting"], "figure")} waiting to be verified.</p>'
                   f'<p class="actions"><a class="btn" href="/review">Open review queue</a> '
                   f'<a class="btn secondary" href="/verify">Verify figures</a></p></section>')
            rows = ctx["awaiting"]
            table = ""
            if rows:
                trs = "".join(
                    f'<tr><td data-label="Unit">{esc(r["unit_short"])}</td>'
                    f'<td data-label="Period">{esc(db.period_label(r["period_type"], r["period_year"], r["period_index"]))}</td>'
                    f'<td data-label="Title"><a href="/reports/{r["id"]}">{esc(r["title"])}</a></td>'
                    f'<td data-label="Submitted">{fmt_date(r["submitted_at"])}</td></tr>' for r in rows
                )
                table = (f'<div class="table-wrap"><table class="stack"><thead><tr><th>Unit</th><th>Period</th>'
                         f'<th>Title</th><th>Submitted</th></tr></thead><tbody>{trs}</tbody></table></div>')
            extra = f"<section><h2>Waiting longest</h2>{table or '<p class=\"empty\">Nothing is waiting for review.</p>'}</section>"
        else:
            top = ""
            extra = f'<section><h2>Recently approved</h2>{reports_table(ctx["recent"], empty="No approved reports yet.")}</section>'
        body = f"""<h1>Hello, {esc(first)}</h1>
{top}
<section>
  <h2>{esc(label)}: {counts["approved"]} of {total} approved</h2>
  {tiles(ctx["rows"])}
  {legend(counts)}
  <p><a class="btn secondary" href="/composite?type=Quarterly&amp;year={ctx["year"]}&amp;index={ctx["index"]}">Open the {esc(label)} composite</a></p>
</section>
{extra}"""
    else:
        audit_rows = "".join(
            f'<tr><td data-label="When">{fmt_dt(a["at"])}</td><td data-label="Who">{esc(a["username"] or "—")}</td>'
            f'<td data-label="Action">{esc(a["action"].replace("_", " "))}</td><td data-label="Detail">{esc(a["detail"])}</td></tr>'
            for a in ctx["audit"]
        )
        body = f"""<h1>Hello, {esc(first)}</h1>
<section class="panel">
  <p>{plural(ctx["users"], "active user")} across {plural(ctx["units"], "directorate or agency", "directorates and agencies")}.</p>
  <p class="actions"><a class="btn" href="/admin/users/new">Add a user</a>
  <a class="btn secondary" href="/admin/units">Manage directorates and agencies</a></p>
</section>
<section><h2>Latest activity</h2>
<div class="table-wrap"><table class="stack"><thead><tr><th>When</th><th>Who</th><th>Action</th><th>Detail</th></tr></thead><tbody>{audit_rows}</tbody></table></div>
<p><a href="/admin/audit">See the full activity log</a></p></section>"""
    return layout(req, "Dashboard", body, "/dashboard")


# -------------------------------------------------------------------- reports

def page_reports(req, rows, f, units, years, total, page, page_size):
    role = req.user["role"]
    unit_filter = ""
    if role != "officer":
        unit_filter = select("Unit", "unit", [("", "All")] + [(u["id"], u["short_name"]) for u in units], f["unit"])
    status_filter = ""
    if role != "executive":
        status_filter = select("Status", "status", [("", "All")] + [(s, db.STATUS_LABELS[s]) for s in db.STATUSES], f["status"])
    form = f"""<form class="filters" method="get" action="/reports">
  {field("Search", "q", f["q"], kind="search")}
  {unit_filter}
  {select("Period type", "type", [("", "All")] + [(t, t) for t in db.PERIOD_TYPES], f["type"])}
  {select("Year", "year", [("", "All")] + [(y, y) for y in years], f["year"])}
  {status_filter}
  <button class="btn secondary" type="submit">Apply filters</button>
</form>"""
    pages = max(1, -(-total // page_size))
    qs = "".join(f"&{k}={esc(v)}" for k, v in f.items() if v)
    pager = ""
    if pages > 1:
        prev = f'<a href="/reports?page={page - 1}{qs}">Previous</a>' if page > 1 else ""
        nxt = f'<a href="/reports?page={page + 1}{qs}">Next</a>' if page < pages else ""
        pager = f'<nav class="pager" aria-label="Pages">{prev}<span>Page {page} of {pages}</span>{nxt}</nav>'
    heading = {"officer": "My reports", "executive": "Approved reports"}.get(role, "Reports")
    new_btn = '<a class="btn" href="/reports/new">New report</a>' if role == "officer" else ""
    body = f"""<div class="title-row"><h1>{heading}</h1>{new_btn}</div>
{form}
<p class="count">{plural(total, "report")}</p>
{reports_table(rows, show_unit=role != "officer", empty="No reports match these filters.")}
{pager}"""
    return layout(req, heading, body, "/reports")


def metric_row(m=None):
    m = m or {"name": "", "value": "", "unit_label": ""}
    return (
        f'<div class="metric-row">'
        f'<label><span class="sr">Indicator name</span><input name="metric_name" value="{esc(m["name"])}" placeholder="Indicator, e.g. Complaints resolved" maxlength="120"></label>'
        f'<label><span class="sr">Value</span><input name="metric_value" value="{esc(m["value"])}" placeholder="Number" inputmode="decimal"></label>'
        f'<label><span class="sr">Unit</span><input name="metric_unit" value="{esc(m["unit_label"])}" placeholder="Unit, e.g. cases" maxlength="30"></label>'
        f"</div>"
    )


def page_report_form(req, data, errors, attachments, is_new):
    e = errors
    summary_err = ""
    if e.get("submit"):
        summary_err = f'<div class="flash f-error" role="alert">{esc(e["submit"])}</div>'
    banner = ""
    if data.get("status") == "returned" and data.get("review_comment"):
        banner = (f'<section class="panel attention"><h2>RSIM asked for changes</h2>'
                  f'<p class="quote">{esc(data["review_comment"])}</p></section>')
    picker = ""
    if is_new:
        years = sorted({data["period_year"], db.current_period("Quarterly")[0], db.current_period("Quarterly")[0] - 1}, reverse=True)
        picker = (f'<section class="panel"><h2>Reporting period</h2>'
                  f'{period_picker("/reports/new", data["period_type"], data["period_year"], data["period_index"], years, "Change period")}'
                  f'</section>')
    metrics = data.get("metrics", [])
    rows = "".join(metric_row(m) for m in metrics) + "".join(metric_row() for _ in range(max(0, 3 - len(metrics))))
    att_html = ""
    if attachments:
        items = "".join(
            f'<li><label class="check"><input type="checkbox" name="remove_attachment" value="{a["id"]}"> '
            f'Remove <a href="/files/{a["id"]}">{esc(a["original_name"])}</a> ({fmt_size(a["size"])})</label></li>'
            for a in attachments
        )
        att_html = f'<ul class="plain-list">{items}</ul>'
    action = "/reports/new" if is_new else f'/reports/{data["id"]}/edit'
    metrics_err = f'<span class="err">{esc(e["metrics"])}</span>' if e.get("metrics") else ""
    files_err = f'<span class="err">{esc(e["files"])}</span>' if e.get("files") else ""
    period_err = f'<div class="flash f-error" role="alert">{esc(e["period"])}</div>' if e.get("period") else ""
    body = f"""<p class="crumbs"><a href="/reports">Reports</a></p>
<h1>{"New report" if is_new else "Edit report"}: {esc(data["label"])}</h1>
<p class="sub">{esc(data["unit_name"])}</p>
{banner}
{picker}
{period_err}
{summary_err}
<form method="post" action="{action}" enctype="multipart/form-data" class="report-form">
  {csrf_field(req)}
  <input type="hidden" name="period_type" value="{esc(data["period_type"])}">
  <input type="hidden" name="period_year" value="{esc(data["period_year"])}">
  <input type="hidden" name="period_index" value="{esc(data["period_index"])}">
  {field("Title", "title", data["title"], e.get("title", ""), required=True)}
  {textarea("Summary (optional)", "summary", data["summary"], e.get("summary", ""), 4, "Two or three sentences on the period. You can leave the text boxes empty if the uploaded report says it all.")}
  {textarea("Activities carried out (optional)", "activities", data["activities"], e.get("activities", ""), 7, "What the unit worked on.")}
  {textarea("Key achievements (optional)", "achievements", data["achievements"], e.get("achievements", ""), 6, "What was delivered. These appear in the Ministry's composite report.")}
  {textarea("Challenges (optional)", "challenges", data["challenges"], e.get("challenges", ""), 5, "What slowed the work or still needs solving.")}
  {textarea("Recommendations (optional)", "recommendations", data["recommendations"], e.get("recommendations", ""), 5, "What the Ministry should decide, fund or fix.")}
  <fieldset class="field">
    <legend>Key figures (optional)</legend>
    <span class="hint">Numbers RSIM can combine across units, such as complaints resolved or sites inspected. RSIM checks every figure before it counts in the Ministry statistics. Use the same indicator name and unit as other units so the totals line up.</span>
    <div id="metrics">{rows}</div>
    <template id="metric-template">{metric_row()}</template>
    <button class="btn secondary small" type="button" id="add-metric">Add another figure</button>
    {metrics_err}
  </fieldset>
  <fieldset class="field">
    <legend>Report files (required to submit)</legend>
    <span class="hint">Upload the report itself and anything that supports it. You can pick several files at once. PDF, Word, Excel, PowerPoint, CSV, text, image or ZIP, up to 25 files and 200 MB each. The first file is treated as the main report.</span>
    {att_html}
    <input id="files" name="files" type="file" multiple accept=".pdf,.doc,.docx,.xls,.xlsx,.csv,.ppt,.pptx,.txt,.png,.jpg,.jpeg,.zip">
    {files_err}
  </fieldset>
  <div class="actions sticky">
    <button class="btn secondary" type="submit" name="action" value="save">Save draft</button>
    <button class="btn" type="submit" name="action" value="submit" data-confirm="Submit this report to RSIM? You will not be able to edit it unless RSIM returns it.">Submit to RSIM</button>
  </div>
</form>"""
    return layout(req, "Report form", body, "/reports/new" if is_new else "/reports")


def fmt_size(n):
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.1f} MB"
    return f"{max(1, n // 1024)} KB"


ANALYSIS_LABELS = {"none": "Not analysed", "queued": "Waiting for analysis", "running": "Analysing",
                   "done": "Analysed", "failed": "Analysis failed"}
FIGURE_SOURCE_LABELS = {"officer": "Typed by the unit", "system": "Found in a file"}


def figure_badge(status):
    return f'<span class="badge fs-{esc(status)}">{esc(db.FIGURE_STATUS_LABELS[status])}</span>'


def figures_table(figures):
    trs = ""
    for f in figures:
        where = FIGURE_SOURCE_LABELS[f["source"]]
        if f["page"]:
            where += f', page {f["page"]}'
        if f["file_name"]:
            where += f' of {esc(f["file_name"])}'
        reason = f'<br><span class="meta">Reason: {esc(f["reject_reason"])}</span>' if f["status"] == "rejected" and f["reject_reason"] else ""
        was = f'<br><span class="meta">Typed or found as {fmt_num(f["original_value"])}</span>' if f["status"] == "edited" else ""
        trs += (
            f'<tr><td data-label="Figure"><b>{esc(f["label"])}</b>'
            f'{"<br><span class=meta>Indicator: " + esc(f["indicator_name"]) + "</span>" if f["indicator_name"] else ""}</td>'
            f'<td class="num" data-label="Value">{fmt_num(f["value"])}{was}</td>'
            f'<td data-label="Unit">{esc(f["unit_label"]) or "—"}</td>'
            f'<td data-label="Source">{where}</td>'
            f'<td data-label="Status">{figure_badge(f["status"])}{reason}</td></tr>'
        )
    return ('<div class="table-wrap"><table class="stack"><thead><tr><th>Figure</th><th class="num">Value</th>'
            f'<th>Unit</th><th>Source</th><th>Status</th></tr></thead><tbody>{trs}</tbody></table></div>')


def page_report_view(req, r, attachments, editable, can_review, figures=(), duplicates=None, can_verify=False):
    duplicates = duplicates or {}
    is_unit_report = r["kind"] == "unit_report"
    actions = ""
    if editable:
        submit = ""
        if r["status"] in ("draft", "returned"):
            submit = (f'<form method="post" action="/reports/{r["id"]}/submit" class="inline">{csrf_field(req)}'
                      f'<button class="btn" type="submit" data-confirm="Submit this report to RSIM? You will not be able to edit it unless RSIM returns it.">Submit to RSIM</button></form>')
        delete = ""
        if r["status"] == "draft":
            delete = (f'<form method="post" action="/reports/{r["id"]}/delete" class="inline">{csrf_field(req)}'
                      f'<button class="btn danger" type="submit" data-confirm="Delete this draft? This cannot be undone.">Delete draft</button></form>')
        actions = f'<p class="actions"><a class="btn secondary" href="/reports/{r["id"]}/edit">Edit</a>{submit}{delete}</p>'
    review_html = ""
    if can_review and is_unit_report:
        approve = ""
        if r["status"] == "submitted":
            approve = '<button class="btn" type="submit" name="decision" value="approve">Approve</button>'
        review_html = f"""<section class="panel review">
  <h2>RSIM review</h2>
  <form method="post" action="/reports/{r["id"]}/review">
    {csrf_field(req)}
    {textarea("Comment", "comment", "", "", 3, "Required when you return a report. Optional when you approve. Figures can still be verified after approval.")}
    <div class="actions">{approve}
    <button class="btn secondary" type="submit" name="decision" value="return">Return for changes</button></div>
  </form>
</section>"""
    comment = ""
    if r["review_comment"] and r["status"] in ("returned", "approved"):
        who = f' by {esc(r["reviewer_name"])}' if r.get("reviewer_name") else ""
        comment = (f'<section class="panel{" attention" if r["status"] == "returned" else ""}"><h2>RSIM comment</h2>'
                   f'<p class="quote">{esc(r["review_comment"])}</p><p class="meta">{fmt_dt(r["reviewed_at"])}{who}</p></section>')
    figs = ""
    if figures:
        waiting = sum(1 for f in figures if f["status"] == "pending")
        link = ""
        if can_verify and waiting:
            link = f'<p><a class="btn secondary" href="/verify?report={r["id"]}">Verify {plural(waiting, "waiting figure")}</a></p>'
        figs = (f'<section><h2>Key figures</h2>{figures_table(figures)}'
                f'<p class="hint">A figure counts in the Ministry statistics only after RSIM has verified it.</p>{link}</section>')
    files = ""
    if attachments:
        items = ""
        for a in attachments:
            role = "Main file" if a["role"] == "main" else "Supporting file"
            dup = duplicates.get(a["id"])
            dup_html = ""
            if dup:
                dup_html = (f'<br><span class="meta warn">Same content as “{esc(dup["original_name"])}” in '
                            f'<a href="/reports/{dup["report_id"]}">{esc(dup["report_title"])}</a></span>')
            items += (f'<li><a href="/files/{a["id"]}">{esc(a["original_name"])}</a> '
                      f'<span class="meta">{role} · {fmt_size(a["size"])} · {esc(ANALYSIS_LABELS[a["analysis_status"]])}</span>{dup_html}</li>')
        files = f'<section><h2>Files</h2><ul class="plain-list">{items}</ul></section>'
    sections = "".join(
        f"<section><h2>{title}</h2>{prose(r[key])}</section>"
        for key, title in (("summary", "Summary"), ("activities", "Activities carried out"),
                           ("achievements", "Key achievements"), ("challenges", "Challenges"),
                           ("recommendations", "Recommendations"))
        if is_unit_report or (key == "summary" and r[key])
    )
    crumbs = '<a href="/reports">Reports</a>' if is_unit_report else '<a href="/documents">Documents</a>'
    sub = f'{esc(r["unit_name"])} · {esc(r["label"])}' if is_unit_report else \
        f'{esc(r["kind_label"])}{" · " + esc(r["label"]) if r["period_type"] else ""}'
    when = f'Submitted {fmt_dt(r["submitted_at"])} · ' if is_unit_report else "Added "
    body = f"""<p class="crumbs">{crumbs}</p>
<div class="title-row"><h1>{esc(r["title"])}</h1>{status_badge(r["status"]) if is_unit_report else ""}</div>
<p class="sub">{sub}</p>
<p class="meta">{"Prepared" if is_unit_report else "Added"} by {esc(r["author_name"])} · {when if is_unit_report else ""}{"" if is_unit_report else fmt_dt(r["created_at"]) + " · "}Last updated {fmt_dt(r["updated_at"])}</p>
{actions}
{comment}
{review_html}
<article class="report">{sections}{figs}{files}</article>"""
    return layout(req, r["title"], body, "/reports" if is_unit_report else "/documents")


# ------------------------------------------------------------------ documents

def page_documents(req, rows, f):
    add = '<a class="btn" href="/documents/new">Add a document</a>' if req.user["role"] in ("rsim", "admin") else ""
    form = f"""<form class="filters" method="get" action="/documents">
  {field("Search", "q", f["q"], kind="search")}
  {select("Type", "kind", [("", "All")] + [(k, db.KIND_LABELS[k]) for k in ("research_paper", "other")], f["kind"])}
  <button class="btn secondary" type="submit">Apply filters</button>
</form>"""
    if rows:
        trs = "".join(
            f'<tr><td data-label="Title"><a href="/reports/{r["id"]}">{esc(r["title"])}</a></td>'
            f'<td data-label="Type">{esc(db.KIND_LABELS[r["kind"]])}</td>'
            f'<td data-label="Period">{esc(db.period_label(r["period_type"], r["period_year"], r["period_index"]))}</td>'
            f'<td data-label="Added by">{esc(r["author_name"])}</td><td data-label="Added">{fmt_date(r["created_at"])}</td></tr>'
            for r in rows)
        table = (f'<div class="table-wrap"><table class="stack"><thead><tr><th>Title</th><th>Type</th><th>Period</th>'
                 f'<th>Added by</th><th>Added</th></tr></thead><tbody>{trs}</tbody></table></div>')
    else:
        table = '<p class="empty">No documents match.</p>'
    body = f'<div class="title-row"><h1>Documents</h1>{add}</div>{form}<p class="count">{plural(len(rows), "document")}</p>{table}'
    return layout(req, "Documents", body, "/documents")


def page_document_form(req, data, errors):
    e = errors
    ptype_opts = [("", "No period")] + [(t, t) for t in db.PERIOD_TYPES]
    files_err = f'<span class="err">{esc(e["files"])}</span>' if e.get("files") else ""
    period_err = f'<span class="err">{esc(e["period"])}</span>' if e.get("period") else ""
    body = f"""<p class="crumbs"><a href="/documents">Documents</a></p>
<h1>Add a document</h1>
<p class="sub">Research papers and other documents are not tied to a directorate. A period is optional.</p>
<form method="post" action="/documents/new" enctype="multipart/form-data" class="report-form">
  {csrf_field(req)}
  {select("Type", "kind", [(k, db.KIND_LABELS[k]) for k in ("research_paper", "other")], data["kind"])}
  {field("Title", "title", data["title"], e.get("title", ""), required=True)}
  {textarea("Short description (optional)", "summary", data["summary"], e.get("summary", ""), 4)}
  <fieldset class="field"><legend>Period (optional)</legend>
    <div class="metric-row">
      {select("Period type", "period_type", ptype_opts, data["period_type"])}
      {field("Year", "period_year", data["period_year"], kind="number")}
      {field("Period number", "period_index", data["period_index"], kind="number", hint="Month 1 to 12, quarter 1 to 4, or 1 for a full year")}
    </div>{period_err}
  </fieldset>
  <fieldset class="field"><legend>Files (required)</legend>
    <span class="hint">You can pick several files at once. Up to 25 files and 200 MB each.</span>
    <input id="files" name="files" type="file" multiple accept=".pdf,.doc,.docx,.xls,.xlsx,.csv,.ppt,.pptx,.txt,.png,.jpg,.jpeg,.zip">
    {files_err}
  </fieldset>
  <div class="actions sticky"><button class="btn" type="submit">Add document</button></div>
</form>"""
    return layout(req, "Add a document", body, "/documents")


# --------------------------------------------------------------- verification

def named_field(label, fid, name, value, kind="text"):
    """A field whose id is unique on a page with many forms, but whose submitted name is plain."""
    return field(label, f"{name}-{fid}", value, kind=kind).replace(f'name="{name}-{fid}"', f'name="{name}"')


def named_select(label, fid, name, options, selected):
    return select(label, f"{name}-{fid}", options, selected).replace(f'name="{name}-{fid}"', f'name="{name}"')


def page_verify(req, rows, indicators, total_waiting, f):
    if not rows:
        content = '<p class="empty">No figures are waiting. New ones appear here when a unit submits a report.</p>'
    else:
        nxt = "/verify" + (f"?report={f['report']}" if f["report"] else "")
        groups, order = {}, []
        for r in rows:
            if r["report_id"] not in groups:
                groups[r["report_id"]] = []
                order.append(r["report_id"])
            groups[r["report_id"]].append(r)
        content = ""
        for rid in order:
            first = groups[rid][0]
            head = (f'<h2><a href="/reports/{rid}">{esc(first["report_title"])}</a> '
                    f'<span class="meta">{esc(first["unit_short"] or db.KIND_LABELS[first["report_kind"]])} · '
                    f'{esc(db.period_label(first["rep_ptype"], first["rep_pyear"], first["rep_pindex"]))} · '
                    f'{esc(db.STATUS_LABELS[first["report_status"]])}</span></h2>')
            cards = ""
            for r in groups[rid]:
                opts = [("", "Choose an indicator")] + [(i["id"], f'{i["name"]} ({i["unit_label"]})' if i["unit_label"] else i["name"]) for i in indicators]
                where = FIGURE_SOURCE_LABELS[r["source"]]
                if r["page"]:
                    where += f', page {r["page"]}'
                if r["file_name"]:
                    where += f' of {esc(r["file_name"])}'
                conf = f' · confidence {int(round(r["confidence"] * 100))}%' if r["confidence"] is not None else ""
                locator = f'<p class="quote">{esc(r["locator"])}</p>' if r["locator"] else ""
                ptype = r["period_type"] or r["rep_ptype"] or ""
                pyear = r["period_year"] or r["rep_pyear"] or ""
                pindex = r["period_index"] or r["rep_pindex"] or ""
                cards += f"""<form method="post" action="/figures/{r["id"]}/decide" class="figure-card">
  {csrf_field(req)}<input type="hidden" name="next" value="{esc(nxt)}">
  <p><b>{esc(r["label"])}</b> <span class="meta">{where}{conf}</span></p>{locator}
  <div class="figure-fields">
    {named_field("Value", r["id"], "value", fmt_num(r["value"]))}
    {named_field("Unit", r["id"], "unit_label", r["unit_label"])}
    {named_select("Indicator", r["id"], "indicator", opts, r["indicator_id"] or "")}
    {named_field("Or a new indicator", r["id"], "indicator_new", "")}
    {named_select("Period type", r["id"], "period_type", [(t, t) for t in db.PERIOD_TYPES], ptype)}
    {named_field("Year", r["id"], "period_year", pyear, "number")}
    {named_field("Period", r["id"], "period_index", pindex, "number")}
    {named_field("Reason, if rejecting", r["id"], "reject_reason", "")}
  </div>
  <div class="actions"><button class="btn" type="submit" name="decision" value="verify">Verify</button>
  <button class="btn danger" type="submit" name="decision" value="reject">Reject</button></div>
</form>"""
            content += f"<section>{head}{cards}</section>"
    body = f"""<h1>Verify figures</h1>
<p class="sub">{plural(total_waiting, "figure")} waiting. Nothing here counts in the statistics until you verify it. Change the value to correct a number; the original is kept.</p>
{content}"""
    return layout(req, "Verify figures", body, "/verify")


# ----------------------------------------------------------------- indicators

def page_indicators(req, rows):
    trs = ""
    for i in rows:
        trs += (f'<tr><td data-label="Indicator"><a href="/admin/indicators/{i["id"]}">{esc(i["name"])}</a>'
                f'{"<br><span class=meta>Also: " + esc(i["aliases"]) + "</span>" if i["aliases"] else ""}</td>'
                f'<td data-label="Unit">{esc(i["unit_label"]) or "—"}</td>'
                f'<td data-label="Units combine by">{esc(db.AGGREGATIONS[i["aggregation"]])}</td>'
                f'<td data-label="Group">{esc(i["category"]) or "—"}</td>'
                f'<td class="num" data-label="Official figures">{i["official_count"]}</td>'
                f'<td data-label="Status">{"Active" if i["active"] else "Hidden"}</td></tr>')
    table = (f'<div class="table-wrap"><table class="stack"><thead><tr><th>Indicator</th><th>Unit</th><th>Units combine by</th>'
             f'<th>Group</th><th class="num">Official figures</th><th>Status</th></tr></thead><tbody>{trs}</tbody></table></div>')
    body = (f'<div class="title-row"><h1>Indicators</h1><a class="btn" href="/admin/indicators/new">Add an indicator</a></div>'
            '<p class="sub">The official list of numbers the Ministry tracks. Each has one name, one unit and one rule for combining units. '
            'Check the rule on any indicator that was created automatically.</p>' + table)
    return layout(req, "Indicators", body, "/admin/indicators")


def page_indicator_form(req, data, errors, editing):
    e = errors
    action = f'/admin/indicators/{data["id"]}' if editing else "/admin/indicators/new"
    active = ""
    if editing:
        active = select("Status", "active", [(1, "Active"), (0, "Hidden")], data["active"])
    body = f"""<p class="crumbs"><a href="/admin/indicators">Indicators</a></p>
<h1>{"Edit indicator" if editing else "Add an indicator"}</h1>
<form method="post" action="{action}" class="report-form">
  {csrf_field(req)}
  {field("Name", "name", data["name"], e.get("name", ""), required=True)}
  {field("Unit", "unit_label", data["unit_label"], hint="For example cases, sites, million or % of population")}
  {select("Units combine by", "aggregation", list(db.AGGREGATIONS.items()), data["aggregation"], e.get("aggregation", ""),
          hint="Add up counts of work done. Average rates and percentages. Use the latest value for national totals reported by one source.")}
  {field("Group", "category", data["category"], hint="Used to group indicators on the statistics page")}
  {textarea("Description", "description", data["description"], "", 3)}
  {textarea("Other names", "aliases", data["aliases"], e.get("aliases", ""), 4, "One per line. Figures typed or found under these names are matched to this indicator.")}
  {field("Order", "sort_order", data["sort_order"], e.get("sort_order", ""), kind="number")}
  {active}
  <div class="actions"><button class="btn" type="submit">Save indicator</button></div>
</form>"""
    return layout(req, "Indicator", body, "/admin/indicators")


# ----------------------------------------------------------------- statistics

def bar_chart(by_year, years, slots, ptype, unit_label):
    """Grouped bars: one group per period within the year, one bar per year. Drawn as SVG with no inline styles."""
    W, H, left, top, bottom = 640, 300, 56, 16, 40
    values = [p["result"] for y in years for p in by_year[y].values()]
    peak = max(values + [0]) or 1
    magnitude = 10 ** math.floor(math.log10(peak))
    top_tick = math.ceil(peak / magnitude * 2) / 2 * magnitude if peak > magnitude else magnitude
    plot_h, plot_w = H - top - bottom, W - left - 8
    group_w = plot_w / slots
    bar_w = min(36, group_w * 0.8 / max(1, len(years)))
    out = [f'<svg class="chart" viewBox="0 0 {W} {H}" role="img" aria-label="{esc(unit_label or "Value")} by {esc(ptype.lower())} period, one bar per year">']
    for k in range(5):
        v = top_tick * k / 4
        y = top + plot_h - plot_h * k / 4
        out.append(f'<line class="grid" x1="{left}" x2="{W - 8}" y1="{y:.1f}" y2="{y:.1f}"/>'
                   f'<text class="tick" x="{left - 6}" y="{y + 4:.1f}" text-anchor="end">{fmt_num(round(v, 2))}</text>')
    for s in range(slots):
        gx = left + group_w * s
        label = {"Quarterly": f"Q{s + 1}", "Monthly": calendar.month_abbr[s + 1], "Annual": "Full year"}[ptype]
        out.append(f'<text class="tick" x="{gx + group_w / 2:.1f}" y="{H - 14}" text-anchor="middle">{label}</text>')
        used = [y for y in years if (s + 1) in by_year[y]]
        start = gx + (group_w - bar_w * len(years)) / 2
        for n, year in enumerate(years):
            point = by_year[year].get(s + 1)
            if not point:
                continue
            h = plot_h * point["result"] / top_tick
            x = start + bar_w * n
            out.append(f'<rect class="bar y{n % 6}" x="{x + 1:.1f}" y="{top + plot_h - h:.1f}" width="{bar_w - 2:.1f}" height="{max(h, 1):.1f}">'
                       f'<title>{year} {label}: {fmt_num(point["result"])}</title></rect>')
    out.append("</svg>")
    legend = "".join(f'<li><span class="swatch y{n % 6}"></span>{year}</li>' for n, year in enumerate(years))
    return "".join(out) + f'<ul class="legend">{legend}</ul>'


def page_statistics(req, ctx):
    ptype, chosen = ctx["type"], ctx["chosen"]
    opts = [(i["id"], i["name"]) for i in ctx["available"]]
    picker = f"""<form class="picker" method="get" action="/statistics">
  {select("Period type", "type", [(t, t) for t in db.PERIOD_TYPES], ptype)}
  {select("Indicator", "indicator", opts or [("", "No official data yet")], chosen["id"] if chosen else "")}
  <button class="btn secondary" type="submit">Show</button>
</form>"""
    waiting = ""
    if ctx["waiting"]:
        waiting = f'<p class="flash f-info">{plural(ctx["waiting"], "figure")} still waiting for verification are not included.</p>'
    if not chosen:
        content = '<p class="empty">No verified figures yet. Charts appear here once RSIM has verified figures in approved reports.</p>'
    else:
        unit = chosen["unit_label"]
        rule = db.AGGREGATIONS[chosen["aggregation"]]
        years, by_year = ctx["years"], ctx["by_year"]
        head = "".join(f"<th class=\"num\">{y}</th>" for y in years)
        body_rows = ""
        for s in range(1, ctx["slots"] + 1):
            label = {"Quarterly": f"Q{s}", "Monthly": calendar.month_name[s], "Annual": "Full year"}[ptype]
            cells = "".join(
                f'<td class="num" data-label="{y}">{fmt_num(by_year[y][s]["result"]) if s in by_year[y] else "—"}</td>' for y in years)
            body_rows += f'<tr><td data-label="Period">{label}</td>{cells}</tr>'
        content = f"""<section><h2>{esc(chosen["name"])}{f' <span class="meta">{esc(unit)}</span>' if unit else ''}</h2>
<p class="hint">Units are combined by: {esc(rule.lower())}. Only verified figures from approved reports are used.</p>
{bar_chart(by_year, years, ctx["slots"], ptype, unit)}
<div class="table-wrap"><table class="stack"><thead><tr><th>Period</th>{head}</tr></thead><tbody>{body_rows}</tbody></table></div></section>"""
    body = f'<h1>Statistics</h1><p class="sub">Compare an indicator across years.</p>{picker}{waiting}{content}'
    return layout(req, "Statistics", body, "/statistics")


def page_review(req, rows):
    if rows:
        trs = "".join(
            f'<tr><td data-label="Unit"><b>{esc(r["unit_short"])}</b><br><span class="meta">{esc(r["unit_name"])}</span></td>'
            f'<td data-label="Period">{esc(db.period_label(r["period_type"], r["period_year"], r["period_index"]))}</td>'
            f'<td data-label="Title"><a href="/reports/{r["id"]}">{esc(r["title"])}</a></td>'
            f'<td data-label="From">{esc(r["author_name"])}</td><td data-label="Submitted">{fmt_dt(r["submitted_at"])}</td></tr>'
            for r in rows
        )
        table = (f'<div class="table-wrap"><table class="stack"><thead><tr><th>Unit</th><th>Period</th><th>Title</th>'
                 f'<th>From</th><th>Submitted</th></tr></thead><tbody>{trs}</tbody></table></div>')
    else:
        table = '<p class="empty">Nothing is waiting for review. New submissions will appear here.</p>'
    body = f"<h1>Review queue</h1><p class=\"count\">{plural(len(rows), 'report')} waiting, oldest first.</p>{table}"
    return layout(req, "Review queue", body, "/review")


# ------------------------------------------------------------------ composite

def page_composite(req, ctx):
    c = ctx["counts"]
    total = sum(c.values())
    label = ctx["label"]
    picker = period_picker("/composite", ctx["type"], ctx["year"], ctx["index"], ctx["years"], "Show period")
    notes = ""
    pending = total - c["approved"]
    if c["approved"] == 0:
        notes = f'<p class="flash f-info">No reports have been approved for {esc(label)} yet.</p>'
    elif pending:
        notes = (f'<p class="flash f-info">This composite uses the {plural(c["approved"], "approved report")}. '
                 f'{plural(pending, "unit")} not yet approved {"is" if pending == 1 else "are"} left out until RSIM approves.</p>')

    ind_rows = ""
    for g in ctx["indicators"]:
        parts = ", ".join(f"{esc(n)} {fmt_num(v)}" for n, v in g["parts"])
        rng = "—" if g["count"] == 1 else f'{fmt_num(g["low"])} to {fmt_num(g["high"])}'
        ind_rows += (
            f'<tr><td data-label="Indicator"><b>{esc(g["name"])}</b><details><summary>By unit</summary><p class="meta">{parts}</p></details></td>'
            f'<td data-label="Unit">{esc(g["unit_label"]) or "—"}</td>'
            f'<td class="num" data-label="Total">{fmt_num(g["total"])}</td>'
            f'<td class="num" data-label="Average">{fmt_num(g["average"])}</td>'
            f'<td class="num" data-label="Range">{rng}</td>'
            f'<td class="num" data-label="Units">{g["count"]}</td></tr>'
        )
    if ind_rows:
        indicators = (
            '<div class="table-wrap"><table class="stack"><thead><tr><th>Indicator</th><th>Unit</th><th class="num">Total</th>'
            '<th class="num">Average</th><th class="num">Range</th><th class="num">Units reporting</th></tr></thead>'
            f'<tbody>{ind_rows}</tbody></table></div>'
            '<p class="hint">Totals suit counts, such as cases or sites. For rates or percentages, read the average and range instead.</p>'
        )
    else:
        indicators = '<p class="empty">No key figures in the approved reports for this period.</p>'

    def theme(key, title):
        items = ""
        for r in ctx["approved"]:
            if r[key]:
                items += (f'<article class="unit-block"><h3><a href="/reports/{r["id"]}">{esc(r["unit_short"])}</a>'
                          f' <span class="meta">{esc(r["unit_name"])}</span></h3>{prose(r[key])}</article>')
        return f'<section class="theme"><h2>{title}</h2>{items or "<p class=\"empty\">Nothing reported.</p>"}</section>'

    narrative = "".join(theme(k, t) for k, t in (
        ("summary", "Summaries"), ("achievements", "Achievements"),
        ("challenges", "Challenges"), ("recommendations", "Recommendations")))
    body = f"""<div class="title-row"><h1>Composite report: {esc(label)}</h1>
<button class="btn secondary" type="button" data-print>Print or save as PDF</button></div>
<div class="no-print">{picker}</div>
<section>
  <h2>{c["approved"]} of {total} directorates and agencies approved</h2>
  {tiles(ctx["rows"])}
  {legend(c)}
  {notes}
</section>
<section><h2>Key figures</h2>{indicators}</section>
{narrative}"""
    return layout(req, f"Composite {label}", body, "/composite")


# ---------------------------------------------------------------------- admin

def page_admin_users(req, users):
    trs = ""
    for u in users:
        state = "" if u["active"] else ' <span class="badge s-draft">Inactive</span>'
        trs += (
            f'<tr><td data-label="Name"><a href="/admin/users/{u["id"]}">{esc(u["full_name"])}</a>{state}<br><span class="meta">{esc(u["username"])}</span></td>'
            f'<td data-label="Role">{esc(db.ROLES[u["role"]])}</td><td data-label="Unit">{esc(u["unit_short"] or "—")}</td>'
            f'<td data-label="Actions"><form method="post" action="/admin/users/{u["id"]}/reset" class="inline">{csrf_field(req)}'
            f'<button class="linklike" type="submit" data-confirm="Reset the password for {esc(u["username"])}? They will be signed out.">Reset password</button></form></td></tr>'
        )
    body = f"""<div class="title-row"><h1>Users</h1><a class="btn" href="/admin/users/new">Add a user</a></div>
<div class="table-wrap"><table class="stack"><thead><tr><th>Name</th><th>Role</th><th>Unit</th><th>Actions</th></tr></thead><tbody>{trs}</tbody></table></div>"""
    return layout(req, "Users", body, "/admin/users")


def page_user_form(req, data, units, errors, editing):
    role_opts = [(k, v) for k, v in db.ROLES.items()]
    unit_opts = [("", "Choose…")] + [(u["id"], f'{u["short_name"]}: {u["name"]}') for u in units]
    username_field = (
        f'<p><b>Username</b><br>{esc(data["username"])}</p>' if editing
        else field("Username", "username", data["username"], errors.get("username", ""), required=True,
                   hint="Letters, numbers, dots, dashes or underscores.")
    )
    active = ""
    if editing:
        active = (f'<div class="field"><label class="check"><input type="checkbox" name="active" value="1"'
                  f'{" checked" if data["active"] else ""}> This account can sign in</label></div>')
    action = f'/admin/users/{data["id"]}' if editing else "/admin/users/new"
    note = "" if editing else '<p class="hint">A temporary password is created for you to share. The person must change it at first sign-in.</p>'
    body = f"""<p class="crumbs"><a href="/admin/users">Users</a></p>
<h1>{"Edit user" if editing else "Add a user"}</h1>
<form method="post" action="{action}" class="card form">
  {csrf_field(req)}
  {username_field}
  {field("Full name", "full_name", data["full_name"], errors.get("full_name", ""), required=True)}
  {select("Role", "role", role_opts, data["role"], errors.get("role", ""))}
  {select("Directorate or agency", "unit_id", unit_opts, data["unit_id"], errors.get("unit_id", ""), hint="Required for officers. Other roles do not need one.")}
  {active}
  {note}
  <button class="btn" type="submit">{"Save changes" if editing else "Create account"}</button>
</form>"""
    return layout(req, "User", body, "/admin/users")


def page_admin_units(req, units):
    trs = ""
    for u in units:
        state = "" if u["active"] else ' <span class="badge s-draft">Inactive</span>'
        trs += (
            f'<tr><td data-label="Name"><a href="/admin/units/{u["id"]}">{esc(u["name"])}</a>{state}</td>'
            f'<td data-label="Short name">{esc(u["short_name"])}</td><td data-label="Type">{esc(u["kind"])}</td>'
            f'<td class="num" data-label="Reports">{u["report_count"]}</td></tr>'
        )
    body = f"""<div class="title-row"><h1>Directorates and agencies</h1><a class="btn" href="/admin/units/new">Add one</a></div>
<p>Only active ones are expected to report. Making one inactive keeps its past reports.</p>
<div class="table-wrap"><table class="stack"><thead><tr><th>Name</th><th>Short name</th><th>Type</th><th class="num">Reports</th></tr></thead><tbody>{trs}</tbody></table></div>"""
    return layout(req, "Directorates and agencies", body, "/admin/units")


def page_unit_form(req, data, errors, editing):
    active = ""
    if editing:
        active = (f'<div class="field"><label class="check"><input type="checkbox" name="active" value="1"'
                  f'{" checked" if data["active"] else ""}> Expected to report</label></div>')
    action = f'/admin/units/{data["id"]}' if editing else "/admin/units/new"
    body = f"""<p class="crumbs"><a href="/admin/units">Directorates and agencies</a></p>
<h1>{"Edit" if editing else "Add a directorate or agency"}</h1>
<form method="post" action="{action}" class="card form">
  {csrf_field(req)}
  {field("Full name", "name", data["name"], errors.get("name", ""), required=True)}
  {field("Short name", "short_name", data["short_name"], errors.get("short_name", ""), required=True, hint="Shown on tiles and tables, such as NCA.")}
  {select("Type", "kind", [(k, k) for k in db.UNIT_KINDS], data["kind"], errors.get("kind", ""))}
  {active}
  <button class="btn" type="submit">{"Save changes" if editing else "Add"}</button>
</form>"""
    return layout(req, "Directorate or agency", body, "/admin/units")


def page_audit(req, rows):
    trs = "".join(
        f'<tr><td data-label="When">{fmt_dt(a["at"])}</td><td data-label="Who">{esc(a["username"] or "—")}</td>'
        f'<td data-label="Action">{esc(a["action"].replace("_", " "))}</td><td data-label="Detail">{esc(a["detail"])}</td></tr>'
        for a in rows
    )
    body = (f'<h1>Activity log</h1><p class="count">The latest {len(rows)} events. Times are UTC.</p>'
            f'<div class="table-wrap"><table class="stack"><thead><tr><th>When</th><th>Who</th><th>Action</th><th>Detail</th></tr></thead><tbody>{trs}</tbody></table></div>')
    return layout(req, "Activity log", body, "/admin/audit")