"""HTML for every page. Plain functions that return strings; all dynamic text goes through esc()."""
import calendar
import datetime as dt
import html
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

NAV = {
    "officer": [("/dashboard", "Dashboard"), ("/reports", "My reports"), ("/reports/new", "New report")],
    "rsim": [("/dashboard", "Dashboard"), ("/review", "Review queue"), ("/reports", "All reports"), ("/composite", "Composite")],
    "executive": [("/dashboard", "Dashboard"), ("/reports", "Approved reports"), ("/composite", "Composite")],
    "admin": [("/dashboard", "Dashboard"), ("/reports", "Reports"), ("/composite", "Composite"),
              ("/admin/users", "Users"), ("/admin/units", "Directorates and agencies"), ("/admin/audit", "Activity log")],
}

SPECTRUM = "".join(f'<span class="b{i}"></span>' for i in range(1, 8))


def layout(req, title, body, active=""):
    user = req.user
    flash = req.take_flash() if user else None
    flash_html = ""
    if flash:
        kind, text = flash
        role = "alert" if kind == "error" else "status"
        flash_html = f'<div class="flash f-{esc(kind)}" role="{role}">{esc(text)}</div>'
    if user:
        links = "".join(
            f'<a href="{href}"{" aria-current=\"page\"" if href == active else ""}>{esc(label)}</a>'
            for href, label in NAV[user["role"]]
        )
        who = (
            f'<div class="who"><span class="who-name">{esc(user["full_name"])}</span>'
            f'<span class="who-role">{esc(user["unit_short"] or db.ROLES[user["role"]])}</span></div>'
            f'<a class="plain" href="/password">Password</a>'
            f'<form method="post" action="/logout">{csrf_field(req)}<button class="linklike" type="submit">Sign out</button></form>'
        )
        nav = f'<nav class="main-nav" aria-label="Main">{links}</nav><div class="account">{who}</div>'
    else:
        nav = '<div class="account"><a class="btn small" href="/login">Sign in</a></div>'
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
<header class="site-header">
  <a class="brand" href="/"><span class="brand-name">{esc(SITE_NAME)}</span><span class="brand-sub">Reporting portal</span></a>
  {nav}
</header>
<main id="main">
{flash_html}
{body}
</main>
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

def page_home(req, units):
    groups = {}
    for u in units:
        groups.setdefault(u["kind"], []).append(u)
    lists = ""
    for kind, plural_name in (("Directorate", "Directorates"), ("Unit", "Units"), ("Agency", "Agencies")):
        if kind in groups:
            items = "".join(f'<li><b>{esc(u["short_name"])}</b> {esc(u["name"])}</li>' for u in groups[kind])
            lists += f'<div><h2>{plural_name}</h2><ul class="directory">{items}</ul></div>'
    body = f"""<section class="hero">
  <h1>Every directorate and agency reports here. RSIM brings it together.</h1>
  <p class="lede">Submit your report for the period, follow its review, and read the Ministry's combined picture when it is approved.</p>
  <p><a class="btn" href="/login">Sign in</a></p>
</section>
<section class="directory-wrap" aria-label="Who reports">
  {lists}
</section>"""
    return layout(req, "Home", body)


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
                   f'<p><a class="btn" href="/review">Open review queue</a></p></section>')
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
            f'Remove <a href="/files/{a["id"]}">{esc(a["original_name"])}</a> ({a["size"] // 1024 or 1} KB)</label></li>'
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
  {textarea("Summary", "summary", data["summary"], e.get("summary", ""), 4, "Two or three sentences on the period. RSIM reads this first.")}
  {textarea("Activities carried out", "activities", data["activities"], e.get("activities", ""), 7, "What the unit worked on.")}
  {textarea("Key achievements", "achievements", data["achievements"], e.get("achievements", ""), 6, "What was delivered. These appear in the Ministry's composite report.")}
  {textarea("Challenges", "challenges", data["challenges"], e.get("challenges", ""), 5, "What slowed the work or still needs solving.")}
  {textarea("Recommendations", "recommendations", data["recommendations"], e.get("recommendations", ""), 5, "What the Ministry should decide, fund or fix.")}
  <fieldset class="field">
    <legend>Key figures</legend>
    <span class="hint">Numbers RSIM can combine across units, such as complaints resolved or sites inspected. Use the same indicator name and unit as other units so the totals line up.</span>
    <div id="metrics">{rows}</div>
    <template id="metric-template">{metric_row()}</template>
    <button class="btn secondary small" type="button" id="add-metric">Add another figure</button>
    {metrics_err}
  </fieldset>
  <fieldset class="field">
    <legend>Supporting files</legend>
    <span class="hint">PDF, Word, Excel, PowerPoint, CSV, text, image or ZIP. Up to 10 files, 15 MB each.</span>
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


def page_report_view(req, r, attachments, editable, can_review):
    user = req.user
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
    if can_review:
        approve = ""
        if r["status"] == "submitted":
            approve = '<button class="btn" type="submit" name="decision" value="approve">Approve</button>'
        review_html = f"""<section class="panel review">
  <h2>RSIM review</h2>
  <form method="post" action="/reports/{r["id"]}/review">
    {csrf_field(req)}
    {textarea("Comment", "comment", "", "", 3, "Required when you return a report. Optional when you approve.")}
    <div class="actions">{approve}
    <button class="btn secondary" type="submit" name="decision" value="return">Return for changes</button></div>
  </form>
</section>"""
    comment = ""
    if r["review_comment"] and r["status"] in ("returned", "approved"):
        who = f' by {esc(r["reviewer_name"])}' if r.get("reviewer_name") else ""
        comment = (f'<section class="panel{" attention" if r["status"] == "returned" else ""}"><h2>RSIM comment</h2>'
                   f'<p class="quote">{esc(r["review_comment"])}</p><p class="meta">{fmt_dt(r["reviewed_at"])}{who}</p></section>')
    metrics = ""
    if r["metrics"]:
        trs = "".join(
            f'<tr><td>{esc(m["name"])}</td><td class="num">{esc(m["value"])}</td><td>{esc(m["unit_label"])}</td></tr>' for m in r["metrics"]
        )
        metrics = (f'<section><h2>Key figures</h2><div class="table-wrap"><table><thead><tr><th>Indicator</th>'
                   f'<th class="num">Value</th><th>Unit</th></tr></thead><tbody>{trs}</tbody></table></div></section>')
    files = ""
    if attachments:
        items = "".join(f'<li><a href="/files/{a["id"]}">{esc(a["original_name"])}</a> <span class="meta">{a["size"] // 1024 or 1} KB</span></li>' for a in attachments)
        files = f'<section><h2>Supporting files</h2><ul class="plain-list">{items}</ul></section>'
    sections = "".join(
        f"<section><h2>{title}</h2>{prose(r[key])}</section>"
        for key, title in (("summary", "Summary"), ("activities", "Activities carried out"),
                           ("achievements", "Key achievements"), ("challenges", "Challenges"),
                           ("recommendations", "Recommendations"))
    )
    body = f"""<p class="crumbs"><a href="/reports">Reports</a></p>
<div class="title-row"><h1>{esc(r["title"])}</h1>{status_badge(r["status"])}</div>
<p class="sub">{esc(r["unit_name"])} · {esc(r["label"])}</p>
<p class="meta">Prepared by {esc(r["author_name"])} · Submitted {fmt_dt(r["submitted_at"])} · Last updated {fmt_dt(r["updated_at"])}</p>
{actions}
{comment}
{review_html}
<article class="report">{sections}{metrics}{files}</article>"""
    return layout(req, r["title"], body, "/reports")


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
  {field("Display order", "sort_order", data["sort_order"], errors.get("sort_order", ""), kind="number", hint="Lower numbers appear first within their type.")}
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
