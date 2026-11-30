# Ministry reporting portal

A website where every directorate and agency submits its periodic report, RSIM reviews it, and the approved reports are combined into one composite view for the Ministry.

It needs only **Python 3.12 or newer**. There is nothing to install: no packages, no separate database server.

## Run it

```
python3 app.py
```

Open http://127.0.0.1:8000.

On the first run the portal creates an `admin` account and prints a one-time password in the terminal. Sign in, change the password when asked, then:

1. **Directorates and agencies**: check the starting list and edit it to match the Ministry. The names provided are examples.
2. **Users**: create an account for each officer (linked to their directorate or agency), the RSIM staff, and the executives. Each person gets a temporary password and must change it at first sign-in.

To try it with sample data first, run `python3 app.py --demo`. This adds demo accounts (password `Demo-pass-2026`): `rsim.demo`, `exec.demo`, `nca.demo`, `nita.demo`, `dpc.demo`, `ppme.demo`. **Never use `--demo` on a live system.**

## How it works

| Role | Can do |
| --- | --- |
| Directorate / agency officer | Write, save, edit and submit their own unit's reports. Read their unit's reports and RSIM's comments. |
| RSIM staff | See every report, review submissions (approve, or return with a comment), and open the composite. |
| Executive | Read approved reports and the composite. Read-only. |
| System administrator | Manage users, directorates and agencies, and read the activity log. |

A report moves through: **Draft → Awaiting review → Approved**, or **Returned** (the unit edits and resubmits). Approved reports are locked. RSIM can return an approved report if an error is found. There is one report per unit per period (monthly, quarterly or annual).

Each report has a summary, activities, achievements, challenges, recommendations, key figures (name, number, unit) and up to 10 attached files.

**Composite** (`/composite`): choose a period and see which units are approved, awaiting review, returned or not started, plus:

- key figures combined across approved reports (total, average, range, and a by-unit breakdown). Figures are matched on identical name and unit, so ask units to use the same indicator wording.
- every unit's achievements, challenges and recommendations grouped by theme.
- Only **approved** reports count. A Print button saves the page as PDF.

## Putting it on a server

- Run `python3 app.py --host 0.0.0.0 --port 8000 --secure-cookies` behind a web server that provides **HTTPS** (nginx, Caddy or IIS). Use `--secure-cookies` only when the site is served over HTTPS.
- Everything is stored in the `data/` folder (`reports.db` and `uploads/`). **Back this folder up regularly.** Set a different location with the `MOC_DATA_DIR` environment variable.
- Change the site name with `MOC_NAME`, for example `MOC_NAME="Ministry of Communication" python3 app.py`.
- For heavier use, run it as a service (systemd or a Windows service) so it restarts on its own.

## Security built in

Passwords hashed with PBKDF2; sign-in throttling; sessions in HttpOnly cookies that expire after 8 hours; CSRF tokens and same-origin checks on every form; strict Content-Security-Policy; all text escaped on output; uploads restricted by type and size and always downloaded (never opened in the browser); every page and file checked against the person's role and unit; an activity log of sign-ins, submissions, reviews and account changes.

Not included yet, and worth adding before wide rollout: email notifications, password reset by email, two-factor sign-in, and a Word/PDF export of the composite.

## Tests

```
python3 tests/smoke_test.py
```

Starts the server on a temporary database and walks each role through the full flow.

## Files

- `app.py`: server, routes and permissions
- `db.py`: database, passwords, period helpers and the composite queries
- `views.py`: page HTML
- `static/`: stylesheet, small script, icon


Username            Role
  admin.demo          System administrator
  rsim.demo           RSIM staff
  exec.demo           Executive (Minister / Chief Director)
  rsim.unit.demo      Officer, RSIM
  ga.demo             Officer, GA
  hrmd.demo           Officer, HRMD
  ppbme.demo          Officer, PPBME
  ppme.demo           Officer, PPBME
  dt.demo             Officer, DT
  fin.demo            Officer, FIN
  inn.demo            Officer, INN
  gdcl.demo           Officer, GDCL
  gikace.demo         Officer, GIKACE
  csa.demo            Officer, CSA
  gdns.demo           Officer, GDNS
  gpcl.demo           Officer, GPCL
  gifec.demo          Officer, GIFEC
  gmet.demo           Officer, GMet
  dpa.demo            Officer, DPA
  dpc.demo            Officer, DPA
  nca.demo            Officer, NCA
  nita.demo           Officer, NITA
  pcsrc.demo          Officer, PCSRC