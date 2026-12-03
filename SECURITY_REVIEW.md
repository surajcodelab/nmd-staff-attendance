# Security review — STAFF Attendance website

Scope: all 19 files of the original zip (7 HTML pages, 3 CSS files, 8 JS files, 2 READMEs).
Method: read every file, then tested the key claims in a real browser against the original code.

## Bottom line

The original login looked careful (PBKDF2, constant-time compare, generic errors, rate limiting) but **none of it was a security boundary**, because every check ran in the visitor's own browser. One line pasted into the browser console opened the admin dashboard with no password (verified — see finding 1). More JavaScript validation in a browser-only app cannot fix that.

The rebuilt app keeps the same no-server setup (your choice) and removes the avoidable weaknesses, but it **cannot make a browser-only app safe against someone with developer-tools access to that browser**. It is suitable for a shared office PC or a demo, not for protecting real staff data on the open internet.

## Findings in the original

| # | Severity | Finding | Where | Status in the new app |
|---|---|---|---|---|
| 1 | **Critical** | **Session forgery.** The session is an unsigned `{userId, expiresAt}` blob in `sessionStorage` and the app trusts it. `sessionStorage.setItem('nmd_demo_session', JSON.stringify({userId:'NMD-HR-001', expiresAt:9e15}))` then opening `admin.html` signs you in as the admin. Verified: it opened the admin dashboard as "Arjun Kumar". | `js/auth.js` `getCurrentUser`, `startSession` | **Fixed for casual attackers.** Sessions are random 256-bit tokens checked against a session table; the same forgery is rejected (tested). A person with dev-tools access can still write to storage directly — see "Remaining limits". |
| 2 | **High** | **Credentials published.** Salts and password hashes for the admin and employees are in the JavaScript that every visitor downloads, and the plaintext demo passwords (`DemoAdmin!2026`, …) are in the README. | `js/auth.js` lines 8–33, `README.md` | **Fixed.** No accounts or passwords ship with the app. The first administrator is created at first run with a password only its owner knows; hashes live only in that browser. |
| 3 | **High** | **Lockout reset by reloading.** Failed attempts were counted in an in-memory array, so refreshing the page gave 5 fresh attempts. | `js/auth.js` `attempts`, `allowAttempt` | **Fixed.** Counters are persisted, per ID (real or not, so it reveals nothing), with growing lock times (1 → 30 min) plus a device-wide limit. Clearing site data still resets it. |
| 4 | **High** | **Data and "access control" are editable by the user.** Attendance, leave, employee list and the audit log are plain `localStorage` JSON; role checks in `saveAttendance`/`saveLeaves` run in the same browser the user controls. The audit log is therefore not tamper-evident. | `js/main.js` | **Reduced, not removable.** Every read validates the data shape and every write re-checks the signed-in role and rules. Without a server the data is still editable by anyone with dev-tools access. Audit log dropped (it gave a false sense of tamper-resistance). |
| 5 | Medium | **Admin identity hard-coded.** Approvals, finalizations and audit entries were stamped "Arjun Kumar" regardless of who was signed in; sidebar names ("Riya Patel", "Arjun Kumar") were hard-coded in the HTML. | `js/attendance.js`, all HTML pages | **Fixed.** Names and "entered/corrected by" come from the signed-in account. |
| 6 | Medium | **Third-party script without integrity check.** SheetJS loaded from a CDN with no Subresource Integrity, on pages that handle staff data. | `attendance.html`, `employee.html`, `reports.html` | **Removed.** No external scripts or fonts; CSP allows only the app's own files. |
| 7 | Medium | **No real accounts for new staff.** Only 3 hard-coded accounts could sign in; "Add employee" created a directory entry with no login. | `js/auth.js`, `js/admin.js` | **Fixed.** Adding an employee creates a real account with a one-time temporary password and a forced change at first sign-in. |
| 8 | Low | **No password management.** No change-password, no reset, only a length check on the login form. | — | **Added.** Change password, admin reset, policy checks (see below). |
| 9 | Low | **No Content-Security-Policy.** | all pages | **Added** via `<meta>` on every page (no inline scripts or styles). |
| 10 | Low | **Client clock decides "today".** Changing the PC's date lets someone mark or backdate attendance. | `js/main.js`, `js/employee.js` | **Unchanged** (needs a server clock). Admin writes reject future dates. |
| 11 | Info | Good practice already present: consistent HTML escaping, constant-time hash comparison, same error for unknown ID / wrong password / inactive, rejection of formula cells and macro workbooks on import. | various | Kept in spirit; the Excel import/export itself was removed with the simplification. |

## Login validation added

Sign-in form (inline messages, nothing relies on browser pop-ups):

- Employee ID: required; trimmed and upper-cased; 3–32 characters, letters/numbers/hyphens only.
- Password: required; 10–128 characters (upper bound stops oversized input); show/hide toggle; Caps Lock warning.
- Invalid input is rejected before any account lookup and **does not count** as a failed attempt.
- Wrong ID, wrong password, unknown ID and inactive account all give the **same message** and take the same time (a dummy hash is computed for unknown IDs).
- After the 3rd wrong attempt the form says how many attempts remain; after the 5th it locks with a live countdown. The lock is per ID, so one person's mistakes don't block a colleague.
- Double-submit is blocked while a sign-in is being checked.

Account creation / password change:

- 10–128 characters, at least one letter and one number, must not contain the Employee ID or name, must not be a common or repeated-character password; live checklist.
- New password must differ from the current one; the current password is required and wrong guesses count toward the lockout.
- Temporary passwords are 12 random characters (no look-alikes), shown once, never stored in plain text, and must be changed at first sign-in.

Other fields (name, department, note, dates, status, role) are validated both in the form and again in the data layer.

## Remaining limits (inherent to a browser-only app)

1. **Anyone with dev-tools access to the browser can bypass everything** — read or edit all data, or write themselves an admin account. Protect the computer and its browser profile.
2. Data is **per browser**; there is no sync, backup or recovery. Clearing site data erases it; there is no password recovery for the last admin.
3. Lockouts can be reset by clearing site data, and can be used to temporarily lock a colleague out of their own ID (max 30 minutes).
4. Time comes from the device clock.
5. Security headers that can only be set by a web server (real `Content-Security-Policy` header, `X-Content-Type-Options`, `Referrer-Policy`, clickjacking protection via `frame-ancestors`) are not possible from static files. If you host this, serve it over **HTTPS** and add those headers at the host.

## If you need real security

Move the data and the checks to a server. With your Django background the natural step is a small Django app that replaces the browser storage:

- `User` model with Django's built-in PBKDF2 password hashing and `AUTH_PASSWORD_VALIDATORS` (the same rules as above).
- Server-side sessions with `SESSION_COOKIE_SECURE`, `HTTPONLY`, `SAMESITE`, plus CSRF protection (built in).
- `django-axes` (or similar) for lockouts that cannot be reset from the browser.
- An `Attendance` model with a unique `(employee, date)` constraint and the date taken from the server clock.
- Role checks in views (`is_staff` / permissions), so employees physically cannot reach admin actions.

The pages, wording and validation rules in this app can be reused as the Django templates.
