# Employee Attendance App — NMD PVT LTD

A small, simple attendance app: employees sign in and mark **Present / Half Day / Absent** once a day; admins (HR) see everyone's attendance, correct entries and manage staff accounts.

Plain HTML, CSS and JavaScript. No server, no build step, no external libraries or CDNs.

## Run it

1. Open this folder in VS Code and install the **Live Server** extension.
2. Right-click `index.html` → **Open with Live Server**
   (or run `python -m http.server 8000` in this folder and open `http://localhost:8000`).
3. The first time, the app asks you to **create the administrator account**. Do this yourself before sharing the computer.

Sign-in uses the browser's Web Crypto, which needs `localhost` or HTTPS. Double-clicking `index.html` may not work.

## How it works

| Who | What they can do |
|---|---|
| **Employee** | Sign in, mark today's attendance once (with an optional note), see this month's totals and their full history, change their password |
| **Admin / HR** | Everything an employee can, plus: see any day's attendance for all staff, mark or correct anyone's status, add employees, reset passwords, deactivate / reactivate accounts |

- **Adding an employee** creates a real sign-in. The app shows a one-time temporary password; share it privately. The employee must choose their own password at first sign-in.
- **Resetting a password** (admin) works the same way and signs the employee out immediately.
- **Deactivating** an employee blocks sign-in and ends their session. Their past attendance is kept.
- Attendance can be submitted **once per day** by the employee. Corrections are made by an admin and are labelled in the history ("Corrected by …", "Entered by …").

## Login security (what is checked)

- **Input validation** on every field, with inline messages: Employee ID format, password length, name/department characters, note length, dates.
- **Passwords** are never stored. Each one is hashed with PBKDF2-SHA256 (600,000 iterations, random salt per user).
- **Password rules** when a password is created: 10–128 characters, a letter and a number, not containing your ID or name, not a common password.
- **Generic failure message** — it never says whether the ID or the password was wrong, or whether the account exists or is inactive.
- **Lockout**: 5 wrong passwords for an ID locks that ID for 1 minute, doubling each further failure up to 30 minutes. The lock survives a page reload. A device-wide limit also slows down someone trying many different IDs.
- **Sessions**: random 256-bit token, 15-minute idle timeout, 8-hour maximum, ended on sign-out, password change, reset or deactivation.
- Every write re-checks who is signed in and what role they have; employees cannot call admin actions.
- All text is inserted into the page as plain text (no `innerHTML`), and a strict Content-Security-Policy blocks injected scripts.

## Important limits — please read

This app has **no server**. All data (accounts, attendance) lives in the **current browser's `localStorage`**. That means:

- **It works on one browser/computer.** Employees on other devices cannot reach the same data. Use it on a shared office PC, or as a demo.
- **Anyone with access to that browser's developer tools can read or change the data** and could create an admin account for themselves. The checks above stop casual misuse (a colleague guessing a password at a shared PC); they cannot stop a determined person with access to the machine.
- **Clearing the browser's site data deletes everything.** This simple version has no export or backup, so keep that browser profile safe.
- The date and time come from the computer's clock.

For real staff data across multiple devices you need a server-side version (for example Django: its built-in password hashing, sessions and CSRF protection, plus a lockout package). See `SECURITY_REVIEW.md` for the full review and what a server version would change.

## Reset the app

There is no password recovery. If the only admin password is lost, or the app reports unreadable data:

1. In your browser open the site settings for this page (localhost) and **clear site data / local storage**.
2. Reload `index.html` and create the administrator account again.

This deletes all accounts and attendance on that browser.

## Files

```
index.html        Sign in (and first-time administrator setup)
employee.html     Mark attendance, monthly totals, history
admin.html        Daily roster, mark/correct attendance, staff accounts
password.html     Change password (also the forced first-sign-in step)
css/style.css     All styles
js/common.js      Helpers, input validation, password rules
js/auth.js        Hashing, sign-in, lockout, sessions, account management
js/data.js        Attendance records and their rules
js/login.js · employee.js · admin.js · password.js   One script per page
assets/           favicon.svg, and put logo.png here (appears automatically)
SECURITY_REVIEW.md   Review of the original site and what changed
```

Office hours (10:00 AM – 7:00 PM) and weekly off (Sunday) are shown in the page footers; change them in `APP` at the top of `js/common.js`.
