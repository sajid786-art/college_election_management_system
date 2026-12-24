# College Election Management System - Updated Build

## Added features
- Unique Hall Ticket Number for each student account (case/space normalized).
- Existing Gmail uniqueness retained and strengthened to case-insensitive uniqueness.
- Admin can assign Hall Ticket Numbers to existing student accounts using **Admin Dashboard → Edit**.
- Admin must tick the verification checkbox after checking the number against the student's university record. Students cannot vote while verification is pending.
- Students without a Hall Ticket Number can still log in, but cannot vote until the administrator assigns one.
- Student and administrator password reset using a six-digit email OTP.
- OTPs are hashed in SQLite, expire after 10 minutes, are single-use, and have a maximum of five verification attempts.
- OTP request throttling: one request per minute and up to five requests per hour per email/role.
- SQLite database is migrated in place; existing student, candidate, and vote rows are retained.

## Run locally
1. Install Python 3.10 or newer.
2. Open a terminal in this folder.
3. Create/activate a virtual environment (recommended).
4. Run `pip install -r requirements.txt`.
5. Set a strong `SECRET_KEY` environment variable.
6. Run `python app.py`.
7. Open `http://127.0.0.1:5000`.

The app stores data in PostgreSQL: set `DATABASE_URL`. It creates the tables on startup. If no admin exists, it creates one from `ADMIN_NAME`, `ADMIN_EMAIL` and `ADMIN_PASSWORD`.

## Configure Gmail OTP
1. Turn on 2-Step Verification for the Gmail account used by the application.
2. Create a Google App Password for the application (Google Account → Security → App passwords; availability depends on the account).
3. Set environment variables `MAIL_USERNAME` and `MAIL_APP_PASSWORD`. Use the App Password, not the regular Gmail password.
4. Also set `MAIL_SERVER=smtp.gmail.com` and `MAIL_PORT=587`.
5. Restart the application and test Forgot Password for both roles.

Do not commit `.env`, real Gmail credentials, `SECRET_KEY`, or App Passwords to GitHub. The `.env.example` file contains placeholders only.

## Existing accounts
Existing student accounts are retained. Their Hall Ticket Number will be blank and unverified after migration. An administrator must open **Edit** for each existing student, enter that student's Hall Ticket Number, check it against the university record, and tick the verification checkbox before the student can vote. This is intentional: an old account cannot be safely matched to a hall ticket automatically.

## Deployment notes
- Use `gunicorn app:app` as the web start command.
- Set `SECRET_KEY`, Gmail SMTP variables, and `COOKIE_SECURE=1` on the hosting provider.
- Candidate photos are saved on the app's disk; use a persistent volume for them.
- Use HTTPS. Do not enable Flask debug mode in production.
- This is an application-level duplicate-identity control, not proof that a hall ticket belongs to the person entering it. An administrator should verify the hall ticket against the university record before assigning it.

## Voting identity rule
A student Hall Ticket Number can be attached to only one student account. The existing database unique constraint continues to allow only one vote per student account per election position. Therefore, students must not be permitted to vote until a Hall Ticket Number has been assigned. If an existing database contains legacy accounts, assign and verify their tickets before opening voting.
