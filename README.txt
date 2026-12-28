INKHAVEN SECURE DEMO — SETUP

IMPORTANT
- This is a local prototype with server-side email verification and two-step sign-in.
- Do NOT open public/index.html directly as a content:// file. It must be served by server.js.
- Gmail codes are sent from the sender Gmail address configured on the server. The recipient is the email address entered by the user.
- Never put SMTP credentials or SESSION_SECRET in the HTML file or share them publicly.
- The prototype still stores reading content in each browser's localStorage. Authentication is server-side, but cross-device/cloud syncing and production-grade user-data storage are not implemented yet.
- Before public launch, replace Express's in-memory session store with a persistent store, use HTTPS, configure secure cookies, add CSRF protection, account recovery, privacy controls, backups, monitoring, and a proper cloud database. Do not deploy this prototype as-is for real users.

REQUIREMENTS
1. Install Node.js 20 or newer.
2. In this folder, run: npm install
3. Copy .env.example to .env.
4. In the Google account used to send mail, enable 2-Step Verification and create a Google App Password. Put the Gmail address in SMTP_USER and the 16-character app password in SMTP_APP_PASSWORD. Never use your regular Gmail password.
5. Set SESSION_SECRET to a long random value (at least 32 characters).
6. Run: npm start
7. Open: http://127.0.0.1:3000

SIGN-UP FLOW
- User enters display name, email and password.
- Server hashes the password, sends a 6-digit code to that email, and only creates the account after the code is verified.

SIGN-IN FLOW
- User enters email and password.
- Server checks the password hash, then sends a fresh one-time code to the account email.
- User must verify the code before the server creates the authenticated session.

SECURITY NOTES
- Codes expire after 10 minutes, are stored as keyed hashes, and have a five-attempt limit.
- Authentication endpoints are rate-limited.
- Passwords are hashed with bcrypt.
- Session cookies are HttpOnly and SameSite=Lax.
- For a real public launch, use HTTPS and COOKIE_SECURE=true behind an HTTPS reverse proxy.
