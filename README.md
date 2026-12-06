# Clarity Diagnostics DLMS

Responsive diagnostic laboratory management starter with a public booking page and a staff workspace. The frontend is plain HTML, CSS, and JavaScript; the server uses Node.js, Express, MongoDB, and Socket.IO for shared live updates.

## Run locally with MongoDB

1. Use Node.js 20.19 or newer and start a local MongoDB instance, or create a database with your MongoDB host.
2. Copy `.env.example` to `.env` and set:
   - `MONGODB_URI` to the database connection string.
   - `SESSION_SECRET` to a random value of at least 32 characters. Generate one with `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"`.
   - `BOOTSTRAP_ADMIN_EMAIL` and a unique `BOOTSTRAP_ADMIN_PASSWORD` of at least 12 characters. The first administrator is created on the first server start if that email is not already in the users collection.
3. Install and start the app from PowerShell:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
npm.cmd install
npm.cmd run dev
```

Fill in the values in `.env` before starting the server. Open `http://127.0.0.1:4173`, sign in with the bootstrap administrator, add the laboratory's test catalog, then create named staff accounts in **Settings → Staff accounts**. A new MongoDB database starts with empty operational records; demo patients are not copied into it.

The server binds to `127.0.0.1` by default. `HOST` can be changed for a controlled deployment. Production hosting needs HTTPS, an appropriate trusted-proxy configuration, private database networking, backups, and organization-specific security review.

## Live behavior

- MongoDB is the source of truth when the server is configured. Changes sync between authenticated sessions with Socket.IO.
- Server-side sessions are stored in MongoDB. Passwords are hashed; login attempts are rate limited.
- Starter role permissions: administrators manage all record types and staff accounts; receptionists manage patients and bookings and can read the doctor and test lists; laboratory staff manage tests, bookings, and reports and can read patient records; doctors can read patient, doctor, test, and report records and manage bookings and reports.
- Public appointment requests are rate limited and enter the shared booking queue. They are not automatically confirmed and no email or SMS is sent.
- Records changed in the browser-only demo are saved to `localStorage`. When the backend is unavailable, the site falls back to sample data.
- Report uploads currently retain the filename and summary, not the uploaded file. The print action opens a sample report that can be printed or saved as PDF.
- Password reset, MFA, user deactivation, audit reporting, file storage, and patient assignment to individual doctors are not implemented yet.

The app is a development starter, not a production-ready clinical system. Do not use real patient data until the lab's country, patient-to-doctor assignment rules, privacy and security controls, hosting, retention, backup, and incident-response requirements have been reviewed and implemented.
