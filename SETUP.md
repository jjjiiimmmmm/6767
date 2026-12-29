# Pomodoro setup

This app uses Flask and SQLite for accounts, synced user state, admin approvals, and global configuration. The existing browser storage remains the offline cache.

## Local setup

1. Install Python 3.11 or newer and the platform's Python `venv` support.
2. Create and activate a virtual environment, then install dependencies:

   ```sh
   python3 -m venv .venv
   . .venv/bin/activate
   python -m pip install -r requirements.txt
   ```

3. Copy `.env.example` to `.env`. Set a random `SECRET_KEY`, your Cloudflare Turnstile site and secret keys, and unique `SUPERADMIN_EMAIL` / `SUPERADMIN_PASSWORD` values. The initial password must be at least 16 characters. Configure Turnstile to accept the local development host.
4. Create the one-time SuperAdmin account and start the local server:

   ```sh
   flask --app app seed-superadmin
   python app.py
   ```

5. Open `http://localhost:8000`. New accounts and admin applications require a valid Turnstile challenge. Admin applications stay pending until the SuperAdmin approves them in Settings.

SQLite is stored in `instance/pomodoro.sqlite3`. Keep `instance/` on a persistent volume and back it up; it contains user accounts and their synced data.

## Production

Terminate HTTPS at a trusted reverse proxy and run Flask with a production WSGI server, not `python app.py`. Set `APP_ENV=production`, a stable high-entropy `SECRET_KEY`, `PUBLIC_ORIGIN=https://your-hostname`, valid Turnstile keys, and a persistent `DATABASE_PATH`. Keep `.env` and the SQLite database private and out of version control. `SESSION_COOKIE_SECURE` and HSTS are enabled when `APP_ENV=production`.
