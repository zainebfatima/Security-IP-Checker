Security IP Checker

## Project overview

Security IP Checker is a Python-based cybersecurity application that validates, classifies, tracks, and analyzes IP address records through a web-based dashboard and command-line interface.

## Features

- IP address validation
- IPv4 and IPv6 classification
- Invalid IP format detection
- Duplicate IP detection
- Flagged IP record management
- User registration and login
- SQLite for local development and PostgreSQL for hosted deployments
- IP check history tracking
- Dashboard statistics
- Search and filter functionality
- IP records reporting
- CSV and JSON data handling
- Optional AbuseIPDB reputation lookups
- Bulk IP checks and password reset

## Technologies

- Python 3.12
- Flask
- psycopg 3
- SQLite
- PostgreSQL (Neon in production)
- Vercel (live deployment); optional Render configuration
- HTML
- CSS
- JavaScript
- Git and GitHub

## Project structure

- `app.py` — Flask web application
- `main.py` — Command-line IP validator
- `ip_checker/` — Core application modules
- `templates/` — HTML templates
- `static/` — CSS and JavaScript files
- `tests/` — Automated tests

## Project status

The application is deployed on Vercel:
[Open Security IP Checker](https://security-ip-checker-lqfoocrtk-nexora-e1ce.vercel.app).

## Developer

Zaineb Fatima

## Local development

1. Create and activate a virtual environment:

   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

   On macOS or Linux, activate it with `source venv/bin/activate`.

2. Install dependencies:

   `python -m pip install -r requirements.txt`

3. Copy `.env.example` to `.env` and set `FLASK_SECRET_KEY` to a cryptographically random value. Generate one with:

   `python -c "import secrets; print(secrets.token_hex(32))"`

   Do not commit `.env` or its secrets. Changing `FLASK_SECRET_KEY` invalidates existing Flask sessions. Leave `DATABASE_URL` unset for local SQLite development.

4. Start the local development server:

   `python app.py`

5. Run the tests:

   `python -m unittest discover -s tests -v`

## Deployment

The live deployment uses Vercel with PostgreSQL hosted on Neon. Configure `FLASK_SECRET_KEY` and a valid PostgreSQL `DATABASE_URL` as secrets in the hosting provider; production startup requires PostgreSQL and does not fall back to SQLite. Configure `APP_BASE_URL` for password-reset links. `ABUSEIPDB_API_KEY` and `SMTP_*` settings enable the optional reputation lookup and password-reset email features.

The repository also includes [render.yaml](./render.yaml) for optional Render deployment. For a self-managed deployment, install the requirements and serve `app:app` with Waitress behind a TLS reverse proxy. Set production environment variables in the hosting environment, not in committed files.

## Migrating SQLite data to Neon PostgreSQL

The migration command is dry-run by default. It requires `DATABASE_URL` to point to a Neon host, refuses unexpected Neon tables or records, creates a uniquely named SQLite backup before writing, and verifies all imported rows. It never deletes or overwrites the SQLite source.

1. Stop the application so no SQLite writes happen during the snapshot and cutover.
2. Set `DATABASE_URL` to the Neon connection string in the local environment or `.env`. Never commit or print it.
3. Run a read-only preflight:

   `python scripts/migrate_sqlite_to_postgres.py`

4. Review the counts and confirm Neon contains no unexpected user tables.
5. Apply the migration:

   `python scripts/migrate_sqlite_to_postgres.py --apply`

6. Confirm the script reports successful verification. Keep the original `ip_records.db` and generated `ip_records_pre_postgres_*.db` backup unchanged.
7. For local PostgreSQL operation, set `DATABASE_URL` and start the application. Unset it to use the unchanged SQLite file.

The importer preserves row IDs and import order, restores PostgreSQL identity sequences, and applies the intended per-user `(user_id, ip_address)` uniqueness constraint. The SQLite file has a stricter legacy unique index on `ip_address` alone; the importer does not change that source database. Existing null `user_id` rows are rejected before writes because the PostgreSQL schema requires user IDs.

If the migration is interrupted, the PostgreSQL transaction rolls back. Re-running after a successful import verifies that all rows already match and performs no writes. Do not cut over or re-enable writes until the migration verification succeeds.

## Render deployment with placeholders

The repository includes [render.yaml](./render.yaml) for a Render web service.

Before the first deploy:

1. Replace `security-ip-checker` in `render.yaml` only if you want a different service name.
2. Render can generate `FLASK_SECRET_KEY` automatically.
3. Set `APP_BASE_URL` to the public HTTPS URL after Render creates the service.
4. Leave `ABUSEIPDB_API_KEY` and all `SMTP_*` values blank or set them in Render later.
5. Configure `DATABASE_URL` as a secret environment variable in Render.

Do not copy placeholder secret values into the live Render environment.

## Gmail password-reset setup

1. Enable 2-Step Verification on the Gmail account used to send reset emails.
2. Create a Gmail App Password and copy the 16-character password.
3. In Render, open the web service and add these environment variables:

   - `APP_BASE_URL=https://your-service-name.onrender.com`
   - `SMTP_HOST=smtp.gmail.com`
   - `SMTP_PORT=587`
   - `SMTP_USERNAME=your-sending-account@gmail.com`
   - `SMTP_PASSWORD=<the Gmail App Password>`
   - `SMTP_FROM=your-sending-account@gmail.com`

Do not use the normal Gmail password or commit the App Password. For local testing, copy these values into `.env` instead.
