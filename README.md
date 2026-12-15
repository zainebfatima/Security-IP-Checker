Security IP Checker

Project Overview

Security IP Checker is a Python-based cybersecurity application that validates, classifies, tracks, and analyzes IP address records through a web-based dashboard and command-line interface.

Features

- IP address validation
- IPv4 and IPv6 classification
- Invalid IP format detection
- Duplicate IP detection
- Flagged IP record management
- SQLite database integration
- IP check history tracking
- Dashboard statistics
- Search and filter functionality
- IP records reporting
- CSV and JSON data handling

Technologies

- Python 3.12
- Flask
- SQLite
- HTML
- CSS
- JavaScript
- Git and GitHub

Project Structure

- "app.py" — Flask web application
- "main.py" — Command-line interface
- "ip_checker/" — Core application modules
- "templates/" — HTML templates
- "static/" — CSS and JavaScript files
- "tests/" — Automated tests

Project Status

Version 1.0 — Final review and testing in progress.

Developer

Zaineb Fatima

Configuration

Set `FLASK_SECRET_KEY` to a cryptographically random value in the local `.env` file or deployment environment before starting the Flask application. Generate one with:

`python -c "import secrets; print(secrets.token_hex(32))"`

Do not commit the secret. Changing it invalidates existing Flask sessions.

## Production deployment

1. Copy `.env.example` to `.env` locally or configure the values in the hosting provider.
2. Generate a random `FLASK_SECRET_KEY` and rotate the AbuseIPDB API key before release.
3. Set `FLASK_ENV=production`, `FLASK_DEBUG=false`, and `SESSION_COOKIE_SECURE=true`.
4. Install dependencies with `pip install -r requirements.txt`.
5. Start Waitress:

   `python -m waitress --host=127.0.0.1 --port=5000 app:app`

Deploy Waitress behind a TLS reverse proxy. Configure `SMTP_*` values to deliver password-reset messages.

SQLite requires persistent storage and regular backups. It is not suitable for a horizontally scaled deployment; use a hosted database and migration tooling for that scenario.

## Render deployment with placeholders

The repository includes [render.yaml](./render.yaml) for a Render web service.

Before the first deploy:

1. Replace `security-ip-checker` in `render.yaml` only if you want a different service name.
2. Render can generate `FLASK_SECRET_KEY` automatically.
3. Set `APP_BASE_URL` to the public HTTPS URL after Render creates the service.
4. Leave `ABUSEIPDB_API_KEY` and all `SMTP_*` values blank or set them in Render later.
5. Provision the persistent disk when Render requires a paid plan.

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
