# Security IP Checker

Security IP Checker is a Python application for validating IP addresses, identifying IPv4 and IPv6 versions, managing IP records, and reviewing activity through a web dashboard or command-line interface.

*Live demo:* [Open Security IP Checker](https://security-ip-checker.vercel.app)

## Screenshots

### Application Overview

![Application Overview](screenshots/overview.jpg)

### Dashboard

![Dashboard](screenshots/dashboard.jpg)

### IP Management

![IP Management](screenshots/ip-management.jpg)

### Login Page

![Login Page](screenshots/login.jpg)

## Features

### IP analysis

- IPv4 and IPv6 address validation
- Invalid IP format detection
- Duplicate IP detection
- Bulk IP checks
- Optional AbuseIPDB reputation lookups

### Record management

- Flagged IP record management
- IP check history tracking
- Search and filter functionality
- CSV and JSON data handling
- IP record reporting

### Accounts and dashboard

- User registration and login
- Password reset
- Dashboard statistics

## Quick Start

1. Create and activate a virtual environment:

   **Windows PowerShell**

   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

   **macOS or Linux**

   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```

2. Install the dependencies:

   ```bash
   python -m pip install -r requirements.txt
   ```

3. Create the local environment file:

   **Windows PowerShell**

   ```powershell
   Copy-Item .env.example .env
   ```

   **macOS or Linux**

   ```bash
   cp .env.example .env
   ```

4. Set `FLASK_SECRET_KEY` in `.env` to a cryptographically random value:

   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

   Do not commit `.env` or any secret values. Changing `FLASK_SECRET_KEY` invalidates existing Flask sessions.

   Leave `DATABASE_URL` unset for local SQLite development.

5. Start the local development server:

   ```bash
   python app.py
   ```

   Open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser.

6. Run the test suite:

   ```bash
   python -m unittest discover -s tests -v
   ```

## Usage

### Web application

1. Register an account and log in.
2. Add or check IP addresses individually or in bulk.
3. Review validation results, IPv4/IPv6 classification, and duplicate records.
4. Use the dashboard to view statistics and search, filter, and report on IP records.

### Command-line example

Run the CLI:

```bash
python main.py
```

Example:

```text
Enter an IP address: 8.8.8.8
8.8.8.8 is a valid IP address.
IP version: IPv4
```

## Technologies

- Python 3.12
- Flask
- psycopg 3
- SQLite for local development
- PostgreSQL with Neon in production
- Waitress for self-managed deployment
- Vercel for the live deployment
- Render configuration
- HTML, CSS, and JavaScript
- Git and GitHub

## Project Structure

- `app.py` - Flask web application
- `main.py` - Command-line IP validator
- `ip_checker/` - Core application modules
- `templates/` - HTML templates
- `static/` - CSS and JavaScript files
- `public/` - Static assets used by the Vercel deployment
- `tests/` - Automated tests
- `scripts/` - Database migration helpers
- `docs/` - Additional documentation
- `screenshots/` - Application screenshots

## Configuration

Set environment variables in `.env` for local development or in your hosting provider's environment settings for deployment.

| Variable | Required | Purpose |
|---|---|---|
| `FLASK_SECRET_KEY` | Yes | Signs Flask sessions |
| `DATABASE_URL` | Production | PostgreSQL connection string; leave unset locally to use SQLite |
| `APP_BASE_URL` | Password reset | Public HTTPS base URL used in password-reset links |
| `ABUSEIPDB_API_KEY` | Optional | Enables AbuseIPDB reputation lookups |
| `SMTP_HOST` | Optional | SMTP server hostname |
| `SMTP_PORT` | Optional | SMTP server port; defaults to `587` |
| `SMTP_USERNAME` | Optional | SMTP account username |
| `SMTP_PASSWORD` | Optional | SMTP account password |
| `SMTP_FROM` | Optional | Sender address used for password-reset email |
| `DB_FILE` | Optional | Local SQLite database filename |
| `MAX_CONTENT_LENGTH` | Optional | Maximum uploaded request size in bytes |
| `HOST` | Optional | Local server host |
| `PORT` | Optional | Local server port |

Never commit real secret values.

## Deployment

The live deployment uses Vercel with PostgreSQL hosted on Neon. Production startup requires PostgreSQL and does not fall back to SQLite.

For Vercel, Render, and self-managed Waitress deployment details, SQLite-to-Neon migration steps, and Gmail password-reset setup, see [Deployment Guide](docs/DEPLOYMENT.md).

## License

No license file is currently included in this repository.

## Developer

Zaineb Fatima - [GitHub](https://github.com/zainebfatima)
