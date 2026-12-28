Deployment Guide

This guide covers hosting Security IP Checker, migrating existing SQLite data to PostgreSQL, and setting up password-reset email. For local development, see the "README" (../README.md).

Overview

The live deployment uses Vercel with PostgreSQL hosted on Neon. Configure "FLASK_SECRET_KEY" and a valid PostgreSQL "DATABASE_URL" as secrets in the hosting provider. Production startup requires PostgreSQL and does not fall back to SQLite.

Also configure:

- "APP_BASE_URL" for password-reset links
- "ABUSEIPDB_API_KEY" to enable optional reputation lookups
- "SMTP_*" settings to enable optional password-reset emails

Set production environment variables in the hosting environment, not in committed files.

Render Deployment

The repository includes "render.yaml" (../render.yaml) for a Render web service.

Before the first deployment:

1. Replace "security-ip-checker" in "render.yaml" only if you want a different service name.
2. Render can generate "FLASK_SECRET_KEY" automatically.
3. Set "APP_BASE_URL" to the public HTTPS URL after Render creates the service.
4. Leave "ABUSEIPDB_API_KEY" and all "SMTP_*" values blank, or set them in Render later.
5. Configure "DATABASE_URL" as a secret environment variable in Render.

Do not copy placeholder secret values into the live Render environment.

Self-Managed Deployment

Install the requirements and serve "app:app" with Waitress behind a TLS reverse proxy.

Migrating SQLite Data to Neon PostgreSQL

The migration command is designed to run in dry-run mode by default. Review the migration script before applying changes to understand its safeguards and behavior.

1. Stop the application so no SQLite writes happen during the snapshot and cutover.

2. Set "DATABASE_URL" to the Neon connection string in the local environment or ".env". Never commit or print it.

3. Run the preflight command:

   python scripts/migrate_sqlite_to_postgres.py

4. Review the reported counts and check that Neon does not contain unexpected user tables or records.

5. Apply the migration:

   python scripts/migrate_sqlite_to_postgres.py --apply

6. Review the migration output and verify that the imported data is correct.

7. Keep the original "ip_records.db" and any generated backup files unchanged until the migration has been verified.

8. For local PostgreSQL operation, set "DATABASE_URL" and start the application. Unset it to use the SQLite database.

The importer is intended to preserve row IDs and import order, restore PostgreSQL identity sequences, and apply the per-user "(user_id, ip_address)" uniqueness constraint. The SQLite file has a stricter legacy unique index on "ip_address" alone; the importer does not change that source database. Existing null "user_id" rows may be rejected because the PostgreSQL schema requires user IDs.

Do not cut over or re-enable writes until migration verification is complete.

Gmail Password-Reset Setup

1. Enable 2-Step Verification on the Gmail account used to send reset emails.

2. Create a Gmail App Password and copy the 16-character password.

3. In your hosting provider (for example, the Render web service or Vercel project settings), add these environment variables:

   - "APP_BASE_URL" — Your public application URL
   - "SMTP_HOST=smtp.gmail.com"
   - "SMTP_PORT=587"
   - "SMTP_USERNAME=your-sending-account@gmail.com"
   - "SMTP_PASSWORD" — Your Gmail App Password
   - "SMTP_FROM=your-sending-account@gmail.com"

Do not use the normal Gmail password or commit the App Password. For local testing, copy these values into ".env" instead.