import sqlite3
import secrets
import hashlib
import time
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from ip_checker.storage import load_records
from werkzeug.security import generate_password_hash, check_password_hash

DB_FILE = Path(os.getenv("DB_FILE", str(
    Path(__file__).resolve().parent.parent / "ip_records.db"
))).expanduser().resolve()
DB_FILE.parent.mkdir(parents=True, exist_ok=True)


def connect_db():
    connection = sqlite3.connect(DB_FILE)
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def create_table():
    connection = connect_db()
    cursor = connection.cursor()

    # Stores registered user accounts
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # Tracks failed login attempts
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            failed_attempts INTEGER DEFAULT 0,
            locked_until TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Stores temporary password reset tokens
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL,
            used INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    # Tracks password reset requests
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS password_reset_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email_hash TEXT NOT NULL,
            requested_at TEXT NOT NULL
        )
    """)

    # Stores unique IP addresses separately for each user
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ip_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            flagged INTEGER DEFAULT 0,
            user_id INTEGER NOT NULL REFERENCES users(id),
            UNIQUE(user_id, ip_address)
        )
    """)

    # Stores every IP-checking attempt
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS activity_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            status TEXT NOT NULL,
            ip_version TEXT NOT NULL,
            checked_at TEXT DEFAULT CURRENT_TIMESTAMP,
            user_id INTEGER NOT NULL REFERENCES users(id)
        )
    """)

    # Stores bulk reports separately for each user
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS bulk_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            report_id TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            status TEXT NOT NULL,
            details TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            user_id INTEGER NOT NULL REFERENCES users(id)
        )
    """)

    connection.commit()
    connection.close()

def insert_ip(ip, user_id, flagged=0):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT OR IGNORE INTO ip_records
        (ip_address, flagged, user_id)
        VALUES (?, ?, ?)
        """,
        (ip, flagged, user_id)
    )

    connection.commit()
    connection.close()

def record_activity(ip, status, user_id, ip_version="N/A"):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT INTO activity_history
        (ip_address, status, ip_version, user_id)
        VALUES (?, ?, ?, ?)
        """,
        (ip, status, ip_version, user_id)
    )

    connection.commit()
    connection.close()
def get_all_records(user_id):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT * FROM ip_records WHERE user_id = ?",
        (user_id,)
    )
    records = cursor.fetchall()

    connection.close()
    return records
def get_flagged_ips(user_id):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT ip_address
        FROM ip_records
        WHERE flagged = 1 AND user_id = ?
        """,
        (user_id,)
    )
    flagged_ips = [row[0] for row in cursor.fetchall()]

    connection.close()
    return flagged_ips


def get_activity_history(user_id, status=None, sort_order="newest"):
    connection = connect_db()
    cursor = connection.cursor()

    order = "ASC" if sort_order == "oldest" else "DESC"

    if status in ("Valid", "Invalid", "Duplicate", "Flagged"):
        cursor.execute(
            f"""
            SELECT * FROM activity_history
            WHERE status = ? AND user_id = ?
            ORDER BY id {order}
            """,
            (status, user_id)
        )
    else:
        cursor.execute(
            f"""
            SELECT * FROM activity_history
            WHERE user_id = ?
            ORDER BY id {order}
            """,
            (user_id,)
        )

    records = cursor.fetchall()
    connection.close()

    return records

def get_dashboard_stats(user_id):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT COUNT(*) FROM activity_history
        WHERE user_id = ?
    """, (user_id,))
    total_ips = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*) FROM activity_history
        WHERE status = 'Valid' AND user_id = ?
    """, (user_id,))
    valid_ips = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*) FROM ip_records
        WHERE flagged = 1 AND user_id = ?
    """, (user_id,))
    flagged_ips = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*) FROM ip_records
        WHERE user_id = ?
    """, (user_id,))
    unique_ips = cursor.fetchone()[0]

    connection.close()

    return {
        "total_checks": total_ips,
        "valid_checks": valid_ips,
        "flagged_ips": flagged_ips,
        "unique_ips": unique_ips
    }
def update_flag(ip, flagged, user_id):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        """
        UPDATE ip_records
        SET flagged = ?
        WHERE ip_address = ? AND user_id = ?
        """,
        (flagged, ip, user_id)
    )

    connection.commit()
    connection.close()


def delete_ip(ip, user_id):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        """
        DELETE FROM ip_records
        WHERE ip_address = ? AND user_id = ?
        """,
        (ip, user_id)
    )

    connection.commit()
    connection.close()

def migrate_json_to_db(user_id):
    ips, flagged_ips = load_records()

    for ip in set(ips) | set(flagged_ips):
        flagged = 1 if ip in flagged_ips else 0
        insert_ip(ip, user_id, flagged)


def save_bulk_report(report_id, results, user_id):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.executemany(
        """
        INSERT INTO bulk_reports
        (report_id, ip_address, status, details, user_id)
        VALUES (?, ?, ?, ?, ?)
        """,
        [
            (report_id, item["ip"], item["status"], item["details"], user_id)
            for item in results
        ]
    )

    connection.commit()
    connection.close()


def get_bulk_report(report_id, user_id):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT ip_address, status, details
        FROM bulk_reports
        WHERE report_id = ? AND user_id = ?
        ORDER BY id
        """,
        (report_id, user_id)
    )

    records = cursor.fetchall()
    connection.close()

    return records
def register_user(username, email, password):
    password_hash = generate_password_hash(password)

    connection = connect_db()
    cursor = connection.cursor()

    try:
        cursor.execute("""
            INSERT INTO users (username, email, password_hash)
            VALUES (?, ?, ?)
        """, (username, email, password_hash))

        connection.commit()
        return True

    except sqlite3.IntegrityError:
        return False

    finally:
        connection.close()
def login_user(username, password):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT password_hash FROM users WHERE username = ?",
        (username,)
    )

    user = cursor.fetchone()
    connection.close()

    if user is None:
        return False

    password_hash = user[0]

    return check_password_hash(password_hash, password)
def get_user_id(username):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT id FROM users WHERE username = ?",
        (username,)
    )

    user = cursor.fetchone()
    connection.close()

    return user[0] if user else None
def get_user_profile(user_id):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT username, email, created_at
        FROM users
        WHERE id = ?
        """,
        (user_id,)
    )

    user = cursor.fetchone()
    connection.close()

    return user
def create_password_reset_token(email):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT id FROM users WHERE email = ?",
        (email,)
    )

    user = cursor.fetchone()

    if user is None:
        connection.close()
        return None

    user_id = user[0]

    # Generate a secure random token
    token = secrets.token_urlsafe(32)

    # Store its hash instead of the original token
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    # Set expiry to 30 minutes
    expiry = datetime.now(timezone.utc) + timedelta(minutes=30)

    cursor.execute(
        """
        INSERT INTO password_reset_tokens
        (user_id, token_hash, expires_at)
        VALUES (?, ?, ?)
        """,
        (user_id, token_hash, expiry.isoformat())
    )

    connection.commit()
    connection.close()

    return token
def reset_password_with_token(token, new_password):
    connection = connect_db()
    cursor = connection.cursor()

    token_hash = hashlib.sha256(token.encode()).hexdigest()
    current_time = datetime.now(timezone.utc).isoformat()

    try:
        # Start a transaction to prevent simultaneous token reuse
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute(
            """
            SELECT id, user_id
            FROM password_reset_tokens
            WHERE token_hash = ?
            AND used = 0
            AND expires_at > ?
            """,
            (token_hash, current_time)
        )

        reset_record = cursor.fetchone()

        if reset_record is None:
            connection.rollback()
            return False

        token_id, user_id = reset_record

        # Hash the new password before storing it
        password_hash = generate_password_hash(new_password)

        cursor.execute(
            """
            UPDATE users
            SET password_hash = ?
            WHERE id = ?
            """,
            (password_hash, user_id)
        )

        cursor.execute(
            """
            UPDATE password_reset_tokens
            SET used = 1
            WHERE user_id = ?
            """,
            (user_id,)
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

def can_request_password_reset(email):
    connection = connect_db()
    cursor = connection.cursor()

    email_hash = hashlib.sha256(
        email.strip().lower().encode()
    ).hexdigest()

    time_limit = (
        datetime.now(timezone.utc) - timedelta(minutes=15)
    ).isoformat()

    cursor.execute(
        """
        SELECT COUNT(*)
        FROM password_reset_requests
        WHERE email_hash = ?
        AND requested_at > ?
        """,
        (email_hash, time_limit)
    )

    request_count = cursor.fetchone()[0]

    connection.close()

    return request_count < 3
def record_password_reset_request(email):
    connection = connect_db()
    cursor = connection.cursor()

    email_hash = hashlib.sha256(
        email.strip().lower().encode()
    ).hexdigest()

    requested_at = datetime.now(timezone.utc).isoformat()

    cursor.execute(
        """
        INSERT INTO password_reset_requests
        (email_hash, requested_at)
        VALUES (?, ?)
        """,
        (email_hash, requested_at)
    )

    connection.commit()
    connection.close()

def is_account_locked(user_id):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT locked_until FROM login_attempts WHERE user_id = ?",
        (user_id,)
    )

    record = cursor.fetchone()
    connection.close()

    if record is None or record[0] is None:
        return False

    locked_until = datetime.fromisoformat(record[0])

    return datetime.now(timezone.utc) < locked_until
def record_failed_login_attempt(user_id):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT id, failed_attempts, locked_until
        FROM login_attempts
        WHERE user_id = ?
        """,
        (user_id,)
    )

    record = cursor.fetchone()

    if record is None:
        cursor.execute(
            """
            INSERT INTO login_attempts
            (user_id, failed_attempts)
            VALUES (?, 1)
            """,
            (user_id,)
        )
        attempts = 1

    else:
        record_id, attempts, locked_until = record

        if locked_until:
            expiry = datetime.fromisoformat(locked_until)

            if datetime.now(timezone.utc) >= expiry:
                attempts = 0

        attempts += 1

        new_lock = None

        if attempts >= 5:
            new_lock = (
                datetime.now(timezone.utc) + timedelta(minutes=15)
            ).isoformat()

        cursor.execute(
            """
            UPDATE login_attempts
            SET failed_attempts = ?, locked_until = ?
            WHERE id = ?
            """,
            (attempts, new_lock, record_id)
        )

    connection.commit()
    connection.close()

def reset_login_attempts(user_id):
    connection = connect_db()
    cursor = connection.cursor()

    cursor.execute(
        """
        UPDATE login_attempts
        SET failed_attempts = 0,
            locked_until = NULL
        WHERE user_id = ?
        """,
        (user_id,)
    )

    connection.commit()
    connection.close()
if __name__ == "__main__":
    create_table()

    print("Database tables are ready.")