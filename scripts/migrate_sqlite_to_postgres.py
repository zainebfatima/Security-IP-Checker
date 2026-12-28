import argparse
import os
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))


TABLES = (
    "users",
    "login_attempts",
    "password_reset_tokens",
    "password_reset_requests",
    "ip_records",
    "activity_history",
    "bulk_reports",
)

EXPECTED_COLUMNS = {
    "users": (
        ("id", "integer", "NO", None, "YES", "BY DEFAULT"),
        ("username", "text", "NO", None, "NO", None),
        ("email", "text", "NO", None, "NO", None),
        ("password_hash", "text", "NO", None, "NO", None),
        ("created_at", "text", "YES", "current_timestamp::text", "NO", None),
    ),
    "login_attempts": (
        ("id", "integer", "NO", None, "YES", "BY DEFAULT"),
        ("user_id", "integer", "NO", None, "NO", None),
        ("failed_attempts", "integer", "YES", "0", "NO", None),
        ("locked_until", "text", "YES", None, "NO", None),
    ),
    "password_reset_tokens": (
        ("id", "integer", "NO", None, "YES", "BY DEFAULT"),
        ("user_id", "integer", "NO", None, "NO", None),
        ("token_hash", "text", "NO", None, "NO", None),
        ("expires_at", "text", "NO", None, "NO", None),
        ("used", "integer", "YES", "0", "NO", None),
        ("created_at", "text", "YES", "current_timestamp::text", "NO", None),
    ),
    "password_reset_requests": (
        ("id", "integer", "NO", None, "YES", "BY DEFAULT"),
        ("email_hash", "text", "NO", None, "NO", None),
        ("requested_at", "text", "NO", None, "NO", None),
    ),
    "ip_records": (
        ("id", "integer", "NO", None, "YES", "BY DEFAULT"),
        ("ip_address", "text", "NO", None, "NO", None),
        ("flagged", "integer", "YES", "0", "NO", None),
        ("user_id", "integer", "NO", None, "NO", None),
    ),
    "activity_history": (
        ("id", "integer", "NO", None, "YES", "BY DEFAULT"),
        ("ip_address", "text", "NO", None, "NO", None),
        ("status", "text", "NO", None, "NO", None),
        ("ip_version", "text", "NO", None, "NO", None),
        ("checked_at", "text", "YES", "current_timestamp::text", "NO", None),
        ("user_id", "integer", "NO", None, "NO", None),
    ),
    "bulk_reports": (
        ("id", "integer", "NO", None, "YES", "BY DEFAULT"),
        ("report_id", "text", "NO", None, "NO", None),
        ("ip_address", "text", "NO", None, "NO", None),
        ("status", "text", "NO", None, "NO", None),
        ("details", "text", "NO", None, "NO", None),
        ("created_at", "text", "YES", "current_timestamp::text", "NO", None),
        ("user_id", "integer", "NO", None, "NO", None),
    ),
}


class MigrationSafetyError(RuntimeError):
    pass


def read_sqlite_snapshot(path):
    source_uri = Path(path).resolve().as_uri() + "?mode=ro"
    connection = sqlite3.connect(source_uri, uri=True)
    connection.execute("PRAGMA query_only = ON")
    try:
        quick_check = connection.execute("PRAGMA quick_check").fetchone()[0]
        if quick_check != "ok":
            raise MigrationSafetyError("SQLite quick_check did not pass.")

        violations = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()
        if violations:
            raise MigrationSafetyError(
                "SQLite contains foreign-key violations."
            )

        actual_tables = {
            row[0]
            for row in connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                AND name NOT LIKE 'sqlite_%'
                """
            )
        }
        if actual_tables != set(TABLES):
            raise MigrationSafetyError(
                "SQLite table set differs from the expected application schema."
            )

        snapshot = {}
        for table in TABLES:
            columns = [
                row[1]
                for row in connection.execute(
                    f'PRAGMA table_info("{table}")'
                )
            ]
            rows = connection.execute(
                f'SELECT * FROM "{table}" ORDER BY id'
            ).fetchall()
            snapshot[table] = {"columns": columns, "rows": rows}

        for table in ("ip_records", "activity_history", "bulk_reports"):
            user_id_index = snapshot[table]["columns"].index("user_id")
            if any(row[user_id_index] is None for row in snapshot[table]["rows"]):
                raise MigrationSafetyError(
                    f"SQLite table {table} contains rows without user IDs."
                )

        return snapshot
    finally:
        connection.close()


def create_sqlite_backup(source_path, backup_directory=None):
    source_path = Path(source_path).resolve()
    backup_directory = Path(
        backup_directory or source_path.parent
    ).resolve()
    backup_directory.mkdir(parents=True, exist_ok=True)

    while True:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup_path = backup_directory / (
            f"ip_records_pre_postgres_{stamp}_{uuid.uuid4().hex[:8]}.db"
        )
        try:
            descriptor = os.open(
                backup_path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600
            )
            os.close(descriptor)
            break
        except FileExistsError:
            continue

    source = sqlite3.connect(
        source_path.as_uri() + "?mode=ro",
        uri=True
    )
    destination = sqlite3.connect(backup_path)
    try:
        source.backup(destination)
    except Exception:
        destination.close()
        source.close()
        raise
    else:
        destination.close()
        source.close()

    read_sqlite_snapshot(backup_path)
    return backup_path


def target_tables(connection):
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            SELECT table_schema.nspname, relation.relname
            FROM pg_class AS relation
            JOIN pg_namespace AS table_schema
              ON table_schema.oid = relation.relnamespace
            WHERE relation.relkind IN ('r', 'p', 'v', 'm', 'f')
              AND table_schema.nspname NOT IN ('pg_catalog', 'information_schema')
              AND table_schema.nspname <> 'pg_toast'
              AND table_schema.nspname NOT LIKE 'pg_toast_temp_%'
            ORDER BY table_schema.nspname, relation.relname
            """
        )
        return cursor.fetchall()
    finally:
        cursor.close()


def _normalize_default(value):
    if value is None:
        return None
    return "".join(value.lower().split()).replace("(", "").replace(")", "")


def target_schema_matches(connection):
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            SELECT table_schema.nspname, relation.relname, attribute.attname,
                   format_type(attribute.atttypid, attribute.atttypmod),
                   CASE WHEN attribute.attnotnull THEN 'NO' ELSE 'YES' END,
                   pg_get_expr(attribute_default.adbin, attribute_default.adrelid),
                   CASE WHEN attribute.attidentity = '' THEN 'NO' ELSE 'YES' END,
                   CASE attribute.attidentity
                       WHEN 'd' THEN 'BY DEFAULT'
                       WHEN 'a' THEN 'ALWAYS'
                       ELSE NULL
                   END,
                   attribute.attgenerated
            FROM pg_class AS relation
            JOIN pg_namespace AS table_schema
              ON table_schema.oid = relation.relnamespace
            LEFT JOIN pg_attribute AS attribute
              ON attribute.attrelid = relation.oid
             AND attribute.attnum > 0
             AND NOT attribute.attisdropped
            LEFT JOIN pg_attrdef AS attribute_default
              ON attribute_default.adrelid = relation.oid
             AND attribute_default.adnum = attribute.attnum
            WHERE relation.relkind IN ('r', 'p', 'v', 'm', 'f')
              AND table_schema.nspname NOT IN ('pg_catalog', 'information_schema')
              AND table_schema.nspname <> 'pg_toast'
              AND table_schema.nspname NOT LIKE 'pg_toast_temp_%'
            ORDER BY table_schema.nspname, relation.relname, attribute.attnum
            """
        )
        columns = {}
        for (
            schema,
            table,
            column,
            data_type,
            is_nullable,
            column_default,
            is_identity,
            identity_generation,
            generated,
        ) in cursor.fetchall():
            columns.setdefault((schema, table), []).append((
                column,
                data_type,
                is_nullable,
                _normalize_default(column_default),
                is_identity,
                identity_generation,
                generated,
            ))

        if columns != {
            ("public", table): [tuple(column) + ("",) for column in expected]
            for table, expected in EXPECTED_COLUMNS.items()
        }:
            raise MigrationSafetyError(
                "Neon columns, types, defaults, nullability, or identity "
                "definitions do not match the application schema."
            )

        cursor.execute(
            """
            SELECT child_schema.nspname, child.relname, constraint_row.contype,
                   constraint_row.convalidated,
                   constraint_row.condeferrable,
                   constraint_row.condeferred,
                   ARRAY(
                       SELECT child_column.attname
                       FROM unnest(constraint_row.conkey)
                            WITH ORDINALITY AS key_column(attnum, position)
                       JOIN pg_attribute AS child_column
                         ON child_column.attrelid = constraint_row.conrelid
                        AND child_column.attnum = key_column.attnum
                       ORDER BY key_column.position
                   ),
                   parent_schema.nspname, parent.relname,
                   ARRAY(
                       SELECT parent_column.attname
                       FROM unnest(constraint_row.confkey)
                            WITH ORDINALITY AS key_column(attnum, position)
                       JOIN pg_attribute AS parent_column
                         ON parent_column.attrelid = constraint_row.confrelid
                        AND parent_column.attnum = key_column.attnum
                       ORDER BY key_column.position
                   )
            FROM pg_constraint AS constraint_row
            JOIN pg_class AS child
              ON child.oid = constraint_row.conrelid
            JOIN pg_namespace AS child_schema
              ON child_schema.oid = child.relnamespace
            LEFT JOIN pg_class AS parent
              ON parent.oid = constraint_row.confrelid
            LEFT JOIN pg_namespace AS parent_schema
              ON parent_schema.oid = parent.relnamespace
            WHERE child_schema.nspname NOT IN ('pg_catalog', 'information_schema')
              AND child_schema.nspname <> 'pg_toast'
              AND child_schema.nspname NOT LIKE 'pg_toast_temp_%'
            """
        )
        actual_constraints = [
            (
                child_schema,
                table,
                constraint_type,
                validated,
                deferrable,
                deferred,
                tuple(columns),
                parent_schema,
                parent_table,
                tuple(parent_columns),
            )
            for (
                child_schema,
                table,
                constraint_type,
                validated,
                deferrable,
                deferred,
                columns,
                parent_schema,
                parent_table,
                parent_columns,
            ) in cursor.fetchall()
        ]
        expected_constraints = {
            ("public", "users", "p", True, False, False, ("id",), None, None, ()),
            ("public", "users", "u", True, False, False, ("username",), None, None, ()),
            ("public", "users", "u", True, False, False, ("email",), None, None, ()),
            ("public", "login_attempts", "p", True, False, False, ("id",), None, None, ()),
            ("public", "login_attempts", "f", True, False, False, ("user_id",), "public", "users", ("id",)),
            ("public", "password_reset_tokens", "p", True, False, False, ("id",), None, None, ()),
            ("public", "password_reset_tokens", "u", True, False, False, ("token_hash",), None, None, ()),
            ("public", "password_reset_tokens", "f", True, False, False, ("user_id",), "public", "users", ("id",)),
            ("public", "password_reset_requests", "p", True, False, False, ("id",), None, None, ()),
            ("public", "ip_records", "p", True, False, False, ("id",), None, None, ()),
            ("public", "ip_records", "u", True, False, False, ("user_id", "ip_address"), None, None, ()),
            ("public", "ip_records", "f", True, False, False, ("user_id",), "public", "users", ("id",)),
            ("public", "activity_history", "p", True, False, False, ("id",), None, None, ()),
            ("public", "activity_history", "f", True, False, False, ("user_id",), "public", "users", ("id",)),
            ("public", "bulk_reports", "p", True, False, False, ("id",), None, None, ()),
            ("public", "bulk_reports", "f", True, False, False, ("user_id",), "public", "users", ("id",)),
        }
        if (
            set(actual_constraints) != expected_constraints
            or len(actual_constraints) != len(expected_constraints)
        ):
            raise MigrationSafetyError(
                "Neon primary, foreign-key, or unique constraints do not "
                "match the application schema."
            )
    finally:
        cursor.close()
    return True


def _quote_identifier(identifier):
    return '"' + identifier.replace('"', '""') + '"'


def target_sequences_match(connection, snapshot):
    cursor = connection.cursor()
    try:
        for table in TABLES:
            cursor.execute(
                """
                SELECT sequence_schema.nspname, sequence_class.relname
                FROM pg_class AS sequence_class
                JOIN pg_namespace AS sequence_schema
                  ON sequence_schema.oid = sequence_class.relnamespace
                WHERE sequence_class.oid =
                    pg_get_serial_sequence(%s, 'id')::regclass
                """,
                (f"public.{table}",),
            )
            sequence = cursor.fetchone()
            if sequence is None or sequence[0] != "public":
                raise MigrationSafetyError(
                    f"Neon table {table} does not have its expected identity sequence."
                )

            sequence_name = (
                f"{_quote_identifier(sequence[0])}."
                f"{_quote_identifier(sequence[1])}"
            )
            cursor.execute(
                "SELECT last_value, is_called FROM " + sequence_name
            )
            last_value, is_called = cursor.fetchone()
            cursor.execute(
                """
                SELECT seqstart, seqincrement, seqmin, seqmax,
                       seqcache, seqcycle
                FROM pg_sequence
                WHERE seqrelid = %s::regclass
                """,
                (f"{sequence[0]}.{sequence[1]}",),
            )
            sequence_options = cursor.fetchone()
            if sequence_options is None:
                raise MigrationSafetyError(
                    f"Neon identity sequence options for {table} are unavailable."
                )
            _, increment, minimum, maximum, cache, cycles = sequence_options
            if increment <= 0 or cycles:
                raise MigrationSafetyError(
                    f"Neon identity sequence for {table} does not advance safely."
                )
            if cache != 1:
                raise MigrationSafetyError(
                    f"Neon identity sequence for {table} uses caching; "
                    "future IDs cannot be verified safely without changing "
                    "sequence state."
                )
            if minimum < -2147483648 or maximum > 2147483647:
                raise MigrationSafetyError(
                    f"Neon identity sequence for {table} exceeds the integer ID range."
                )

            id_index = snapshot[table]["columns"].index("id")
            ids = [row[id_index] for row in snapshot[table]["rows"]]
            next_id = last_value + (increment if is_called else 0)
            if not minimum <= next_id <= maximum:
                raise MigrationSafetyError(
                    f"Neon identity sequence for {table} has no valid next ID."
                )
            if ids and next_id <= max(ids):
                raise MigrationSafetyError(
                    f"Neon identity sequence for {table} is not safe for "
                    "the existing IDs."
                )
    finally:
        cursor.close()
    return True


def target_matches_snapshot(connection, snapshot):
    tables = target_tables(connection)
    if not tables:
        return False

    expected_tables = {
        ("public", table)
        for table in TABLES
    }
    if set(tables) != expected_tables:
        raise MigrationSafetyError(
            "Neon contains unexpected tables or schemas; no data was written."
        )

    target_schema_matches(connection)
    target_sequences_match(connection, snapshot)

    cursor = connection.cursor()
    try:
        for table in TABLES:
            cursor.execute(f'SELECT * FROM public."{table}" ORDER BY id')
            if cursor.fetchall() != snapshot[table]["rows"]:
                raise MigrationSafetyError(
                    "Neon records do not exactly match the SQLite snapshot; "
                    "no data was written."
                )
    finally:
        cursor.close()
    return True


def import_snapshot(connection, snapshot, database_module):
    database_module.create_table(connection=connection)
    cursor = connection.cursor()
    try:
        for table in TABLES:
            columns = snapshot[table]["columns"]
            column_sql = ", ".join(f'"{column}"' for column in columns)
            placeholders = ", ".join("?" for _ in columns)
            cursor.executemany(
                f'INSERT INTO public."{table}" ({column_sql}) '
                f"VALUES ({placeholders})",
                snapshot[table]["rows"]
            )
            cursor.execute(
                "SELECT setval("
                f"pg_get_serial_sequence('public.{table}', 'id'), "
                f"COALESCE(MAX(id), 1), COUNT(*) > 0) "
                f'FROM public."{table}"'
            )
    finally:
        cursor.close()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Safely copy the SQLite database to an empty Neon PostgreSQL "
            "database. Dry-run is the default."
        )
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Create a unique SQLite backup and perform the migration."
    )
    args = parser.parse_args(argv)

    load_dotenv(PROJECT_ROOT / ".env")
    from ip_checker import database

    if not database.USE_POSTGRES:
        raise MigrationSafetyError(
            "DATABASE_URL is not configured; no migration was attempted."
        )
    target_host = (urlparse(database.DATABASE_URL).hostname or "").lower()
    if target_host != "neon.tech" and not target_host.endswith(".neon.tech"):
        raise MigrationSafetyError(
            "DATABASE_URL does not identify a Neon host; no migration was attempted."
        )

    source_guard = None
    try:
        if args.apply:
            source_guard = sqlite3.connect(database.DB_FILE, timeout=5)
            source_guard.execute("BEGIN IMMEDIATE")

        source_snapshot = read_sqlite_snapshot(database.DB_FILE)
        counts = {
            table: len(source_snapshot[table]["rows"])
            for table in TABLES
        }

        target = database.connect_db()
        try:
            already_migrated = target_matches_snapshot(
                target,
                source_snapshot
            )
            target.rollback()
        finally:
            target.close()

        if already_migrated:
            print("Neon already exactly matches SQLite; no writes were made.")
            return 0

        print("Neon has no user tables; preflight is safe.")
        for table in TABLES:
            print(f"{table}: {counts[table]} rows")

        if not args.apply:
            print("Dry run only. No backup or Neon writes were made.")
            return 0

        backup_path = create_sqlite_backup(database.DB_FILE)
        backup_snapshot = read_sqlite_snapshot(backup_path)
        if backup_snapshot != source_snapshot:
            raise MigrationSafetyError(
                "SQLite changed while the backup was being created; no Neon "
                "data was written."
            )
        print(f"SQLite backup created: {backup_path}")

        target = database.connect_db()
        try:
            if target_matches_snapshot(target, source_snapshot):
                target.rollback()
                print("Neon already exactly matches SQLite; no writes were made.")
                return 0

            if target_tables(target):
                raise MigrationSafetyError(
                    "Neon changed after preflight; no data was written."
                )

            cursor = target.cursor()
            try:
                cursor.execute("SET LOCAL search_path TO public")
            finally:
                cursor.close()

            import_snapshot(target, source_snapshot, database)
            if not target_matches_snapshot(target, source_snapshot):
                raise MigrationSafetyError(
                    "Post-import verification failed; transaction rolled back."
                )
            target.commit()
        except Exception:
            target.rollback()
            raise
        finally:
            target.close()

        print("Migration completed and verified.")
        return 0
    finally:
        if source_guard is not None:
            source_guard.rollback()
            source_guard.close()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(
            "Migration stopped safely ("
            f"{type(error).__name__}). No credentials were displayed.",
            file=sys.stderr
        )
        raise SystemExit(1)
