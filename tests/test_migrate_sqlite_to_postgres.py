import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ip_checker import database
from scripts.migrate_sqlite_to_postgres import (
    EXPECTED_COLUMNS,
    MigrationSafetyError,
    TABLES,
    create_sqlite_backup,
    read_sqlite_snapshot,
    target_schema_matches,
    target_sequences_match,
    target_matches_snapshot,
)


class FakeTargetCursor:
    def __init__(self, rows):
        self.rows = rows

    def execute(self, query, parameters=None):
        return self

    def fetchall(self):
        return self.rows

    def close(self):
        return None


class FakeTargetConnection:
    def __init__(self, rows):
        self.rows = rows

    def cursor(self):
        return FakeTargetCursor(self.rows)


class FakeCatalogCursor:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.current_response = None

    def execute(self, query, parameters=None):
        self.current_response = next(self.responses)
        return self

    def fetchall(self):
        return self.current_response[1]

    def fetchone(self):
        return self.current_response[1]

    def close(self):
        return None


class FakeCatalogConnection:
    def __init__(self, responses):
        self.responses = responses

    def cursor(self):
        return FakeCatalogCursor(self.responses)


def expected_column_rows():
    return [
        (
            "public",
            table,
            column,
            data_type,
            is_nullable,
            default,
            identity,
            generation,
            "",
        )
        for table, definitions in EXPECTED_COLUMNS.items()
        for (
            column,
            data_type,
            is_nullable,
            default,
            identity,
            generation,
        ) in definitions
    ]


def expected_constraint_rows():
    return [
        ("public", "users", "p", True, False, False, ["id"], None, None, []),
        ("public", "users", "u", True, False, False, ["username"], None, None, []),
        ("public", "users", "u", True, False, False, ["email"], None, None, []),
        ("public", "login_attempts", "p", True, False, False, ["id"], None, None, []),
        ("public", "login_attempts", "f", True, False, False, ["user_id"], "public", "users", ["id"]),
        ("public", "password_reset_tokens", "p", True, False, False, ["id"], None, None, []),
        ("public", "password_reset_tokens", "u", True, False, False, ["token_hash"], None, None, []),
        ("public", "password_reset_tokens", "f", True, False, False, ["user_id"], "public", "users", ["id"]),
        ("public", "password_reset_requests", "p", True, False, False, ["id"], None, None, []),
        ("public", "ip_records", "p", True, False, False, ["id"], None, None, []),
        ("public", "ip_records", "u", True, False, False, ["user_id", "ip_address"], None, None, []),
        ("public", "ip_records", "f", True, False, False, ["user_id"], "public", "users", ["id"]),
        ("public", "activity_history", "p", True, False, False, ["id"], None, None, []),
        ("public", "activity_history", "f", True, False, False, ["user_id"], "public", "users", ["id"]),
        ("public", "bulk_reports", "p", True, False, False, ["id"], None, None, []),
        ("public", "bulk_reports", "f", True, False, False, ["user_id"], "public", "users", ["id"]),
    ]


class TestSQLitePostgresMigrationSafety(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.source = self.root / "source.db"
        self.db_patcher = patch.object(database, "DB_FILE", self.source)
        self.db_patcher.start()
        database.create_table()
        database.register_user("migration_user", "migration@example.com", "pw")
        user_id = database.get_user_id("migration_user")
        database.insert_ip("8.8.8.8", user_id, flagged=1)
        database.record_activity("8.8.8.8", "Flagged", user_id, "IPv4")

    def tearDown(self):
        self.db_patcher.stop()
        self.temp_dir.cleanup()

    def test_backup_is_unique_and_leaves_source_unchanged(self):
        source_hash = hashlib.sha256(self.source.read_bytes()).hexdigest()
        source_snapshot = read_sqlite_snapshot(self.source)

        first_backup = create_sqlite_backup(self.source, self.root / "backups")
        second_backup = create_sqlite_backup(self.source, self.root / "backups")

        self.assertNotEqual(first_backup, second_backup)
        self.assertTrue(first_backup.is_file())
        self.assertEqual(read_sqlite_snapshot(first_backup), source_snapshot)
        self.assertEqual(
            hashlib.sha256(self.source.read_bytes()).hexdigest(),
            source_hash
        )

    def test_empty_neon_target_is_safe_to_migrate(self):
        snapshot = read_sqlite_snapshot(self.source)
        target = FakeTargetConnection([])

        self.assertFalse(target_matches_snapshot(target, snapshot))

    def test_unexpected_neon_table_is_refused(self):
        snapshot = read_sqlite_snapshot(self.source)
        target = FakeTargetConnection([("public", "unrelated_records")])

        with self.assertRaises(MigrationSafetyError):
            target_matches_snapshot(target, snapshot)

    def test_snapshot_contains_all_expected_tables(self):
        snapshot = read_sqlite_snapshot(self.source)

        self.assertEqual(tuple(snapshot), TABLES)
        self.assertEqual(len(snapshot["users"]["rows"]), 1)
        self.assertEqual(len(snapshot["ip_records"]["rows"]), 1)

    def test_schema_verification_accepts_expected_columns_and_constraints(self):
        connection = FakeCatalogConnection([
            ("all", expected_column_rows()),
            ("all", expected_constraint_rows()),
        ])

        self.assertTrue(target_schema_matches(connection))

    def test_schema_verification_rejects_missing_constraint(self):
        connection = FakeCatalogConnection([
            ("all", expected_column_rows()),
            ("all", []),
        ])

        with self.assertRaises(MigrationSafetyError):
            target_schema_matches(connection)

    def test_schema_verification_rejects_unexpected_constraint(self):
        unexpected_constraints = (
            ("public", "users", "c", True, False, False, ["id"], None, None, []),
            expected_constraint_rows()[0],
        )
        for extra_constraint in unexpected_constraints:
            with self.subTest(extra_constraint=extra_constraint):
                constraints = expected_constraint_rows()
                constraints.append(extra_constraint)
                connection = FakeCatalogConnection([
                    ("all", expected_column_rows()),
                    ("all", constraints),
                ])

                with self.assertRaises(MigrationSafetyError):
                    target_schema_matches(connection)

    def test_schema_verification_rejects_non_public_columns(self):
        columns = expected_column_rows()
        columns[0] = ("other_schema",) + columns[0][1:]
        connection = FakeCatalogConnection([
            ("all", columns),
        ])

        with self.assertRaises(MigrationSafetyError):
            target_schema_matches(connection)

    def test_schema_verification_rejects_foreign_key_outside_public(self):
        constraints = expected_constraint_rows()
        constraints[-1] = (
            "public",
            "bulk_reports",
            "f",
            True,
            False,
            False,
            ["user_id"],
            "other_schema",
            "users",
            ["id"],
        )
        connection = FakeCatalogConnection([
            ("all", expected_column_rows()),
            ("all", constraints),
        ])

        with self.assertRaises(MigrationSafetyError):
            target_schema_matches(connection)

    def test_schema_verification_rejects_unvalidated_foreign_key(self):
        constraints = expected_constraint_rows()
        foreign_key_index = next(
            index
            for index, row in enumerate(constraints)
            if row[2] == "f"
        )
        foreign_key = constraints[foreign_key_index]
        constraints[foreign_key_index] = (
            foreign_key[:3] + (False,) + foreign_key[4:]
        )
        connection = FakeCatalogConnection([
            ("all", expected_column_rows()),
            ("all", constraints),
        ])

        with self.assertRaises(MigrationSafetyError):
            target_schema_matches(connection)

    def test_schema_verification_rejects_deferrable_constraint(self):
        constraints = expected_constraint_rows()
        constraints[0] = constraints[0][:4] + (True,) + constraints[0][5:]
        connection = FakeCatalogConnection([
            ("all", expected_column_rows()),
            ("all", constraints),
        ])

        with self.assertRaises(MigrationSafetyError):
            target_schema_matches(connection)

    def test_sequence_verification_rejects_state_below_existing_ids(self):
        snapshot = read_sqlite_snapshot(self.source)
        responses = [
            ("one", ("public", "users_id_seq")),
            ("one", (0, True)),
            ("one", (1, 1, 1, 2147483647, 1, False)),
        ]
        connection = FakeCatalogConnection(responses)

        with self.assertRaises(MigrationSafetyError):
            target_sequences_match(connection, snapshot)

    def test_sequence_verification_rejects_cached_sequences(self):
        snapshot = read_sqlite_snapshot(self.source)
        connection = FakeCatalogConnection([
            ("one", ("public", "users_id_seq")),
            ("one", (100, True)),
            ("one", (1, 1, 1, 2147483647, 20, False)),
        ])

        with self.assertRaises(MigrationSafetyError):
            target_sequences_match(connection, snapshot)

    def test_sequence_verification_accepts_safe_sequence_states(self):
        snapshot = read_sqlite_snapshot(self.source)
        responses = []
        for table in TABLES:
            id_index = snapshot[table]["columns"].index("id")
            ids = [row[id_index] for row in snapshot[table]["rows"]]
            max_id = max(ids, default=0)
            responses.extend([
                ("one", ("public", f"{table}_id_seq")),
                ("one", (max(max_id + 3, 10), bool(ids))),
                ("one", (10, 3, 1, 2147483647, 1, False)),
            ])
        connection = FakeCatalogConnection(responses)

        self.assertTrue(target_sequences_match(connection, snapshot))

    def test_sequence_verification_rejects_unsafe_options(self):
        snapshot = read_sqlite_snapshot(self.source)
        unsafe_options = (
            (1, -1, 1, 2147483647, 1, False),
            (1, 1, 1, 2147483647, 1, True),
            (1, 1, -2147483649, 2147483647, 1, False),
        )
        for options in unsafe_options:
            with self.subTest(options=options):
                connection = FakeCatalogConnection([
                    ("one", ("public", "users_id_seq")),
                    ("one", (2, True)),
                    ("one", options),
                ])
                with self.assertRaises(MigrationSafetyError):
                    target_sequences_match(connection, snapshot)


if __name__ == "__main__":
    unittest.main()
