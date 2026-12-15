import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

os.environ.setdefault("FLASK_SECRET_KEY", "test-only-flask-secret")
os.environ.setdefault("FLASK_TESTING", "true")

import ip_checker.database as database

_test_database_dir = tempfile.TemporaryDirectory()
_database_patcher = patch.object(
    database,
    "DB_FILE",
    Path(_test_database_dir.name) / "test_ip_records.db"
)
_database_patcher.start()

import app as app_module


class TestAbuseIPDBOffline(unittest.TestCase):

    def test_reputation_lookup_uses_mocked_response(self):
        response = Mock()
        response.json.return_value = {
            "data": {
                "ipAddress": "203.0.113.8",
                "abuseConfidenceScore": 12,
                "countryCode": "US",
                "isp": "Example ISP",
                "totalReports": 7,
                "numDistinctUsers": 3,
            }
        }

        with patch.object(app_module, "ABUSEIPDB_API_KEY", "offline-test-key"):
            with patch.object(
                app_module.requests, "get", return_value=response
            ) as api_get:
                result = app_module.check_ip_reputation("203.0.113.8")

        self.assertEqual(result["abuseConfidenceScore"], 12)
        api_get.assert_called_once()
        self.assertEqual(
            api_get.call_args.args[0],
            "https://api.abuseipdb.com/api/v2/check"
        )

    def test_missing_api_key_skips_the_request(self):
        with patch.object(app_module, "ABUSEIPDB_API_KEY", None):
            with patch.object(app_module.requests, "get") as api_get:
                result = app_module.check_ip_reputation("203.0.113.8")

        self.assertIsNone(result)
        api_get.assert_not_called()


def tearDownModule():
    _database_patcher.stop()
    _test_database_dir.cleanup()


if __name__ == "__main__":
    unittest.main()
