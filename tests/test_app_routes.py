import os
import tempfile
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

import requests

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
database.create_table()

import app as app_module


def make_api_response(payload=None, status_code=200):
    response = Mock()
    if status_code >= 400:
        error = requests.HTTPError("simulated HTTP error")
        error.response = Mock(status_code=status_code)
        response.raise_for_status.side_effect = error
    response.json.return_value = payload
    return response


@contextmanager
def mock_route_dependencies(mock_template=True):
    defaults = {
        "get_activity_history": [],
        "get_all_records": [],
        "get_dashboard_stats": {},
        "get_flagged_ips": [],
    }

    with ExitStack() as stack:
        mocks = {}
        for name, value in defaults.items():
            mocks[name] = stack.enter_context(
                patch.object(app_module, name, return_value=value)
            )

        for name in ("insert_ip", "record_activity", "save_bulk_report"):
            mocks[name] = stack.enter_context(patch.object(app_module, name))

        if mock_template:
            stack.enter_context(
                patch.object(
                    app_module,
                    "render_template",
                    side_effect=lambda template, **context: context
                )
            )
        yield mocks


class TestIPCheckerRoutes(unittest.TestCase):

    def setUp(self):
        self.client = app_module.app.test_client()
        with self.client.session_transaction() as session:
            session["user_id"] = 17

    def test_health_endpoint_returns_json_status(self):
        response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"status": "ok"})

    def test_dashboard_get_has_no_asn_data_without_single_ip_result(self):
        with mock_route_dependencies():
            response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.json["asn_data"])
        self.assertFalse(response.json["asn_unavailable"])

    def test_single_ip_route_passes_abuseipdb_data_after_redirect(self):
        reputation_data = {
            "ipAddress": "8.8.8.8",
            "abuseConfidenceScore": 12,
            "countryCode": "US",
            "isp": "Example ISP",
            "totalReports": 7,
            "numDistinctUsers": 3,
        }
        api_response = make_api_response({"data": reputation_data})

        with mock_route_dependencies():
            with patch.object(app_module, "ABUSEIPDB_API_KEY", "test-only-key"):
                with patch.object(
                    app_module, "get_asn_info", return_value={"asn": "15169"}
                ):
                    with patch.object(
                        app_module.requests, "get", return_value=api_response
                    ) as api_get:
                        response = self.client.post(
                            "/",
                            data={"ip": "8.8.8.8"},
                            follow_redirects=True
                        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["reputation_data"], reputation_data)
        self.assertFalse(response.json["reputation_unavailable"])
        self.assertEqual(
            response.json["result"],
            "IP: 8.8.8.8 is a valid IP address. Version: IPv4"
        )
        api_get.assert_called_once()
        self.assertEqual(
            api_get.call_args.args[0],
            "https://api.abuseipdb.com/api/v2/check"
        )
        self.assertEqual(
            api_get.call_args.kwargs["params"],
            {"ipAddress": "8.8.8.8", "maxAgeInDays": 30}
        )
        self.assertEqual(api_get.call_args.kwargs["timeout"], 10)

    def test_single_ip_route_continues_when_abuseipdb_is_unavailable(self):
        for api_error in (
            requests.Timeout("request timed out"),
            requests.ConnectionError("service unavailable")
        ):
            with self.subTest(error=type(api_error).__name__):
                with mock_route_dependencies():
                    with patch.object(app_module, "get_asn_info", return_value=None):
                        with patch.object(
                            app_module.requests, "get", side_effect=api_error
                        ):
                            response = self.client.post(
                                "/",
                                data={"ip": "8.8.8.8"},
                                follow_redirects=True
                            )

                self.assertEqual(response.status_code, 200)
                self.assertIsNone(response.json["reputation_data"])
                self.assertTrue(response.json["reputation_unavailable"])
                self.assertTrue(response.json["asn_unavailable"])
                self.assertIn("valid IP address", response.json["result"])

    def test_api_wrappers_reject_malformed_and_empty_payloads(self):
        for function in (
            app_module.check_ip_reputation,
            app_module.get_asn_info
        ):
            for payload in (None, [], {}):
                with self.subTest(function=function.__name__, payload=payload):
                    with patch.object(
                        app_module.requests,
                        "get",
                        return_value=make_api_response(payload)
                    ):
                        result = function("8.8.8.8")

                    self.assertIsNone(result)

    def test_api_wrappers_reject_malformed_json(self):
        response = Mock()
        response.json.side_effect = ValueError("simulated invalid JSON")

        for function in (
            app_module.check_ip_reputation,
            app_module.get_asn_info
        ):
            with self.subTest(function=function.__name__):
                with patch.object(
                    app_module.requests, "get", return_value=response
                ):
                    result = function("8.8.8.8")

                self.assertIsNone(result)

    def test_api_wrappers_treat_http_errors_as_unavailable_data(self):
        for function in (
            app_module.check_ip_reputation,
            app_module.get_asn_info
        ):
            for status_code in (401, 404, 429, 503):
                with self.subTest(
                    function=function.__name__,
                    status_code=status_code
                ):
                    with patch.object(
                        app_module.requests,
                        "get",
                        return_value=make_api_response(status_code=status_code)
                    ):
                        result = function("8.8.8.8")

                    self.assertIsNone(result)

    def test_abuseipdb_skips_request_without_api_key(self):
        with patch.object(app_module, "ABUSEIPDB_API_KEY", None):
            with patch.object(app_module.requests, "get") as api_get:
                result = app_module.check_ip_reputation("8.8.8.8")

        self.assertIsNone(result)
        api_get.assert_not_called()

    def test_api_wrappers_ignore_incomplete_and_non_display_fields(self):
        with patch.object(
            app_module.requests,
            "get",
            return_value=make_api_response({"data": {"unrelated": "value"}})
        ):
            reputation_data = app_module.check_ip_reputation("8.8.8.8")

        with patch.object(
            app_module.requests,
            "get",
            return_value=make_api_response({"asn": [], "org_name": "Example ISP"})
        ):
            asn_data = app_module.get_asn_info("8.8.8.8")

        self.assertIsNone(reputation_data)
        self.assertEqual(
            asn_data,
            {"asn": None, "org_name": "Example ISP", "country": None}
        )

    def test_malformed_provider_data_does_not_break_ip_result(self):
        with mock_route_dependencies():
            with patch.object(app_module, "ABUSEIPDB_API_KEY", "offline-test-key"):
                with patch.object(
                    app_module.requests,
                    "get",
                    side_effect=[
                        make_api_response([]),
                        make_api_response({
                            "data": {"abuseConfidenceScore": 0}
                        }),
                    ]
                ):
                    response = self.client.post(
                        "/",
                        data={"ip": "8.8.8.8"},
                        follow_redirects=True
                    )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json["asn_unavailable"])
        self.assertFalse(response.json["reputation_unavailable"])
        self.assertEqual(
            response.json["reputation_data"]["abuseConfidenceScore"],
            0
        )

    def test_page_explains_when_optional_apis_are_unavailable(self):
        with mock_route_dependencies(mock_template=False):
            with patch.object(app_module, "get_asn_info", return_value=None):
                with patch.object(
                    app_module, "check_ip_reputation", return_value=None
                ):
                    response = self.client.post(
                        "/",
                        data={"ip": "8.8.8.8"},
                        follow_redirects=True
                    )

        body = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "AbuseIPDB reputation information is currently unavailable.",
            body
        )
        self.assertIn("Network information is currently unavailable.", body)

    def test_bulk_ip_post_keeps_existing_processing_path(self):
        with mock_route_dependencies() as mocks:
            with patch.object(app_module.requests, "get") as api_get:
                response = self.client.post("/", data={"ips": "8.8.8.8"})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json["bulk_results"],
            [{"ip": "8.8.8.8", "status": "Valid", "details": "IPv4"}]
        )
        mocks["insert_ip"].assert_called_once_with("8.8.8.8", 17)
        mocks["save_bulk_report"].assert_called_once()
        api_get.assert_not_called()


def tearDownModule():
    _database_patcher.stop()
    _test_database_dir.cleanup()
