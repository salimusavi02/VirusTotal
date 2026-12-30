import asyncio
import io
import os
import threading
import unittest
import traceback
import aiohttp
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from virustotal_core import (
    AnalysisState,
    MissingAPIKeyError,
    NormalizedReport,
    UploadResultUnknownError,
    VTAPIError,
    VTClient,
)


class Gate:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.calls = 0

    async def before_request(self):
        self.calls += 1
        if not self.allowed:
            raise RuntimeError("request denied")


class MockServer:
    def __init__(self, handler):
        self.handler = handler
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.host = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def make_handler(responder):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            pass

        def do_GET(self):
            responder(self, "GET")

        def do_POST(self):
            responder(self, "POST")

    return Handler


def json_response(handler, status, payload, headers=None):
    import json

    body = json.dumps(payload).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    for name, value in (headers or {}).items():
        handler.send_header(name, value)
    handler.end_headers()
    handler.wfile.write(body)


class VTClientTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.saved_key = os.environ.get("VT_API_KEY")
        os.environ["VT_API_KEY"] = "test-secret"

    async def asyncTearDown(self):
        if self.saved_key is None:
            os.environ.pop("VT_API_KEY", None)
        else:
            os.environ["VT_API_KEY"] = self.saved_key

    async def test_missing_env_key_is_safe(self):
        os.environ.pop("VT_API_KEY", None)
        with self.assertRaises(MissingAPIKeyError) as caught:
            VTClient.from_env(request_gate=Gate())
        text = str(caught.exception)
        self.assertIn("missing_api_key", text)
        self.assertNotIn("test-secret", text)

    async def test_lookup_404_returns_none(self):
        def respond(handler, method):
            json_response(handler, 404, {"error": {"code": "NotFoundError"}})

        server = MockServer(make_handler(respond))
        gate = Gate()
        try:
            async with VTClient.from_env(
                request_gate=gate,
                client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=host),
            ) as client:
                # The factory seam gets the test host, then fixed factory behavior
                # is validated separately; this is intentionally exercised by a
                # real vt.Client against the local server in all HTTP tests.
                client._api_host = server.host
                client._client = __import__("vt").Client("test-secret", host=server.host)
                result = await client.lookup_file("a" * 64)
            self.assertIsNone(result)
            self.assertEqual(gate.calls, 1)
        finally:
            await asyncio.sleep(0)
            server.close()

    async def test_report_404_remains_an_api_error(self):
        def respond(handler, method):
            json_response(handler, 404, {"error": {"code": "NotFoundError"}})

        server = MockServer(make_handler(respond))
        try:
            async with VTClient.from_env(
                request_gate=Gate(),
                client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=host),
            ) as client:
                client._api_host = server.host
                client._client = __import__("vt").Client("test-secret", host=server.host)
                with self.assertRaises(VTAPIError) as caught:
                    await client.get_file_report("b" * 64)
                self.assertEqual(caught.exception.status, 404)
                self.assertEqual(caught.exception.api_code, "NotFoundError")
        finally:
            server.close()

    async def test_analysis_statuses_are_mapped_and_unknown_status_fails(self):
        cases = [
            ("queued", AnalysisState.QUEUED),
            ("in-progress", AnalysisState.IN_PROGRESS),
            ("completed", AnalysisState.COMPLETED),
            ("failed", AnalysisState.FAILED),
        ]
        for remote, expected in cases:
            def respond(handler, method, remote=remote):
                json_response(handler, 200, {"data": {"attributes": {"status": remote}}})

            server = MockServer(make_handler(respond))
            try:
                async with VTClient.from_env(
                    request_gate=Gate(),
                    client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=server.host),
                ) as client:
                    status = await client.get_analysis("analysis-id")
                    self.assertEqual(status.status, expected)
            finally:
                server.close()

        def unknown(handler, method):
            json_response(handler, 200, {"data": {"attributes": {"status": "mystery"}}})

        unknown_server = MockServer(make_handler(unknown))
        try:
            async with VTClient.from_env(
                request_gate=Gate(),
                client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=unknown_server.host),
            ) as client:
                with self.assertRaises(VTAPIError) as caught:
                    await client.get_analysis("analysis-id")
                self.assertEqual(caught.exception.api_code, "api_error")
        finally:
            unknown_server.close()

    async def test_report_normalization_preserves_nulls_and_verdict(self):
        def respond(handler, method):
            payload = {
                "data": {
                    "attributes": {
                        "md5": "c" * 32,
                        "sha1": "d" * 40,
                        "sha256": "e" * 64,
                        "meaningful_name": "sample.bin",
                        "size": 123,
                        "type_description": None,
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 0,
                            "undetected": 0,
                            "harmless": 0,
                            "timeout": None,
                            "confirmed-timeout": None,
                            "failure": None,
                        },
                    }
                }
            }
            json_response(handler, 200, payload)

        server = MockServer(make_handler(respond))
        try:
            async with VTClient.from_env(
                request_gate=Gate(),
                client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=server.host),
            ) as client:
                report = await client.get_file_report("e" * 64)
            self.assertIsInstance(report, NormalizedReport)
            self.assertEqual(report.verdict, "clean")
            self.assertIsNone(report.file.mime_type)
            self.assertEqual(report.statistics["malicious"], 0)
            self.assertEqual(
                set(report.statistics),
                {"malicious", "suspicious", "harmless", "undetected"},
            )
            self.assertEqual(report.statistics["suspicious"], 0)
            self.assertEqual(report.statistics["harmless"], 0)
            self.assertEqual(report.statistics["undetected"], 0)
        finally:
            server.close()

    async def test_missing_report_statistics_are_nullable_schema_object(self):
        def respond(handler, method):
            json_response(handler, 200, {
                "data": {
                    "attributes": {
                        "md5": "c" * 32,
                        "sha1": "d" * 40,
                        "sha256": "e" * 64,
                        "meaningful_name": "sample.bin",
                        "size": 123,
                        "type_description": "test",
                    }
                }
            })

        server = MockServer(make_handler(respond))
        try:
            async with VTClient.from_env(
                request_gate=Gate(),
                client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=server.host),
            ) as client:
                report = await client.get_file_report("e" * 64)
            self.assertEqual(
                report.statistics,
                {
                    "malicious": None,
                    "suspicious": None,
                    "harmless": None,
                    "undetected": None,
                },
            )
            self.assertEqual(report.verdict, "unknown")
        finally:
            server.close()

    async def test_malformed_report_fields_raise_safe_api_error(self):
        malformed_attributes = [
            {"md5": ["not", "a", "hash"], "sha1": "d" * 40, "sha256": "e" * 64},
            {"md5": "c" * 32, "sha1": "NOT-HEX", "sha256": "e" * 64},
            {"md5": "c" * 32, "sha1": "d" * 40, "sha256": {"raw": "secret"}},
            {"md5": "c" * 32, "sha1": "d" * 40, "sha256": "e" * 64, "meaningful_name": ["secret"]},
            {"md5": "c" * 32, "sha1": "d" * 40, "sha256": "e" * 64, "type_description": {"secret": "value"}},
            {"md5": "c" * 32, "sha1": "d" * 40, "sha256": "e" * 64, "size": -1},
        ]
        for attributes in malformed_attributes:
            def respond(handler, method, attributes=attributes):
                json_response(handler, 200, {"data": {"attributes": attributes}})

            server = MockServer(make_handler(respond))
            try:
                async with VTClient.from_env(
                    request_gate=Gate(),
                    client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=server.host),
                ) as client:
                    with self.assertRaises(VTAPIError) as caught:
                        await client.get_file_report(attributes.get("sha256") if isinstance(attributes.get("sha256"), str) else "e" * 64)
                    self.assertEqual(caught.exception.api_code, "api_error")
                    text = str(caught.exception) + repr(caught.exception)
                    self.assertNotIn("secret", text.lower())
                    self.assertNotIn("not-hex", text.lower())
            finally:
                server.close()

    async def test_retry_after_seconds_http_date_and_invalid_value(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        cases = [
            ("120", 120),
            ("not-a-delay", None),
        ]
        for value, wanted in cases:
            def respond(handler, method, value=value):
                json_response(handler, 429, {"error": {"code": "QuotaExceededError"}}, {"Retry-After": value})

            server = MockServer(make_handler(respond))
            try:
                async with VTClient.from_env(
                    request_gate=Gate(),
                    client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=server.host),
                ) as client:
                    with self.assertRaises(VTAPIError) as caught:
                        await client.lookup_file("f" * 64)
                    if isinstance(wanted, int) and wanted == 120:
                        self.assertEqual(caught.exception.retry_after, 120)
                    elif wanted is None:
                        self.assertIsNone(caught.exception.retry_after)
            finally:
                server.close()

    async def test_retry_after_http_date_is_asserted(self):
        before = datetime.now(timezone.utc).replace(microsecond=0)
        date_value = format_datetime(before + timedelta(seconds=180), usegmt=True)

        def respond(handler, method):
            json_response(
                handler,
                429,
                {"error": {"code": "QuotaExceededError"}},
                {"Retry-After": date_value},
            )

        server = MockServer(make_handler(respond))
        try:
            async with VTClient.from_env(
                request_gate=Gate(),
                client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=server.host),
            ) as client:
                with self.assertRaises(VTAPIError) as caught:
                    await client.lookup_file("f" * 64)
            retry_after = caught.exception.retry_after
            self.assertIsNotNone(retry_after)
            self.assertGreaterEqual(retry_after, 170)
            self.assertLessEqual(retry_after, 180)
        finally:
            server.close()

    async def test_untrusted_api_error_code_is_sanitized(self):
        secret = "https://signed.example/upload?token=raw-secret"

        def respond(handler, method):
            json_response(
                handler,
                400,
                {"error": {"code": secret}},
                {"Retry-After": "30"},
            )

        server = MockServer(make_handler(respond))
        try:
            async with VTClient.from_env(
                request_gate=Gate(),
                client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=server.host),
            ) as client:
                with self.assertRaises(VTAPIError) as caught:
                    await client.lookup_file("d" * 64)
            error = caught.exception
            self.assertEqual(error.api_code, "api_error")
            self.assertNotIn(secret, error.api_code)
            self.assertNotIn(secret, str(error))
            self.assertNotIn(secret, repr(error))
        finally:
            server.close()

    async def test_unhashable_api_error_code_is_sanitized(self):
        malformed_payloads = [
            {"error": {"code": ["raw-list-secret", {"nested": "value"}]}},
            {"error": {"code": {"raw": "dict-secret", "signed_url": "https://signed.example/secret"}}},
        ]
        for payload in malformed_payloads:
            malformed_code = payload["error"]["code"]
            direct_error = VTAPIError(400, malformed_code)
            self.assertEqual(direct_error.api_code, "api_error")
            self.assertNotIn(repr(malformed_code), str(direct_error))
            self.assertNotIn(repr(malformed_code), repr(direct_error))

        for payload in malformed_payloads:
            def respond(handler, method, payload=payload):
                json_response(handler, 400, payload)

            server = MockServer(make_handler(respond))
            try:
                async with VTClient.from_env(
                    request_gate=Gate(),
                    client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=server.host),
                ) as client:
                    with self.assertRaises(VTAPIError) as caught:
                        await client.lookup_file("9" * 64)
                error = caught.exception
                self.assertEqual(error.api_code, "api_error")
                repr_text = repr(error)
                text = str(error)
                self.assertNotIn("raw-list-secret", repr_text)
                self.assertNotIn("dict-secret", repr_text)
                self.assertNotIn("raw-list-secret", text)
                self.assertNotIn("dict-secret", text)
                self.assertNotIn("signed.example", repr_text)
                self.assertNotIn("signed.example", text)
                self.assertNotIn("raw-list-secret", repr(error.attributes if hasattr(error, "attributes") else error))
                self.assertNotIn("dict-secret", repr(error.attributes if hasattr(error, "attributes") else error))
            finally:
                server.close()

    async def test_malformed_response_is_a_safe_api_error(self):
        def respond(handler, method):
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", "12")
            handler.end_headers()
            handler.wfile.write(b"<html-secret")

        server = MockServer(make_handler(respond))
        try:
            async with VTClient.from_env(
                request_gate=Gate(),
                client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=server.host),
            ) as client:
                with self.assertRaises(VTAPIError) as caught:
                    await client.lookup_file("1" * 64)
                self.assertEqual(caught.exception.api_code, "api_error")
                self.assertNotIn("<html", str(caught.exception))
        finally:
            server.close()

    async def test_upload_uses_direct_endpoint_at_threshold(self):
        seen = {}

        def respond(handler, method):
            length = int(handler.headers.get("Content-Length", "0"))
            body = handler.rfile.read(length) if length else b""
            seen["path"] = handler.path
            seen["apikey"] = handler.headers.get("X-Apikey")
            json_response(handler, 200, {"data": {"id": "analysis-small", "attributes": {"status": "queued"}}})

        server = MockServer(make_handler(respond))
        try:
            gate = Gate()
            async with VTClient.from_env(
                request_gate=gate,
                client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=server.host),
            ) as client:
                status = await client.submit_file(io.BytesIO(b"x" * 32), size_bytes=32_000_000)
            self.assertEqual(seen["path"], "/api/v3/files")
            self.assertEqual(seen["apikey"], "test-secret")
            self.assertEqual(status.status, AnalysisState.QUEUED)
            self.assertEqual(gate.calls, 1)
        finally:
            server.close()

    async def test_direct_upload_5xx_is_unknown_and_not_retried(self):
        post_count = 0

        def respond(handler, method):
            nonlocal post_count
            post_count += 1
            length = int(handler.headers.get("Content-Length", "0"))
            if length:
                handler.rfile.read(length)
            json_response(handler, 503, {"error": {"code": "ServiceUnavailableError"}})

        server = MockServer(make_handler(respond))
        try:
            gate = Gate()
            async with VTClient.from_env(
                request_gate=gate,
                client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=server.host),
            ) as client:
                with self.assertRaises(UploadResultUnknownError):
                    await client.submit_file(io.BytesIO(b"x" * 32), size_bytes=32_000_000)
            self.assertEqual(post_count, 1)
            self.assertEqual(gate.calls, 1)
        finally:
            server.close()

    async def test_upload_uses_signed_endpoint_above_threshold_without_api_key(self):
        seen = {}
        signed = None

        def respond(handler, method):
            if handler.path == "/api/v3/files/upload_url":
                seen["target_apikey"] = handler.headers.get("X-Apikey")
                json_response(handler, 200, {"data": signed.host + "/signed"})
                return
            seen["path"] = handler.path
            seen["signed_apikey"] = handler.headers.get("X-Apikey")
            json_response(handler, 200, {"data": {"id": "analysis-large", "attributes": {"status": "queued"}}})

        server = MockServer(make_handler(respond))
        signed = MockServer(make_handler(respond))
        try:
            async with VTClient.from_env(
                request_gate=Gate(),
                client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=server.host),
            ) as client:
                client._signed_url_resolver = lambda: signed.host + "/signed"
                status = await client.submit_file(io.BytesIO(b"y"), size_bytes=32_000_001)
            self.assertEqual(seen.get("signed_apikey"), None)
            self.assertEqual(seen.get("target_apikey"), "test-secret")
            self.assertEqual(status.status, AnalysisState.QUEUED)
        finally:
            signed.close()
            server.close()

    async def test_request_gate_runs_before_each_http_attempt(self):
        gate = Gate()
        # Denial must happen before vt-py opens a socket.
        async with VTClient.from_env(
            request_gate=gate,
            client_factory=lambda apikey, host: __import__("vt").Client(apikey, host="http://127.0.0.1:1"),
        ) as client:
            pass
        gate.allowed = False
        client = VTClient.from_env(
            request_gate=gate,
            client_factory=lambda apikey, host: __import__("vt").Client(apikey, host="http://127.0.0.1:1"),
        )
        with self.assertRaises(RuntimeError):
            await client.lookup_file("2" * 64)
        self.assertEqual(gate.calls, 1)
        await client.close()

    async def test_ambiguous_upload_is_not_retried(self):
        post_count = 0

        def respond(handler, method):
            nonlocal post_count
            post_count += 1
            handler.close_connection = True
            handler.connection.shutdown(2)

        signed = MockServer(make_handler(respond))
        target_holder = {}

        def api_response(handler, method):
            if handler.path == "/api/v3/files/upload_url":
                json_response(handler, 200, {"data": signed.host + "/signed"})

        api = MockServer(make_handler(api_response))
        try:
            async with VTClient.from_env(
                request_gate=Gate(),
                client_factory=lambda apikey, host: __import__("vt").Client(apikey, host=api.host),
            ) as client:
                with self.assertRaises(UploadResultUnknownError):
                    await client.submit_file(io.BytesIO(b"z" * 33), size_bytes=32_000_001)
            self.assertEqual(post_count, 1)
        finally:
            api.close()
            signed.close()

    async def test_signed_upload_disables_redirects(self):
        class FakeResponse:
            status = 200

            async def json(self):
                return {"data": {"id": "analysis-large", "attributes": {"status": "queued"}}}

        class FakeSignedContext:
            async def __aenter__(self):
                return FakeResponse()

            async def __aexit__(self, exc_type, exc, tb):
                return None

        class FakeSignedSession:
            def __init__(self):
                self.allow_redirects = True

            def post(self, url, data=None, allow_redirects=object()):
                self.allow_redirects = allow_redirects
                return FakeSignedContext()

            async def close(self):
                return None

        class FakeVTClient:
            async def get_async(self, path, *args):
                class Response:
                    status = 200
                    headers = {}

                    async def json_async(self):
                        return {"data": "https://signed.example/upload"}

                return Response()

            async def close_async(self):
                return None

        fake_signed = FakeSignedSession()
        client = VTClient(
            "test-secret",
            Gate(),
            client_factory=lambda apikey, host: FakeVTClient(),
        )
        client._signed_session = fake_signed
        async with client:
            await client.submit_file(io.BytesIO(b"z"), size_bytes=32_000_001)
        self.assertFalse(fake_signed.allow_redirects)

    async def test_signed_upload_timeout_maps_to_unknown_without_retry(self):
        class FakeResponse:
            status = 200
            headers = {}

            async def json_async(self):
                return {"data": "https://signed.example/upload"}

        class FakeVTClient:
            async def get_async(self, path, *args):
                return FakeResponse()

            async def close_async(self):
                return None

        class TimeoutPost:
            async def __aenter__(self):
                raise aiohttp.ClientConnectionError(
                    "Connection failed for https://signed.example/upload?token=raw-secret"
                )

            async def __aexit__(self, exc_type, exc, tb):
                return None

        class FakeSignedSession:
            def __init__(self):
                self.post_count = 0
                self.allow_redirects = True

            def post(self, url, data=None, allow_redirects=object()):
                self.post_count += 1
                self.allow_redirects = allow_redirects
                return TimeoutPost()

            async def close(self):
                return None

        gate = Gate()
        fake_signed = FakeSignedSession()
        client = VTClient(
            "test-secret",
            gate,
            client_factory=lambda apikey, host: FakeVTClient(),
        )
        client._signed_session = fake_signed
        async with client:
            with self.assertRaises(UploadResultUnknownError) as caught:
                await client.submit_file(io.BytesIO(b"z"), size_bytes=32_000_001)

        self.assertEqual(fake_signed.post_count, 1)
        self.assertFalse(fake_signed.allow_redirects)
        self.assertEqual(gate.calls, 2)
        formatted = "".join(traceback.format_exception(caught.exception))
        self.assertNotIn("signed.example", str(caught.exception))
        self.assertNotIn("raw-secret", formatted)
        self.assertIsNone(caught.exception.__cause__)

    async def test_sensitive_values_are_redacted_from_errors_and_repr(self):
        error = VTAPIError(429, "QuotaExceededError", 120)
        text = str(error)
        self.assertIn("429", text)
        self.assertIn("QuotaExceededError", text)
        self.assertNotIn("test-secret", text)
        self.assertNotIn("SIGNED_HOST", text)
        repr_text = repr(error)
        self.assertNotIn("test-secret", repr_text)
        self.assertNotIn("SIGNED_HOST", repr_text)


if __name__ == "__main__":
    unittest.main()
