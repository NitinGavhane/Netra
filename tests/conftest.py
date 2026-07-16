"""
Shared pytest fixtures.

Provides an in-process HTTP server whose response body is produced by a
per-test callback, so detection modules can be exercised against realistic
HTTP traffic without any external network access or mocking library.
"""

from __future__ import annotations

import http.server
import socketserver
import threading
import urllib.parse
from typing import Callable, Dict, List

import pytest

# A response builder receives (path, query_params, headers) and returns the body.
ResponseFn = Callable[[str, Dict[str, List[str]], Dict[str, str]], str]


class _MockServer:
    def __init__(self):
        self.response_fn: ResponseFn = lambda path, params, headers: "<html>ok</html>"
        self._httpd = None
        self._thread = None
        self.port = 0

    def start(self):
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _respond(self):
                parsed = urllib.parse.urlparse(self.path)
                params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                headers = {k: v for k, v in self.headers.items()}
                body = server.response_fn(parsed.path, params, headers).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = _respond
            do_POST = _respond

        class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        self._httpd = ThreadingServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def url(self, path: str = "/") -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def stop(self):
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()


@pytest.fixture
def mock_server():
    server = _MockServer()
    server.start()
    yield server
    server.stop()


@pytest.fixture
def config():
    return {
        "general": {
            "name": "Netra Test",
            "version": "1.0.0",
            "max_threads": 4,
            "request_timeout": 5,
            "user_agent": "NetraTest/1.0",
        },
        "scanning": {"scan_types": ["sql", "xss", "ssrf"]},
        "modules": {"nuclei": {"templates_path": None}},
    }
