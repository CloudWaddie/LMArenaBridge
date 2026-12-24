"""Regression tests: cloudscraper sessions must not leak their sockets.

Each cloudscraper call creates a requests Session with its own connection pool.
If the session is never closed, its socket fd stays open forever (the connection
shows up as CLOSED in lsof), so a long-running bridge accumulates thousands of
fds and eventually degrades. These tests pin the close on every call site.
"""

import gc
import json
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import cloudscraper
import pytest
import requests
from urllib3.response import HTTPHeaderDict

from src import main


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep test output quiet
        pass


def _socket_fd_count() -> int:
    fd_dir = "/dev/fd" if os.path.isdir("/dev/fd") else "/proc/self/fd"
    count = 0
    for entry in os.listdir(fd_dir):
        try:
            if stat.S_ISSOCK(os.fstat(int(entry)).st_mode):
                count += 1
        except (OSError, ValueError):
            continue
    return count


@pytest.fixture()
def local_origin():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_cloudscraper_request_releases_its_socket(local_origin):
    def call():
        response = main._cloudscraper_request(
            local_origin + "/",
            http_method="POST",
            payload={"x": 1},
            headers={},
            proxies=None,
        )
        # The response must stay usable after the session is closed.
        assert response.status_code == 200
        assert response.json() == {"ok": True}
        assert response.text
        del response

    # Warm up one-time runtime sockets, then require a flat count over many calls.
    for _ in range(3):
        call()
    gc.collect()
    baseline = _socket_fd_count()
    for _ in range(10):
        call()
    gc.collect()
    assert _socket_fd_count() <= baseline


class _FakeRaw:
    def __init__(self, set_cookies):
        self.headers = HTTPHeaderDict()
        for cookie in set_cookies:
            self.headers.add("Set-Cookie", cookie)


def _make_response(status_code: int, body: dict, set_cookies=()) -> requests.Response:
    response = requests.Response()
    response.status_code = status_code
    response._content = json.dumps(body).encode("utf-8")
    response.url = "https://arena.ai/nextjs-api/sign-in/email"
    response.raw = _FakeRaw(set_cookies)
    return response


async def test_email_signin_closes_its_scraper():
    closed = []

    class FakeScraper:
        def post(self, *args, **kwargs):
            return _make_response(401, {"success": False, "error": "nope"})

        def close(self):
            closed.append(True)

    with patch.object(cloudscraper, "create_scraper", return_value=FakeScraper()):
        got = await main.sign_in_arena_email_via_http("u@example.com", "pw", {})

    assert got is None
    assert closed, "sign-in scraper session was not closed"


async def test_lmarena_http_refresh_closes_its_scraper():
    closed = []

    class FakeScraper:
        proxies: dict = {}
        headers: dict = {}

        def get(self, *args, **kwargs):
            return _make_response(200, {})

        def close(self):
            closed.append(True)

    with patch.object(cloudscraper, "create_scraper", return_value=FakeScraper()):
        got = await main.refresh_arena_auth_token_via_lmarena_http("base64-abc", {})

    assert got is None
    assert closed, "refresh scraper session was not closed"
