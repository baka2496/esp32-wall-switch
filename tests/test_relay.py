"""Tests for the local Tailscale/iPhone Shortcut relay."""

from pathlib import Path
import runpy
import threading
import urllib.error
import urllib.request

import pytest
import requests

ROOT = Path(__file__).resolve().parents[1]
RELAY_PATH = ROOT / "relay" / "wall_switch_relay.py"


@pytest.fixture
def relay_mod():
    return runpy.run_path(str(RELAY_PATH))


class FakeResp:
    def __init__(self, status_code, content=b"", headers=None):
        self.status_code = status_code
        self.content = content
        self.headers = headers or {}


def test_load_setup_key_and_private_ip_validation(relay_mod, tmp_path):
    cred = tmp_path / "cred.txt"
    cred.write_text("設定密碼　" + "a1" * 12 + "\n", encoding="utf-8-sig")
    assert relay_mod["load_setup_key"](cred) == "a1" * 12
    assert relay_mod["validate_private_ipv4"]("192.168.1.114") == "192.168.1.114"
    with pytest.raises(ValueError):
        relay_mod["validate_private_ipv4"]("8.8.8.8")


def test_move_uses_cached_nonce_and_refreshes_on_403(relay_mod, monkeypatch):
    client = relay_mod["WallSwitchClient"]("192.168.1.114", "b2" * 12)
    calls = []
    get_queue = [FakeResp(200, b"1" * 32), FakeResp(200, b"2" * 32)]
    post_queue = [
        FakeResp(303, headers={"Location": "/?moved=1"}),
        FakeResp(403, b"stale"),
        FakeResp(303, headers={"Location": "/?moved=1"}),
    ]

    class FakeSession:
        trust_env = True

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url, **kw):
            calls.append(("GET", url))
            return get_queue.pop(0)

        def post(self, url, data=None, **kw):
            calls.append(("POST", url, data["side"], data["nonce"]))
            return post_queue.pop(0)

    monkeypatch.setattr(client, "_new_session", lambda: FakeSession())

    # First move fetches nonce once and posts.
    assert client.move("on") == (200, "ok")
    assert calls == [
        ("GET", "http://192.168.1.114/nonce"),
        ("POST", "http://192.168.1.114/move", "on", "1" * 32),
    ]

    # Second move uses cached nonce, hits 403 (ESP32 rebooted), refreshes once, succeeds.
    calls.clear()
    assert client.move("off") == (200, "ok")
    assert calls == [
        ("POST", "http://192.168.1.114/move", "off", "1" * 32),
        ("GET", "http://192.168.1.114/nonce"),
        ("POST", "http://192.168.1.114/move", "off", "2" * 32),
    ]


def test_http_handler_auth_and_validation(relay_mod, monkeypatch):
    client = relay_mod["WallSwitchClient"]("192.168.1.114", "c3" * 12)
    moved = []
    monkeypatch.setattr(client, "move", lambda side: (moved.append(side) or (200, "ok")))

    server = relay_mod["ThreadingHTTPServer"](("127.0.0.1", 0), relay_mod["make_handler"](client))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # Missing key -> 401
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/move?side=on", method="POST")
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req)
        assert exc.value.code == 401
        assert moved == []

        # Valid key -> 200 ok
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/move?side=on",
            method="POST",
            headers={"X-Switch-Key": "c3" * 12},
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            assert resp.read() == b"ok"
        assert moved == ["on"]
    finally:
        server.shutdown()
        server.server_close()


def test_move_rejects_invalid_side(relay_mod):
    client = relay_mod["WallSwitchClient"]("192.168.1.114", "d4" * 12)
    assert client.move("toggle") == (400, "invalid side")


def test_move_handles_network_error(relay_mod, monkeypatch):
    client = relay_mod["WallSwitchClient"]("192.168.1.114", "e5" * 12)

    class FailingSession:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url, **kw):
            raise requests.ConnectTimeout("timeout")

    monkeypatch.setattr(client, "_new_session", lambda: FailingSession())
    assert client.move("on") == (502, "esp32 unreachable")


def test_post_move_retries_only_on_connect_timeout(relay_mod, monkeypatch):
    client = relay_mod["WallSwitchClient"]("192.168.1.114", "f6" * 12)
    client._nonce = "9" * 32
    post_calls = []
    outcomes = [
        requests.ConnectTimeout("dropped syn"),
        FakeResp(303, headers={"Location": "/?moved=1"}),
    ]

    class Session:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, data=None, **kw):
            post_calls.append(data["side"])
            item = outcomes.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

    monkeypatch.setattr(client, "_new_session", lambda: Session())
    assert client.move("on") == (200, "ok")
    assert post_calls == ["on", "on"]
    # Regression guard (2026-12-05): 1.5 s aborted 2.5 s handshakes on this 2.4 GHz link.
    assert max(relay_mod["_CONNECT_TIMEOUTS"]) >= 4.0


def test_api_only_mode_blocks_non_api_routes(relay_mod, monkeypatch):
    client = relay_mod["WallSwitchClient"]("192.168.1.114", "1a" * 12)
    monkeypatch.setattr(client, "move", lambda side: (200, "ok"))

    server = relay_mod["ThreadingHTTPServer"](
        ("127.0.0.1", 0), relay_mod["make_handler"](client, api_only=True)
    )
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # GET /health must be 404 on api_only (Funnel) listener
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health")
        assert exc.value.code == 404

        # POST /api/move with valid key must succeed
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/move?side=on",
            method="POST",
            headers={"X-Switch-Key": "1a" * 12},
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            assert resp.read() == b"ok"
    finally:
        server.shutdown()
        server.server_close()
