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
def relay_mod(monkeypatch):
    mod = runpy.run_path(str(RELAY_PATH))
    # Tests must not depend on which network the machine running them is on.
    monkeypatch.setitem(mod["unreachable_text"].__globals__, "_local_addresses", lambda: {"192.168.1.105"})
    return mod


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


# --- 2026-12-10: new router moved the ESP32 from .114 to .103 -----------------

def test_relay_parse_neighbors(relay_mod):
    text = "  192.168.1.103         3c-0d-0d-41-4e-74     dynamic\n  192.168.1.1  5c-f4-ab-96-a3-ae  dynamic"
    assert relay_mod["parse_neighbors"](text)["3c:0d:0d:41:4e:74"] == "192.168.1.103"


class _MovedSession:
    def __init__(self, calls):
        self.calls = calls

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def _check(self, url):
        if "192.168.1.114" in url:
            raise requests.ConnectTimeout("old address")

    def get(self, url, **kw):
        self.calls.append(("GET", url))
        self._check(url)
        return FakeResp(200, b"1" * 32)

    def post(self, url, data=None, **kw):
        self.calls.append(("POST", url))
        self._check(url)
        return FakeResp(303, headers={"Location": "/?moved=1"})

    def request(self, method, url, **kw):
        self.calls.append((method, url))
        self._check(url)
        return FakeResp(200, b"ok", {"Content-Type": "text/plain"})


def _moved_client(relay_mod, monkeypatch, found="192.168.1.103"):
    moves = []
    client = relay_mod["WallSwitchClient"]("192.168.1.114", "a7" * 12, "3C-0D-0D-41-4E-74",
                                           lambda old, new: moves.append((old, new)))
    monkeypatch.setitem(relay_mod["WallSwitchClient"].relocate.__globals__, "find_by_mac",
                        lambda mac, near: found)
    calls = []
    monkeypatch.setattr(client, "_new_session", lambda: _MovedSession(calls))
    return client, calls, moves


def test_move_finds_esp32_by_mac_after_address_change(relay_mod, monkeypatch):
    client, calls, moves = _moved_client(relay_mod, monkeypatch)
    assert client.move("on") == (200, "ok")
    assert moves == [("192.168.1.114", "192.168.1.103")]
    assert calls[-2:] == [("GET", "http://192.168.1.103/nonce"), ("POST", "http://192.168.1.103/move")]
    assert not any(c[0] == "POST" and "114" in c[1] for c in calls)


def test_move_not_resent_when_address_unchanged(relay_mod, monkeypatch):
    client, calls, moves = _moved_client(relay_mod, monkeypatch, found="192.168.1.114")
    client._nonce = "1" * 32
    assert client.move("off") == (502, "esp32 unreachable")
    assert moves == []
    # POST tried with the two connect timeouts only; never re-sent after lookup.
    assert len([c for c in calls if c[0] == "POST"]) == len(relay_mod["_CONNECT_TIMEOUTS"])


def test_proxy_follows_new_address(relay_mod, monkeypatch):
    client, calls, _ = _moved_client(relay_mod, monkeypatch)
    status, _, body = client.proxy("GET", "/health", {}, None)
    assert status == 200 and calls[-1] == ("GET", "http://192.168.1.103/health")


def test_relay_without_mac_never_scans(relay_mod, monkeypatch):
    client = relay_mod["WallSwitchClient"]("192.168.1.114", "a8" * 12)
    monkeypatch.setitem(client.relocate.__globals__, "find_by_mac",
                        lambda *a: pytest.fail("scanned without --mac"))
    assert client.relocate() is False


def test_settings_file_replaces_command_line(relay_mod, tmp_path):
    """2026-12-20: a 347-character Run command did not start after a reboot (limit 260)."""
    settings = tmp_path / "settings.json"
    settings.write_text(
        '{"target": "192.168.50.95", "mac": "aa:bb:cc:dd:ee:ff", "credential_file": "C:/x/cred.txt"}',
        encoding="utf-8-sig",
    )
    args = relay_mod["parse_args"]([], settings)
    assert (args.target, args.mac, args.credential_file) == ("192.168.50.95", "aa:bb:cc:dd:ee:ff", "C:/x/cred.txt")
    assert (args.host, args.port, args.public_port) == ("127.0.0.1", 8765, 8766)
    assert relay_mod["parse_args"](["--target", "192.168.1.9"], settings).target == "192.168.1.9"


def test_settings_file_rejects_unknown_keys(relay_mod, tmp_path):
    settings = tmp_path / "settings.json"
    settings.write_text('{"tarqet": "192.168.50.95"}', encoding="utf-8")
    with pytest.raises(ValueError):
        relay_mod["load_settings"](settings)
    assert relay_mod["load_settings"](tmp_path / "missing.json") == {}


def test_example_settings_are_valid(relay_mod):
    example = ROOT / "relay" / "settings.example.json"
    assert {"target", "mac", "credential_file"} <= set(relay_mod["load_settings"](example))


def test_failed_start_is_logged(relay_mod, monkeypatch):
    lines = []
    main_globals = relay_mod["main"].__globals__

    def boom():
        raise SystemExit("Missing --credential-file")

    monkeypatch.setitem(main_globals, "parse_args", boom)
    monkeypatch.setitem(main_globals, "_append_log", lambda path, line: lines.append(line))
    with pytest.raises(SystemExit):
        relay_mod["main"]()
    assert len(lines) == 1 and "relay stopped: SystemExit: Missing --credential-file" in lines[0]


@pytest.mark.parametrize("local, wrong_wifi", [
    ({"192.168.2.104", "100.89.0.1"}, True),   # fell back to another router's Wi-Fi
    ({"192.168.1.104", "10.2.0.2"}, False),    # right Wi-Fi with a VPN on top
    (set(), False),                            # cannot tell
])
def test_unreachable_names_the_wrong_wifi(relay_mod, monkeypatch, local, wrong_wifi):
    """2026-12-24: the computer sat on the old router's Wi-Fi and the light looked broken."""
    monkeypatch.setitem(relay_mod["unreachable_text"].__globals__, "_local_addresses", lambda: local)
    client = relay_mod["WallSwitchClient"]("192.168.1.114", "b2" * 12)

    class Offline(_MovedSession):
        def get(self, url, **kw):
            raise requests.ConnectTimeout("timeout")

        def request(self, method, url, **kw):
            raise requests.ConnectTimeout("timeout")

    monkeypatch.setattr(client, "_new_session", lambda: Offline([]))
    status, text = client.move("on")
    assert status == 502 and ("別的 Wi-Fi" in text) is wrong_wifi
    status, headers, body = client.proxy("GET", "/health", {}, None)
    assert status == 502 and ("別的 Wi-Fi" in body.decode("utf-8")) is wrong_wifi
    assert "utf-8" in headers["Content-Type"]
