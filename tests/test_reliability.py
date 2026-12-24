"""Regression checks for the "目前連不到 ESP32 控制頁" outage (2026-11-12).

Run:  python -m pytest tests  (needs `requests`; Hermes-only imports are stubbed)
"""
from pathlib import Path
import re
import runpy
import sys
import types

import pytest
import requests

ROOT = Path(__file__).resolve().parents[1]
FIRMWARE = ROOT / "firmware" / "WallSwitch" / "WallSwitch.ino"
PLUGIN = ROOT / "hermes" / "wall-switch-telegram" / "__init__.py"


def _load_plugin():
    for name in ("gateway", "gateway.platforms"):
        sys.modules.setdefault(name, types.ModuleType(name))
    event = types.ModuleType("gateway.platforms.event")
    event.MessageType = type("MessageType", (), {"TEXT": object()})
    sys.modules.setdefault("gateway.platforms.event", event)
    if "dotenv" not in sys.modules:
        try:
            import dotenv  # noqa: F401
        except ImportError:
            stub = types.ModuleType("dotenv")
            stub.dotenv_values = lambda *a, **k: {}
            sys.modules["dotenv"] = stub
    return runpy.run_path(str(PLUGIN))


# --- Firmware -----------------------------------------------------------------

def test_firmware_keeps_wifi_awake():
    """Wi-Fi modem sleep made the ESP32 miss Hermes requests. Must stay off."""
    source = FIRMWARE.read_text(encoding="utf-8")
    assert re.search(r"^\s*WiFi\.setSleep\(false\);", source, re.MULTILINE)
    # Must come after WiFi.mode(), otherwise the mode change resets it.
    assert source.index("WiFi.mode(WIFI_STA);\n  // Keep") < source.index("WiFi.setSleep(false);")


def test_firmware_servo_travel_matches_flashed_build():
    """2026-11-13: light-on at 1233 µs did not reach the switch, raised to 1180 µs.
    2026-12-06: user asked light-off to turn 5° further, 1767 -> 1822 µs (~11 µs per degree).
    Change only after re-testing on the wall."""
    source = FIRMWARE.read_text(encoding="utf-8")
    assert "OnPulseUs = 1180;" in source
    assert "OffPulseUs = 1822;" in source


# --- Plugin -------------------------------------------------------------------

PAGE = (b"<form action='/move'><input name='nonce' value='" + b"a" * 32 +
        b"'><button name='side' value='on'></button><button name='side' value='off'></button>")


class FakeResponse:
    def __init__(self, status, content=b"", headers=None):
        self.status_code, self.content, self.headers = status, content, headers or {}


@pytest.fixture
def plugin(tmp_path, monkeypatch):
    mod = _load_plugin()
    cred = tmp_path / "cred.txt"
    cred.write_text("設定密碼　" + "0" * 24 + "\n", encoding="utf-8")
    settings = {"address": "192.168.1.114", "credential_file": str(cred),
                "telegram_env_file": str(tmp_path / ".env"), "telegram_profile": "wall-switch"}
    monkeypatch.setattr(mod["time"], "sleep", lambda s: None)
    return mod, settings


def _fake_session(monkeypatch, get_results, post_results):
    calls = {"get": 0, "post": 0}

    class Session(requests.Session):
        def get(self, url, **kw):
            calls["get"] += 1
            result = get_results.pop(0)
            if isinstance(result, Exception):
                raise result
            return result

        def prepare_request(self, request):
            prepared = super().prepare_request(request)
            prepared.headers["Authorization"] = "Digest test"  # GET already authenticated
            return prepared

        def send(self, request, **kw):
            calls["post"] += 1
            result = post_results.pop(0)
            if isinstance(result, Exception):
                raise result
            return result

    monkeypatch.setattr(requests, "Session", Session)
    return calls


NONCE = FakeResponse(200, b"a" * 32)


def test_status_survives_short_wifi_drop(plugin, monkeypatch):
    mod, settings = plugin
    drop = requests.ConnectTimeout("asleep")
    calls = _fake_session(monkeypatch, [drop, drop, FakeResponse(200, PAGE)], [])
    assert mod["_switch_request"]("status", settings).startswith("ESP32 控制頁可以連線")
    assert calls["get"] == 3


def test_status_gives_up_after_retries(plugin, monkeypatch):
    mod, settings = plugin
    drop = requests.ConnectionError("offline")
    calls = _fake_session(monkeypatch, [drop] * 10, [])
    assert "連不到 ESP32" in mod["_switch_request"]("status", settings)
    assert calls["get"] == mod["_GET_ATTEMPTS"]
    # 2026-12-02: weak link needed 8–9 s to connect, so allow >= 9 s per try,
    # but keep the worst case short enough for a Telegram reply (~35 s).
    assert mod["_CONNECT_TIMEOUT"] >= 9
    worst = mod["_GET_ATTEMPTS"] * mod["_CONNECT_TIMEOUT"] + (mod["_GET_ATTEMPTS"] - 1) * mod["_GET_RETRY_DELAY"]
    assert worst <= 35


def test_motion_uses_small_nonce_endpoint(plugin, monkeypatch):
    """2026-11-29: the full page timed out on a weak link while /nonce still answered."""
    mod, settings = plugin
    urls = []

    class Session(requests.Session):
        def get(self, url, **kw):
            urls.append(url)
            return NONCE

        def prepare_request(self, request):
            prepared = super().prepare_request(request)
            prepared.headers["Authorization"] = "Digest test"
            return prepared

        def send(self, request, **kw):
            assert b"nonce=" + b"a" * 32 in request.body.encode() if isinstance(request.body, str) else request.body
            return FakeResponse(303, headers={"Location": "/?moved=1"})

    monkeypatch.setattr(requests, "Session", Session)
    assert "已完成開燈" in mod["_switch_request"]("on", settings)
    assert urls == ["http://192.168.1.114/nonce"]


def test_motion_rejects_bad_nonce_reply(plugin, monkeypatch):
    mod, settings = plugin
    calls = _fake_session(monkeypatch, [FakeResponse(200, b"<html>oops</html>")], [])
    assert "操作憑證" in mod["_switch_request"]("off", settings)
    assert calls["post"] == 0


def test_motion_post_is_never_retried(plugin, monkeypatch):
    """Retrying the POST could move the servo twice and flip the light back."""
    mod, settings = plugin
    calls = _fake_session(monkeypatch, [NONCE],
                          [requests.ConnectTimeout("lost reply"), FakeResponse(303, headers={"Location": "/?moved=1"})])
    reply = mod["_switch_request"]("on", settings)
    assert "未收到確認" in reply
    assert calls["post"] == 1


# --- Self-recovery (2026-11-13 outage: ESP32 dropped off Wi-Fi and stayed off) --

def _function_body(source, name):
    start = source.index(name)
    return source[start:source.index("\n}\n", start)]


def test_firmware_restarts_when_wifi_stays_down():
    source = FIRMWARE.read_text(encoding="utf-8")
    limit = int(re.search(r"OfflineRestartMs = (\d+);", source).group(1))
    assert 60_000 <= limit <= 180_000  # Telegram hint promises recovery within ~3 minutes.
    watch = _function_body(source, "void watchConnection()")
    assert 'restartWith("wifi-offline")' in watch
    assert "ESP.restart()" in _function_body(source, "void restartWith(")
    assert "!apActive" in watch  # never reboot while the setup hotspot is in use
    assert "watchConnection();" in _function_body(source, "void loop()")


# --- Degraded link (2026-11-29: "昨天連不上" — Wi-Fi stayed connected but lost
# pings and could not send the control page; the old check only handled full drops)

def test_firmware_rejoins_when_link_is_degraded():
    source = FIRMWARE.read_text(encoding="utf-8")
    assert "checkLink();" in _function_body(source, "void loop()")
    assert int(re.search(r"LinkCheckIntervalMs = (\d+);", source).group(1)) <= 60_000
    assert int(re.search(r"LinkBadLossPercent = (\d+);", source).group(1)) <= 40
    finish = _function_body(source, "void finishLinkProbe()")
    # A router that never answers ping must not cause endless rejoins/restarts.
    assert "!gatewayAnswered" in finish
    assert "rejoinBadLink();" in finish
    assert finish.index("restartWith(\"link-degraded\")") < finish.index("rejoinBadLink();")
    assert "esp_ping_delete_session(pingSession);" in finish  # no leaked ping sessions


def test_firmware_maintenance_restart_only_when_idle():
    source = FIRMWARE.read_text(encoding="utf-8")
    assert "checkMaintenance();" in _function_body(source, "void loop()")
    body = _function_body(source, "void checkMaintenance()")
    idle_guard = body.index("lastRequestMs < IdleBeforeRestartMs")
    assert idle_guard < body.index('restartWith("low-memory")')
    assert idle_guard < body.index('restartWith("daily")')
    assert "apActive" in body  # never during Wi-Fi setup
    assert "lastRequestMs = millis();" in _function_body(source, "bool allowControl()")


def test_firmware_health_endpoint_reports_restart_cause():
    source = FIRMWARE.read_text(encoding="utf-8")
    assert 'server.on("/health", HTTP_GET, handleHealth);' in _function_body(source, "void setup()")
    body = _function_body(source, "void handleHealth()")
    assert body.index("allowControl()") < body.index("server.send(")
    for field in ("last_restart=", "rssi=", "ping_loss=", "heap_block="):
        assert field in body
    assert "RTC_NOINIT_ATTR" in source  # cause survives ESP.restart()
    assert "loadRestartNote();" in _function_body(source, "void setup()")


def test_firmware_loop_watchdog_is_fed():
    source = FIRMWARE.read_text(encoding="utf-8")
    assert "esp_task_wdt_add(nullptr);" in _function_body(source, "void setup()")
    assert "esp_task_wdt_reset();" in _function_body(source, "void loop()")
    timeout = int(re.search(r"LoopWatchdogMs = (\d+);", source).group(1))
    assert timeout >= 15_000  # above the 5 s HTTP read plus the 0.75 s servo move


def test_firmware_serves_plain_nonce_for_shortcuts():
    """iPhone Shortcuts cannot read the hidden nonce from the HTML page (2026-11-14)."""
    source = FIRMWARE.read_text(encoding="utf-8")
    assert 'server.on("/nonce", HTTP_GET, handleNonce);' in _function_body(source, "void setup()")
    body = _function_body(source, "void handleNonce()")
    assert body.index("allowControl()") < body.index("server.send(")  # same LAN + password check first
    assert '"text/plain", controlNonce' in body


def test_firmware_fast_shortcut_api_endpoint():
    """2026-12-05: single-request POST /api/move for iPhone Shortcuts avoids /nonce,
    Digest 401 retry, 303 redirect, and HTML-to-rich-text parsing."""
    source = FIRMWARE.read_text(encoding="utf-8")
    setup = _function_body(source, "void setup()")
    assert 'server.on("/api/move", HTTP_POST, handleApiMove);' in setup
    assert '"X-Switch-Key"' in setup
    assert setup.index("server.collectHeaders(") < setup.index("server.begin();")

    auth = _function_body(source, "bool allowApiControl()")
    assert "lastRequestMs = millis();" in auth
    assert "WiFi.subnetMask()" in auth
    assert 'sameSecret(server.header("X-Switch-Key"), setupKey)' in auth

    handler = _function_body(source, "void handleApiMove()")
    assert handler.index("allowApiControl()") < handler.index("moveServo(")
    assert 'server.send(200, "text/plain", "ok")' in handler
    assert "303" not in handler


def test_firmware_health_markup_matches_plugin(plugin):
    """The firmware's health line must stay parseable by the plugin."""
    mod, _ = plugin
    source = FIRMWARE.read_text(encoding="utf-8")
    template = re.search(r'"(<p class=\'health\'[^"]+)"', source).group(1)
    sample = template.replace("%lu", "7380", 1).replace("%s", "brownout").replace("%lu", "2")
    text = mod["_health_text"](sample.encode())
    assert text == "已連續運作 2 小時 3 分，上次啟動原因：電壓不足，Wi‑Fi 重連 2 次。"
    for reason in re.findall(r'return "([a-z]+)";', _function_body(source, "const char *resetReasonName()")):
        assert reason == "other" or reason in mod["_RESET_REASONS"]


def test_status_reports_health(plugin, monkeypatch):
    mod, settings = plugin
    page = PAGE + b"<p class='health' data-uptime='300' data-reset='restart' data-rejoins='0'></p>"
    _fake_session(monkeypatch, [FakeResponse(200, page)], [])
    reply = mod["_switch_request"]("status", settings)
    assert "已連續運作 5 分鐘" in reply and "斷線自動重開" in reply


def test_firmware_records_why_wifi_failed():
    """2026-12-12: the switch was offline for hours and nothing said why."""
    source = FIRMWARE.read_text(encoding="utf-8")
    setup = _function_body(source, "void setup()")
    assert "WiFi.onEvent(onWifiDisconnected, ARDUINO_EVENT_WIFI_STA_DISCONNECTED);" in setup
    assert setup.index("loadWifiLog();") < setup.index("joinWifi();")
    for name in ("outageFails", "outageRestarts", "outageCode"):
        assert f"RTC_NOINIT_ATTR uint32_t {name};" in source  # kept across self-restarts
    handler = _function_body(source, "void onWifiDisconnected(arduino_event_id_t, arduino_event_info_t info)")
    assert handler.index("WIFI_REASON_ASSOC_LEAVE") < handler.index("outageFails = outageFails + 1;")
    watch = _function_body(source, "void watchConnection()")
    assert watch.index("outageRestarts = outageRestarts + 1;") < watch.index('restartWith("wifi-offline")')
    assert "closeOutage();" in _function_body(source, "void announceStation()")
    load = _function_body(source, "void loadWifiLog()")
    assert "wifiLogMagic != WifiLogMagic" in load and "outageFails = 0;" in load
    health = _function_body(source, "void handleHealth()")
    for field in ("wifi_fail=", "wifi_code=", "wifi_fails=", "offline_restarts="):
        assert field in health


def test_firmware_outage_markup_matches_plugin(plugin):
    mod, _ = plugin
    source = FIRMWARE.read_text(encoding="utf-8")
    template = re.search(r'"(<p class=\'outage\'[^"]+)"', source).group(1)
    sample = template.replace("%s", "no-ap").replace("%lu", "14", 1).replace("%lu", "5")
    assert mod["_outage_text"](sample.encode()) == (
        "上次斷線的原因：找不到路由器（訊號太弱，或路由器的 2.4 GHz 沒開）；連回來之前失敗 14 次、自動重開 5 次。"
    )
    names = re.findall(r'return "([a-z-]+)";', _function_body(source, "const char *wifiFailName(uint32_t code)"))
    assert {"no-ap", "auth", "handshake"} <= set(names)
    for name in names:
        assert name in ("none", "other") or name in mod["_WIFI_FAILS"]


def test_status_reports_last_outage_cause(plugin, monkeypatch):
    mod, settings = plugin
    page = PAGE + (b"<p class='health' data-uptime='300' data-reset='restart' data-rejoins='0'></p>"
                   b"<p class='outage' data-wifi-fail='handshake' data-wifi-fails='9' data-offline-restarts='3'></p>")
    _fake_session(monkeypatch, [FakeResponse(200, page)], [])
    reply = mod["_switch_request"]("status", settings)
    assert "上次斷線的原因：和路由器交換密碼逾時" in reply and "失敗 9 次、自動重開 3 次" in reply


def test_status_has_no_outage_line_without_outage(plugin, monkeypatch):
    mod, settings = plugin
    page = PAGE + (b"<p class='health' data-uptime='300' data-reset='power' data-rejoins='0'></p>"
                   b"<p class='outage' data-wifi-fail='none' data-wifi-fails='0' data-offline-restarts='0'></p>")
    _fake_session(monkeypatch, [FakeResponse(200, page)], [])
    assert "上次斷線" not in mod["_switch_request"]("status", settings)


def _fake_ping(monkeypatch, mod, stdout):
    calls = []

    def run(command, **kw):
        calls.append(command)
        return types.SimpleNamespace(stdout=stdout, returncode=0)

    monkeypatch.setattr(mod["subprocess"], "run", run)
    return calls


def test_unreachable_esp32_but_router_ok_mentions_self_restart(plugin, monkeypatch):
    mod, settings = plugin
    _fake_session(monkeypatch, [requests.ConnectionError("offline")] * 10, [])
    pings = _fake_ping(monkeypatch, mod, b"Reply from 192.168.1.1: bytes=32 time=3ms TTL=64")
    reply = mod["_switch_request"]("status", settings)
    assert "自己重開" in reply and "VPN" not in reply
    assert pings[0][-1] == "192.168.1.1"


def test_unreachable_router_blames_this_computer(plugin, monkeypatch):
    """2026-11-13: Proton VPN blocked the LAN; the reply must say so, not blame the ESP32."""
    mod, settings = plugin
    _fake_session(monkeypatch, [requests.ConnectionError("offline")] * 10, [])
    # Windows prints "unreachable" replies without TTL; that must count as no route.
    _fake_ping(monkeypatch, mod, b"Reply from 192.168.1.102: Destination host unreachable.")
    monkeypatch.setitem(mod["_unreachable_reply"].__globals__, "_local_addresses",
                        lambda: {"192.168.1.102", "10.2.0.2"})
    reply = mod["_switch_request"]("status", settings)
    assert "電腦" in reply and "VPN" in reply


def test_wrong_wifi_is_named_instead_of_vpn(plugin, monkeypatch):
    """2026-12-24: the computer fell back to the old router's Wi-Fi; VPN was the wrong advice."""
    mod, settings = plugin
    _fake_session(monkeypatch, [requests.ConnectionError("offline")] * 10, [])
    _fake_ping(monkeypatch, mod, b"Request timed out.")
    monkeypatch.setitem(mod["_unreachable_reply"].__globals__, "_local_addresses", lambda: {"192.168.2.104"})
    reply = mod["_switch_request"]("status", settings)
    assert "別的 Wi-Fi" in reply and "VPN" not in reply


# --- 2026-12-10: new router moved the ESP32 from .114 to .103 -----------------

ARP_WINDOWS = b"""
Interface: 192.168.1.105 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           5c-f4-ab-96-a3-ae     dynamic
  192.168.1.103         3c-0d-0d-41-4e-74     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
"""


def test_parse_neighbors_reads_windows_and_linux_tables(plugin):
    mod, _ = plugin
    table = mod["_parse_neighbors"](ARP_WINDOWS.decode())
    assert table["3c:0d:0d:41:4e:74"] == "192.168.1.103"
    linux = "192.168.1.103 dev wlan0 lladdr 3c:0d:0d:41:4e:74 REACHABLE"
    assert mod["_parse_neighbors"](linux)["3c:0d:0d:41:4e:74"] == "192.168.1.103"


def test_find_by_mac_uses_arp_table_and_stays_on_lan(plugin, monkeypatch):
    mod, _ = plugin
    sent = []

    class FakeSocket:
        def __init__(self, *a):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def sendto(self, data, target):
            sent.append(target[0])

    monkeypatch.setattr(mod["socket"], "socket", FakeSocket)
    monkeypatch.setattr(mod["socket"], "getaddrinfo", lambda *a: [])
    monkeypatch.setattr(mod["subprocess"], "run",
                        lambda *a, **k: types.SimpleNamespace(stdout=ARP_WINDOWS, returncode=0))
    found = mod["_find_by_mac"]("3C-0D-0D-41-4E-74", mod["_private_ipv4"]("192.168.1.114"))
    assert str(found) == "192.168.1.103"
    assert len(sent) == 254 and "192.168.1.103" in sent
    # A MAC seen only off this LAN is not used.
    assert mod["_find_by_mac"]("3c:0d:0d:41:4e:74", mod["_private_ipv4"]("10.0.0.5")) is None


def _moved_esp32(plugin, monkeypatch, tmp_path, new_reply, *, mac="3c:0d:0d:41:4e:74"):
    mod, settings = plugin
    g = mod["_switch_request"].__globals__
    settings_file = tmp_path / "settings.json"
    if mac:
        settings = dict(settings, mac=mac)
    settings_file.write_text(__import__("json").dumps(settings), encoding="utf-8")
    monkeypatch.setitem(g, "_SETTINGS", settings_file)
    lookups = []
    monkeypatch.setitem(g, "_find_by_mac", lambda m, near: lookups.append(m) or mod["_private_ipv4"]("192.168.1.103"))
    monkeypatch.setitem(g, "_router_reachable", lambda address: True)
    urls = []

    class Session(requests.Session):
        def get(self, url, **kw):
            urls.append(("GET", url))
            if "192.168.1.114" in url:
                raise requests.ConnectionError("old address")
            return new_reply

        def prepare_request(self, request):
            prepared = super().prepare_request(request)
            prepared.headers["Authorization"] = "Digest test"
            return prepared

        def send(self, request, **kw):
            urls.append(("POST", request.url))
            return FakeResponse(303, headers={"Location": "/?moved=1"})

    monkeypatch.setattr(requests, "Session", Session)
    return mod, settings, settings_file, urls, lookups


def test_status_finds_esp32_after_router_changes_its_address(plugin, monkeypatch, tmp_path):
    mod, settings, settings_file, urls, lookups = _moved_esp32(
        plugin, monkeypatch, tmp_path, FakeResponse(200, PAGE))
    reply = mod["_switch_request"]("status", settings)
    assert reply.startswith("ESP32 控制頁可以連線") and "自動更新為 192.168.1.103" in reply
    assert lookups == ["3c:0d:0d:41:4e:74"]
    assert urls[-1] == ("GET", "http://192.168.1.103/")
    saved = __import__("json").loads(settings_file.read_text(encoding="utf-8"))
    assert saved["address"] == "192.168.1.103" and saved["mac"] == "3c:0d:0d:41:4e:74"


def test_motion_goes_to_the_new_address(plugin, monkeypatch, tmp_path):
    mod, settings, _, urls, _ = _moved_esp32(plugin, monkeypatch, tmp_path, NONCE)
    reply = mod["_switch_request"]("on", settings)
    assert "已完成開燈" in reply
    assert [u for u in urls if u[0] == "POST"] == [("POST", "http://192.168.1.103/move")]


def test_other_device_at_found_address_is_not_saved(plugin, monkeypatch, tmp_path):
    mod, settings, settings_file, urls, _ = _moved_esp32(
        plugin, monkeypatch, tmp_path, FakeResponse(401))
    assert "連不到 ESP32" in mod["_switch_request"]("status", settings)
    assert "192.168.1.114" in settings_file.read_text(encoding="utf-8")


def test_no_lookup_without_mac_setting(plugin, monkeypatch, tmp_path):
    mod, settings, _, _, lookups = _moved_esp32(
        plugin, monkeypatch, tmp_path, FakeResponse(200, PAGE), mac=None)
    assert "連不到 ESP32" in mod["_switch_request"]("status", settings)
    assert lookups == []


def test_example_settings_document_mac():
    example = ROOT / "hermes" / "wall-switch-telegram" / "settings.example.json"
    assert "mac" in __import__("json").loads(example.read_text(encoding="utf-8"))
