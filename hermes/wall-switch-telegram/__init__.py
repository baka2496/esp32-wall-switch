import ipaddress
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from threading import Lock
import time

from dotenv import dotenv_values
from gateway.platforms.event import MessageType
import requests
from requests.auth import HTTPDigestAuth


_ACTIONS = {
    "on": "on",
    "off": "off",
    "status": "status",
    "開燈": "on",
    "關燈": "off",
    "狀態": "status",
}
_PLAIN_ACTIONS = {
    "開燈": "on",
    "开灯": "on",
    "打開燈": "on",
    "打开灯": "on",
    "把燈打開": "on",
    "把灯打开": "on",
    "關燈": "off",
    "关灯": "off",
    "關掉燈": "off",
    "关掉灯": "off",
    "把燈關掉": "off",
    "把灯关掉": "off",
    "狀態": "status",
    "状态": "status",
    "電燈狀態": "status",
    "电灯状态": "status",
}
_PLAIN_REQUEST = re.compile(
    r"(?:(?:請|请|麻煩|麻烦)你?[ \t]*)?"
    r"(?:(?:幫我|帮我)[ \t]*)?"
    r"(?P<phrase>[^\s。.!！]+)[ \t]*[。.!！]?"
)
_PRIVATE_NETWORKS = tuple(
    ipaddress.IPv4Network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_SETTINGS = Path(__file__).with_name("settings.json")
_NONCE = re.compile(rb"name='nonce' value='([0-9a-f]{32})'")
_PASSWORD = re.compile(r"^設定密碼　([0-9a-f]{24})$", re.MULTILINE)
_HEALTH = re.compile(rb"data-uptime='(\d+)' data-reset='([a-z]+)' data-rejoins='(\d+)'")
_OUTAGE = re.compile(rb"data-wifi-fail='([a-z-]+)' data-wifi-fails='(\d+)' data-offline-restarts='(\d+)'")
_WIFI_FAILS = {
    "no-ap": "找不到路由器（訊號太弱，或路由器的 2.4 GHz 沒開）",
    "auth": "路由器不接受密碼或驗證",
    "handshake": "和路由器交換密碼逾時（常見於訊號差或電源不穩）",
    "beacon": "突然收不到路由器訊號",
    "assoc": "路由器拒絕連線",
    "kicked": "被路由器踢掉",
}
_RESET_REASONS = {
    "power": "通電啟動",
    "brownout": "電壓不足",
    "restart": "斷線自動重開",
    "crash": "程式當機",
    "watchdog": "程式卡住被重開",
    "button": "按了重置鍵",
}
_GET_RETRYABLE = (
    requests.ConnectionError,
    requests.Timeout,
    requests.exceptions.ChunkedEncodingError,
)
# 2026-12-02: on a weak link the ESP32 took 8–9 s to accept a TCP connection, so a
# 3 s connect timeout gave up while it would still have answered. ~30 s worst case.
_GET_ATTEMPTS = 3
_GET_RETRY_DELAY = 1.0
_CONNECT_TIMEOUT = 10
_READ_TIMEOUT = 10
_PLAIN_NONCE = re.compile(rb"[0-9a-f]{32}")
_MAC = re.compile(r"\b([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\b")
_IPV4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
# 2026-12-10: a new router moved the ESP32 from .114 to .103 by DHCP. Find it by MAC.
_ARP_SETTLE_S = 1.5
_CONTROL_LOCK = Lock()
_DENIED = "請用已授權的 Telegram 帳號，在和機器人的私人聊天操作。"


def _read_settings():
    settings = json.loads(_SETTINGS.read_text(encoding="utf-8-sig"))
    if not all(isinstance(settings[key], str) and settings[key] for key in (
        "address", "credential_file", "telegram_env_file", "telegram_profile"
    )):
        raise ValueError("Invalid wall switch settings")
    return settings


def _allowed_sender(source, settings):
    env_file = Path(settings["telegram_env_file"])
    if not env_file.is_absolute():
        return False
    authorization_home = getattr(source, "_authorization_profile_home", None)
    if authorization_home is not None and Path(authorization_home).resolve() != env_file.parent.resolve():
        return False
    profile = source.profile
    if profile is None:
        from hermes_constants import get_hermes_home

        if env_file.parent.resolve() != get_hermes_home().resolve():
            return False
    elif profile != settings["telegram_profile"]:
        return False
    allowlist = dotenv_values(env_file, encoding="utf-8-sig", interpolate=False)
    allowed_ids = (allowlist.get("TELEGRAM_ALLOWED_USERS") or "").split(",")
    return str(source.user_id) in {user_id.strip() for user_id in allowed_ids}


def _private_ipv4(value):
    address = ipaddress.IPv4Address(value)
    if not any(address in network for network in _PRIVATE_NETWORKS):
        raise ValueError("Expected a private IPv4 address")
    return address


def _normalize_mac(mac):
    return mac.strip().lower().replace("-", ":")


def _parse_neighbors(text):
    """MAC -> IPv4 from `arp -a` (Windows/macOS) or `ip neigh` output."""
    found = {}
    for line in text.splitlines():
        ip = _IPV4.search(line)
        mac = _MAC.search(line)
        if ip and mac:
            found[_normalize_mac(mac.group(1))] = ip.group(1)
    return found


def _local_addresses():
    try:
        return {info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    except OSError:
        return set()


def _find_by_mac(mac, near):
    """The ESP32's current address on this computer's /24 networks, found by MAC."""
    networks = [ipaddress.IPv4Network(f"{near}/24", strict=False)]
    for value in sorted(_local_addresses()):
        ip = ipaddress.IPv4Address(value)
        net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
        if any(ip in private for private in _PRIVATE_NETWORKS) and net not in networks:
            networks.append(net)
    networks = networks[:4]
    # Any packet to a LAN address makes the OS resolve it with ARP; that fills the table.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for net in networks:
            for host in net.hosts():
                try:
                    sock.sendto(b"", (str(host), 9))
                except OSError:
                    pass
    time.sleep(_ARP_SETTLE_S)
    try:
        result = subprocess.run(["arp", "-a"], capture_output=True, timeout=10,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return None
    found = _parse_neighbors(result.stdout.decode("ascii", errors="ignore")).get(_normalize_mac(mac))
    if found and any(ipaddress.IPv4Address(found) in net for net in networks):
        return _private_ipv4(found)
    return None


def _save_address(address):
    settings = json.loads(_SETTINGS.read_text(encoding="utf-8-sig"))
    settings["address"] = str(address)
    _SETTINGS.write_text(json.dumps(settings, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _get_with_retry(session, url, timeout):
    """The response, or None if the ESP32 could not be reached."""
    for attempt in range(_GET_ATTEMPTS):
        try:
            return session.get(url, timeout=timeout, allow_redirects=False)
        except requests.RequestException as error:
            if attempt == _GET_ATTEMPTS - 1 or not isinstance(error, _GET_RETRYABLE):
                return None
            time.sleep(_GET_RETRY_DELAY)
    return None


def _switch_request(action, settings):
    address = _private_ipv4(settings["address"])
    credential_file = Path(settings["credential_file"])
    if not credential_file.is_absolute():
        raise ValueError("Expected an absolute credential path")
    password = _PASSWORD.search(credential_file.read_text(encoding="utf-8-sig"))
    if not password:
        raise ValueError("Missing device credential")
    timeout = (_CONNECT_TIMEOUT, _READ_TIMEOUT)
    # On/off only needs the 32-character nonce. /nonce is tiny, so it still gets through
    # when the full control page times out on a weak Wi-Fi link (2026-11-29).
    path = "/" if action == "status" else "/nonce"

    with _CONTROL_LOCK, requests.Session() as session:
        session.trust_env = False
        session.auth = HTTPDigestAuth("light", password.group(1))
        # Only the read-only GET is retried. ESP32 Wi-Fi can drop for a few seconds
        # while it rejoins the router, so keep trying for about 30 seconds.
        moved_note = ""
        page = _get_with_retry(session, f"http://{address}{path}", timeout)
        if page is None and settings.get("mac"):
            found = _find_by_mac(settings["mac"], address)
            if found and found != address:
                page = _get_with_retry(session, f"http://{found}{path}", timeout)
                if page is not None and page.status_code == 200:
                    _save_address(found)
                    moved_note = f"（ESP32 位址已從 {address} 自動更新為 {found}。）"
                    address = found
                else:
                    page = None
        if page is None:
            return _unreachable_reply(address)
        url = f"http://{address}"
        if page.status_code == 401:
            return "ESP32 拒絕登入。請確認電燈控制頁的設定密碼。"
        if action == "status":
            controls = (b"action='/move'", b"name='side' value='on'", b"name='side' value='off'")
            if page.status_code != 200 or not _NONCE.search(page.content) or not all(
                marker in page.content for marker in controls
            ):
                return f"ESP32 未提供電燈控制頁（HTTP {page.status_code}）。"
            return "ESP32 控制頁可以連線。" + _health_text(page.content) + "裝置沒有燈況感測器。" + moved_note
        nonce = _PLAIN_NONCE.fullmatch(page.content.strip())
        if page.status_code != 200 or not nonce:
            return f"ESP32 未提供操作憑證（HTTP {page.status_code}）。"

        request = session.prepare_request(requests.Request(
            "POST", f"{url}/move", data={"side": action, "nonce": nonce.group(0).decode("ascii")}
        ))
        if not request.headers.get("Authorization", "").startswith("Digest "):
            return "ESP32 控制頁未完成 Digest 驗證。"
        # The GET already authenticated. Do not let the Digest 401 hook resend a motion POST.
        request.hooks["response"] = []
        try:
            result = session.send(request, timeout=timeout, allow_redirects=False)
        except requests.RequestException:
            return "指令送出後未收到確認。請先確認燈和舵機的狀態。"
        if result.status_code != 303 or result.headers.get("Location") != "/?moved=1":
            return f"ESP32 未確認完成指令（HTTP {result.status_code}）。"
    label = {"on": "開燈", "off": "關燈"}[action]
    return f"ESP32 已完成{label}的舵機指令。裝置沒有燈況感測器。" + moved_note


def _router_reachable(address):
    """True if this computer can reach the home router (x.x.x.1 of the ESP32's /24)."""
    # Ping, not TCP: many home routers silently drop port 80 from the LAN.
    router = str(ipaddress.IPv4Address((int(address) & 0xFFFFFF00) | 1))
    command = ["ping", "-n", "1", "-w", "1500", router] if sys.platform == "win32"         else ["ping", "-c", "1", "-W", "2", router]
    try:
        result = subprocess.run(command, capture_output=True, timeout=5,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return True  # cannot tell; fall back to the ESP32-side hint
    # "TTL=" appears only in a real echo reply, not in "Destination host unreachable".
    return b"TTL=" in result.stdout.upper()


def _unreachable_reply(address):
    # 2026-11-13: Proton VPN blocked the whole home network on this computer,
    # which looked exactly like the ESP32 being offline.
    if not _router_reachable(address):
        # 2026-12-24: the computer had fallen back to the old router's Wi-Fi.
        home = ipaddress.IPv4Network(f"{address}/24", strict=False)
        local = _local_addresses()
        if local and not any(ipaddress.IPv4Address(value) in home for value in local):
            return ("連不到 ESP32，因為這台電腦連到別的 Wi-Fi 了，不是電燈用的那個。"
                    "請把電腦切回電燈用的 Wi-Fi 再試；ESP32 本身不一定有問題。")
        return ("連不到 ESP32，而且這台電腦連家裡路由器也連不到，問題在電腦這邊，不是 ESP32。"
                "最常見是 VPN（例如 Proton VPN）擋住區域網路，請先把 VPN 斷線再試。")
    return ("目前連不到 ESP32 控制頁（重試約 30 秒仍失敗），但電腦連得到路由器。"
            "ESP32 斷線超過 2 分鐘會自己重開，請約 3 分鐘後再試；仍不行請確認 ESP32 有電。")


def _health_text(content):
    match = _HEALTH.search(content)
    if not match:
        return ""
    minutes = int(match.group(1)) // 60
    uptime = f"{minutes // 60} 小時 {minutes % 60} 分" if minutes >= 60 else f"{minutes} 分鐘"
    reason = _RESET_REASONS.get(match.group(2).decode("ascii"), "其他")
    text = f"已連續運作 {uptime}，上次啟動原因：{reason}，Wi‑Fi 重連 {int(match.group(3))} 次。"
    return text + _outage_text(content)


def _outage_text(content):
    match = _OUTAGE.search(content)
    if not match or (int(match.group(2)) == 0 and int(match.group(3)) == 0):
        return ""
    cause = _WIFI_FAILS.get(match.group(1).decode("ascii"), "其他")
    return (f"上次斷線的原因：{cause}；連回來之前失敗 {int(match.group(2))} 次、"
            f"自動重開 {int(match.group(3))} 次。")


def _is_telegram_private_sender(source):
    return (
        source is not None
        and getattr(source.platform, "value", source.platform) == "telegram"
        and source.chat_type == "dm"
        and not source.is_bot
        and re.fullmatch(r"[1-9][0-9]*", str(source.user_id)) is not None
        and str(source.chat_id) == str(source.user_id)
    )


def _rewrite_plain_text(event, **kwargs):
    if (
        event.message_type is not MessageType.TEXT
        or event.internal
        or not event.allow_gateway_control
        or event.media_urls
        or event.edit_revision is not None
        or getattr(event.raw_message, "forward_origin", None) is not None
        or not _is_telegram_private_sender(event.source)
    ):
        return None
    match = _PLAIN_REQUEST.fullmatch(event.text.strip())
    action = _PLAIN_ACTIONS.get(match["phrase"]) if match else None
    if action is None:
        return None
    try:
        if _allowed_sender(event.source, _read_settings()):
            return {"action": "rewrite", "text": f"/light {action}"}
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        return None
    return None


def light_command(raw_args, *, source=None):
    if not _is_telegram_private_sender(source):
        return _DENIED
    try:
        settings = _read_settings()
        if not _allowed_sender(source, settings):
            return _DENIED
        action = _ACTIONS.get(raw_args.strip().lower())
        if action is None:
            return "用法 /light on、/light off 或 /light status。也可以用 開燈、關燈、狀態。"
        return _switch_request(action, settings)
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        return "電燈控制的本機設定無法讀取。請在電腦檢查外掛設定。"


def register(ctx):
    ctx.register_command("light", light_command, "控制家中的電燈", args_hint="on|off|status")
    ctx.register_hook("pre_gateway_dispatch", _rewrite_plain_text)
