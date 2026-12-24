"""Lightweight local HTTP relay for fast iPhone Shortcuts via Tailscale Serve.

Listens on loopback (default 127.0.0.1:8765) so Tailscale Serve can proxy to it.
- POST /api/move?side=on|off|center (header X-Switch-Key: <SETUP_KEY>):
  Uses a cached ESP32 nonce to send a single POST /move with HTTP Basic Auth
  (auto-refreshing the nonce once if ESP32 restarted) and returns plain-text
  "200 ok" with no 303 redirect or HTML parsing overhead.
- All other paths (/, /nonce, /health, /move) are transparently forwarded to
  the ESP32 so existing Shortcuts and browser controls continue to work.
"""

from __future__ import annotations

import argparse
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
from datetime import datetime
import socket
import subprocess
import time
import threading
from urllib.parse import parse_qs, urlsplit

import requests
from requests.auth import HTTPBasicAuth, HTTPDigestAuth

_PASSWORD = re.compile(r"設定密碼\s*([0-9a-f]{24})")
_PLAIN_NONCE = re.compile(rb"[0-9a-f]{32}")
_VALID_SIDES = frozenset({"on", "off", "center"})
_PRIVATE_NETWORKS = tuple(
    ipaddress.IPv4Network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
# 2026-12-05: 1.5 s aborted valid 2.5 s handshakes on this 2.4 GHz link.
# Use 4 s first (covers a single TCP SYN retransmit), then 6 s if still timed out.
_CONNECT_TIMEOUTS = (4.0, 6.0)
_READ_TIMEOUT = 10
_MAX_LOG_LINES = 500
_MAC = re.compile(r"\b([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\b")
_IPV4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
# 2026-12-10: a new router gave the ESP32 a new DHCP address (.114 -> .103) and every
# control path kept calling the old one. Find it again by its MAC address.
_ARP_SETTLE_S = 1.5


def normalize_mac(mac: str) -> str:
    return mac.strip().lower().replace("-", ":")


def parse_neighbors(text: str) -> dict[str, str]:
    """MAC -> IPv4 from `arp -a` (Windows/macOS) or `ip neigh` output."""
    found: dict[str, str] = {}
    for line in text.splitlines():
        ip = _IPV4.search(line)
        mac = _MAC.search(line)
        if ip and mac:
            found[normalize_mac(mac.group(1))] = ip.group(1)
    return found


def _local_addresses() -> set[str]:
    try:
        return {info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    except OSError:
        return set()


def unreachable_text(target: str) -> str:
    """2026-12-24: this computer fell back to the old router's Wi-Fi, not the ESP32's."""
    home = ipaddress.IPv4Network(f"{target}/24", strict=False)
    local = _local_addresses()
    if local and not any(ipaddress.IPv4Address(address) in home for address in local):
        return "電腦連到別的 Wi-Fi，找不到電燈；請把電腦切回電燈用的 Wi-Fi"
    return "esp32 unreachable"


def _scan_networks(near_ip: str) -> list[ipaddress.IPv4Network]:
    networks = [ipaddress.IPv4Network(f"{near_ip}/24", strict=False)]
    for address in sorted(_local_addresses()):
        ip = ipaddress.IPv4Address(address)
        if any(ip in net for net in _PRIVATE_NETWORKS):
            net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            if net not in networks:
                networks.append(net)
    return networks[:4]


def find_by_mac(mac: str, near_ip: str) -> str | None:
    """Find the device's current private IPv4 by MAC on this computer's /24 networks."""
    networks = _scan_networks(near_ip)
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
    ip = parse_neighbors(result.stdout.decode("ascii", errors="ignore")).get(normalize_mac(mac))
    if ip and any(ipaddress.IPv4Address(ip) in net for net in networks):
        return ip
    return None


def load_setup_key(credential_file: Path) -> str:
    text = credential_file.read_text(encoding="utf-8-sig")
    match = _PASSWORD.search(text)
    if not match:
        raise ValueError(f"Missing device setup key in {credential_file}")
    return match.group(1)


def validate_private_ipv4(address: str) -> str:
    ip = ipaddress.IPv4Address(address)
    if not any(ip in net for net in _PRIVATE_NETWORKS):
        raise ValueError(f"Target must be a private IPv4 address: {address}")
    return str(ip)


class WallSwitchClient:
    def __init__(
        self,
        target_ip: str,
        setup_key: str,
        mac: str | None = None,
        on_relocate=None,
    ) -> None:
        self.target_ip = validate_private_ipv4(target_ip)
        self.base_url = f"http://{self.target_ip}"
        self.mac = normalize_mac(mac) if mac else None
        self._on_relocate = on_relocate
        self.setup_key = setup_key
        self._basic = HTTPBasicAuth("light", setup_key)
        self._digest = HTTPDigestAuth("light", setup_key)
        self._lock = threading.Lock()
        self._nonce: str | None = None

    def verify_key(self, candidate: str | None) -> bool:
        return bool(candidate) and hmac.compare_digest(candidate, self.setup_key)

    def relocate(self) -> bool:
        """Look the ESP32 up by MAC. True only if it now answers at a different address."""
        if not self.mac:
            return False
        found = find_by_mac(self.mac, self.target_ip)
        if not found or found == self.target_ip:
            return False
        old = self.target_ip
        self.target_ip = validate_private_ipv4(found)
        self.base_url = f"http://{self.target_ip}"
        self._nonce = None
        if self._on_relocate:
            self._on_relocate(old, self.target_ip)
        return True

    def _new_session(self) -> requests.Session:
        session = requests.Session()
        session.trust_env = False
        return session

    def _fetch_nonce(self, session: requests.Session) -> str | None:
        timeout = (_CONNECT_TIMEOUTS[-1], _READ_TIMEOUT)
        resp = session.get(
            f"{self.base_url}/nonce",
            auth=self._basic,
            timeout=timeout,
            allow_redirects=False,
        )
        if resp.status_code == 401:
            resp = session.get(
                f"{self.base_url}/nonce",
                auth=self._digest,
                timeout=timeout,
                allow_redirects=False,
            )
        if resp.status_code != 200:
            return None
        match = _PLAIN_NONCE.fullmatch(resp.content.strip())
        if not match:
            return None
        return match.group(0).decode("ascii")

    def prewarm_nonce(self) -> None:
        with self._lock, self._new_session() as session:
            for _ in range(2):
                try:
                    nonce = self._fetch_nonce(session)
                    if nonce:
                        self._nonce = nonce
                    return
                except requests.ConnectionError:
                    if not self.relocate():
                        return
                except requests.RequestException:
                    return

    def _post_move(
        self, session: requests.Session, side: str, nonce: str
    ) -> requests.Response:
        # Retry only on ConnectTimeout: the TCP handshake never completed, so the
        # servo could not have moved yet.
        last_err: Exception | None = None
        for connect_timeout in _CONNECT_TIMEOUTS:
            try:
                return session.post(
                    f"{self.base_url}/move",
                    data={"side": side, "nonce": nonce},
                    auth=self._basic,
                    timeout=(connect_timeout, _READ_TIMEOUT),
                    allow_redirects=False,
                )
            except requests.ConnectTimeout as err:
                last_err = err
        assert last_err is not None
        raise last_err

    def move(self, side: str) -> tuple[int, str]:
        if side not in _VALID_SIDES:
            return 400, "invalid side"
        with self._lock:
            try:
                return self._move_once(side)
            except requests.ConnectionError:
                # Retrying is safe only at a different address: the old one never
                # reached the ESP32, so the servo cannot have moved.
                if not self.relocate():
                    return 502, unreachable_text(self.target_ip)
            try:
                return self._move_once(side)
            except requests.RequestException:
                return 502, unreachable_text(self.target_ip)

    def _move_once(self, side: str) -> tuple[int, str]:
        with self._new_session() as session:
            try:
                nonce = self._nonce
                if not nonce:
                    nonce = self._fetch_nonce(session)
                    if not nonce:
                        return 502, "failed to fetch nonce"
                    self._nonce = nonce

                resp = self._post_move(session, side, nonce)
                if resp.status_code == 403:
                    # ESP32 likely restarted and rotated controlNonce; refresh once.
                    self._nonce = None
                    fresh = self._fetch_nonce(session)
                    if not fresh:
                        return 502, "failed to refresh nonce"
                    self._nonce = fresh
                    resp = self._post_move(session, side, fresh)
            except requests.ConnectionError:
                raise
            except requests.RequestException:
                return 502, unreachable_text(self.target_ip)

            if resp.status_code in (200, 303):
                return 200, "ok"
            return 502, f"esp32 error ({resp.status_code})"

    def _unreachable_response(self) -> tuple[int, dict[str, str], bytes]:
        return 502, {"Content-Type": "text/plain; charset=utf-8"}, unreachable_text(self.target_ip).encode("utf-8")

    def proxy(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes | None,
    ) -> tuple[int, dict[str, str], bytes]:
        fwd_headers: dict[str, str] = {}
        for key in ("Authorization", "Content-Type", "Accept"):
            if key in headers:
                fwd_headers[key] = headers[key]
        resp = None
        for attempt in range(2):
            with self._new_session() as session:
                try:
                    resp = session.request(
                        method,
                        f"{self.base_url}{path}",
                        headers=fwd_headers,
                        data=body,
                        timeout=(_CONNECT_TIMEOUTS[-1], _READ_TIMEOUT),
                        allow_redirects=False,
                    )
                    break
                except requests.ConnectionError:
                    with self._lock:
                        if attempt or not self.relocate():
                            return self._unreachable_response()
                except requests.RequestException:
                    return self._unreachable_response()
        out_headers: dict[str, str] = {}
        for key in ("Content-Type", "Location", "WWW-Authenticate", "Cache-Control"):
            if key in resp.headers:
                out_headers[key] = resp.headers[key]
        return resp.status_code, out_headers, resp.content


def _extract_side(path: str, body: bytes) -> str:
    query = parse_qs(urlsplit(path).query)
    if "side" in query and query["side"]:
        return query["side"][0].strip()
    if body:
        form = parse_qs(body.decode("utf-8", errors="ignore"))
        if "side" in form and form["side"]:
            return form["side"][0].strip()
    return ""


def _append_log(log_file: Path | None, line: str) -> None:
    if not log_file:
        return
    try:
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        lines = log_file.read_text(encoding="utf-8").splitlines()
        if len(lines) > _MAX_LOG_LINES + 100:
            log_file.write_text("\n".join(lines[-_MAX_LOG_LINES:]) + "\n", encoding="utf-8")
    except OSError:
        pass


def make_handler(
    client: WallSwitchClient,
    log_file: Path | None = None,
    *,
    api_only: bool = False,
):
    class RelayHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _record(self, method: str, path: str, status: int, started: float) -> None:
            ms = int((time.perf_counter() - started) * 1000)
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            tag = "funnel" if api_only else "tailnet"
            _append_log(log_file, f"{ts} [{tag}] {method} {path} -> {status} ({ms}ms)")

        def _send_plain(self, status: int, text: str) -> None:
            payload = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)

        def _forward(self, method: str, body: bytes | None = None) -> None:
            started = time.perf_counter()
            in_headers = {k: v for k, v in self.headers.items()}
            status, headers, content = client.proxy(method, self.path, in_headers, body)
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Connection", "close")
            self.end_headers()
            if content:
                self.wfile.write(content)
            self._record(method, self.path, status, started)

        def do_GET(self) -> None:  # noqa: N802
            if api_only:
                started = time.perf_counter()
                self._send_plain(404, "not found")
                self._record("GET", self.path, 404, started)
                return
            self._forward("GET")

        def do_POST(self) -> None:  # noqa: N802
            started = time.perf_counter()
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            route = urlsplit(self.path).path.rstrip("/") or "/"
            if route in ("/api/move", "/wall-switch/api/move"):
                if not client.verify_key(self.headers.get("X-Switch-Key")):
                    self._send_plain(401, "unauthorized")
                    self._record("POST", self.path, 401, started)
                    return
                side = _extract_side(self.path, body)
                status, text = client.move(side)
                self._send_plain(status, text)
                self._record("POST", self.path, status, started)
                return
            if api_only:
                self._send_plain(404, "not found")
                self._record("POST", self.path, 404, started)
                return
            self._forward("POST", body)

    return RelayHandler


_SETTINGS_KEYS = {"host", "port", "public_port", "target", "mac", "credential_file", "log_file"}


def load_settings(path: Path) -> dict:
    """Options from relay/settings.json, so the autostart command stays short.

    Windows documents a 260-character limit for Run-key commands; the old
    347-character one left the relay off after the 2026-12-20 reboot.
    """
    if not path.is_file():
        return {}
    settings = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(settings, dict) or set(settings) - _SETTINGS_KEYS:
        raise ValueError(f"{path} may only contain: {', '.join(sorted(_SETTINGS_KEYS))}")
    return settings


def parse_args(argv: list[str] | None = None, settings_file: Path | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Fast local relay for ESP32 wall switch")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--public-port", type=int, default=8766)
    parser.add_argument("--target", default="192.168.1.114")
    parser.add_argument(
        "--mac",
        default=os.environ.get("WALL_SWITCH_MAC", ""),
        help="ESP32 Wi-Fi MAC; lets the relay find it again if the router changes its IP",
    )
    parser.add_argument(
        "--credential-file",
        default=os.environ.get("WALL_SWITCH_CREDENTIAL_FILE", ""),
    )
    parser.add_argument(
        "--log-file",
        default=str(Path(__file__).with_name("relay.log")),
    )
    parser.set_defaults(**load_settings(settings_file or Path(__file__).with_name("settings.json")))
    args = parser.parse_args(argv)
    if not args.credential_file:
        raise SystemExit("Missing --credential-file or WALL_SWITCH_CREDENTIAL_FILE")

    return args


def main() -> None:
    try:
        _run(parse_args())
    except (Exception, SystemExit) as error:
        # pythonw has no console: without this line a failed start leaves no trace.
        if not (isinstance(error, SystemExit) and error.code in (0, None)):
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            _append_log(Path(__file__).with_name("relay.log"), f"{ts} relay stopped: {type(error).__name__}: {error}")
        raise


def _run(args: argparse.Namespace) -> None:
    setup_key = load_setup_key(Path(args.credential_file))
    log_file = Path(args.log_file) if args.log_file else None

    def note_relocation(old: str, new: str) -> None:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        _append_log(log_file, f"{ts} ESP32 address changed {old} -> {new} (found by MAC)")

    client = WallSwitchClient(args.target, setup_key, args.mac or None, note_relocation)
    threading.Thread(target=client.prewarm_nonce, daemon=True).start()
    server = ThreadingHTTPServer((args.host, args.port), make_handler(client, log_file))
    public_server = None
    if args.public_port > 0:
        public_server = ThreadingHTTPServer(
            (args.host, args.public_port),
            make_handler(client, log_file, api_only=True),
        )
        threading.Thread(target=public_server.serve_forever, daemon=True).start()
    _append_log(log_file, f"{datetime.now():%Y-%m-%d %H:%M:%S} relay started, target {args.target}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if public_server:
            public_server.shutdown()
            public_server.server_close()


if __name__ == "__main__":
    main()
