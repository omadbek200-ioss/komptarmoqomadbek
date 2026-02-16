from __future__ import annotations

import hmac
import ipaddress
import json
import os
import queue
import re
import secrets
import socket
import sqlite3
import subprocess
import threading
import time
import ssl
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path
from typing import Any

from flask import Flask, Response, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

if "XDG_CACHE_HOME" not in os.environ:
    os.environ["XDG_CACHE_HOME"] = os.path.join(os.getcwd(), ".cache")
os.makedirs(os.environ["XDG_CACHE_HOME"], exist_ok=True)

from scapy.all import ARP, Ether, conf, srp  # type: ignore

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "change-this-secret-key")

DATA_DIR = Path("data")
SCAN_LOCK = threading.Lock()
SUBSCRIBERS: set[queue.Queue[str]] = set()
SCHEDULER_STOP = threading.Event()
SCHEDULER_THREAD: threading.Thread | None = None
DB_PATH: Path

OUI_VENDOR_MAP = {
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "F4:F5:D8": "Apple",
    "A4:B1:C1": "Apple",
    "3C:22:FB": "Apple",
    "2C:F0:5D": "Samsung",
    "D8:32:14": "Xiaomi",
    "44:65:0D": "Huawei",
    "40:4E:36": "TP-Link",
    "50:C7:BF": "TP-Link",
    "28:6C:07": "Google",
    "EC:FA:BC": "Google",
}
COMMON_PORTS = [22, 53, 80, 139, 443, 445, 554, 8080, 3389]

def _make_ssl_context() -> ssl.SSLContext:
    """
    Telegram/HTTPS can fail on some networks due to custom/enterprise proxies.
    Prefer explicit CA bundle if provided via env. Otherwise use certifi if available.
    """
    if os.getenv("SCANNER_TLS_INSECURE", "").strip() == "1":
        return ssl._create_unverified_context()
    cafile = os.getenv("SCANNER_CA_BUNDLE", "").strip() or os.getenv("SSL_CERT_FILE", "").strip()
    if cafile:
        return ssl.create_default_context(cafile=cafile)
    try:
        import certifi  # type: ignore

        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


HTTPS_CONTEXT = _make_ssl_context()


def now_ts() -> int:
    return int(time.time())


def resolve_db_path() -> Path:
    env_db = os.getenv("SCANNER_DB_PATH", "").strip()
    if env_db:
        return Path(env_db)
    primary = DATA_DIR / "scanner.db"
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with open(primary, "a", encoding="utf-8"):
            pass
        return primary
    except OSError:
        fallback = Path("scanner.local.db")
        with open(fallback, "a", encoding="utf-8"):
            pass
        return fallback


def db_connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def db_query(sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
    conn = db_connect()
    try:
        cur = conn.execute(sql, params)
        return cur.fetchall()
    finally:
        conn.close()


def db_execute(sql: str, params: tuple[Any, ...] = ()) -> int:
    conn = db_connect()
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def db_executescript(script: str) -> None:
    conn = db_connect()
    try:
        conn.executescript(script)
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    db_executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'viewer')),
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS api_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            token TEXT UNIQUE NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'viewer')),
            created_at INTEGER NOT NULL,
            last_used_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS scan_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scanned_at INTEGER NOT NULL,
            initiator TEXT NOT NULL,
            networks TEXT NOT NULL,
            total_count INTEGER NOT NULL,
            gateway_count INTEGER NOT NULL,
            duration_ms INTEGER NOT NULL,
            avg_latency_ms REAL,
            new_count INTEGER NOT NULL,
            lost_count INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS scan_devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
            ip TEXT NOT NULL,
            mac TEXT NOT NULL,
            hostname TEXT,
            vendor TEXT,
            device_type TEXT,
            ports TEXT,
            latency_ms REAL,
            risk_score INTEGER NOT NULL,
            risk_reason TEXT,
            is_gateway INTEGER NOT NULL,
            status_label TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS device_aliases (
            mac TEXT PRIMARY KEY,
            alias TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mac_policies (
            mac TEXT PRIMARY KEY,
            policy TEXT NOT NULL CHECK(policy IN ('allow', 'block')),
            note TEXT,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at INTEGER NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT
        );
        CREATE TABLE IF NOT EXISTS router_limits (
            ip TEXT PRIMARY KEY,
            mbps INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS device_phones (
            mac TEXT PRIMARY KEY,
            phone TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS device_alert_state (
            mac TEXT PRIMARY KEY,
            last_connected_alert_at INTEGER,
            last_disconnected_alert_at INTEGER
        );
        """
    )

    set_setting_default("scheduler_enabled", "0")
    set_setting_default("scheduler_interval_sec", "60")
    set_setting_default("scheduler_networks", "")
    set_setting_default("scan_timeout", "2")
    set_setting_default("scan_retries", "2")
    set_setting_default("scan_ports_enabled", "1")
    set_setting_default("router_provider", "none")
    set_setting_default("router_host", "")
    set_setting_default("router_port", "22")
    set_setting_default("router_user", "root")
    set_setting_default("router_ssh_key", "")
    set_setting_default("router_iface", "br-lan")
    set_setting_default("alert_webhook_url", "")
    set_setting_default("sms_provider", "none")
    set_setting_default("sms_admin_to", "")
    set_setting_default("twilio_account_sid", "")
    set_setting_default("twilio_auth_token", "")
    set_setting_default("twilio_from_number", "")
    set_setting_default("telegram_bot_token", "")
    set_setting_default("telegram_chat_id", "")

    admin_username = os.getenv("ADMIN_USERNAME", "admin")
    admin_password = os.getenv("ADMIN_PASSWORD", "admin123")
    rows = db_query("SELECT id FROM users WHERE username = ?", (admin_username,))
    if not rows:
        db_execute(
            "INSERT INTO users(username, password_hash, role, created_at) VALUES(?, ?, 'admin', ?)",
            (admin_username, generate_password_hash(admin_password), now_ts()),
        )

    viewer_username = os.getenv("VIEWER_USERNAME", "").strip()
    viewer_password = os.getenv("VIEWER_PASSWORD", "").strip()
    if viewer_username and viewer_password and not db_query("SELECT id FROM users WHERE username = ?", (viewer_username,)):
        db_execute(
            "INSERT INTO users(username, password_hash, role, created_at) VALUES(?, ?, 'viewer', ?)",
            (viewer_username, generate_password_hash(viewer_password), now_ts()),
        )


def set_setting_default(key: str, value: str) -> None:
    db_execute("INSERT OR IGNORE INTO settings(key, value) VALUES(?, ?)", (key, value))


def get_setting(key: str, default: str = "") -> str:
    rows = db_query("SELECT value FROM settings WHERE key = ?", (key,))
    return rows[0]["value"] if rows else default


def set_setting(key: str, value: str) -> None:
    db_execute("INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))


def log_audit(actor: str, action: str, details: str = "") -> None:
    db_execute(
        "INSERT INTO audit_logs(created_at, actor, action, details) VALUES(?, ?, ?, ?)",
        (now_ts(), actor, action, details),
    )


def is_valid_mac(mac: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac.lower()))


def is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def router_config() -> dict[str, str]:
    return {
        "provider": get_setting("router_provider", "none"),
        "host": get_setting("router_host", ""),
        "port": get_setting("router_port", "22"),
        "user": get_setting("router_user", "root"),
        "ssh_key": get_setting("router_ssh_key", ""),
        "iface": get_setting("router_iface", "br-lan"),
    }


def router_ready_or_error() -> tuple[bool, str]:
    cfg = router_config()
    if cfg["provider"] != "openwrt_ssh":
        return False, "Router provider openwrt_ssh qilib sozlanmagan."
    if not cfg["host"] or not cfg["user"]:
        return False, "Router host/user to'ldirilmagan."
    return True, ""


def sms_config() -> dict[str, str]:
    return {
        "provider": get_setting("sms_provider", "none"),
        "admin_to": get_setting("sms_admin_to", ""),
        "twilio_account_sid": get_setting("twilio_account_sid", ""),
        "twilio_auth_token": get_setting("twilio_auth_token", ""),
        "twilio_from_number": get_setting("twilio_from_number", ""),
    }


def send_sms_twilio(to_number: str, body: str) -> tuple[bool, str]:
    cfg = sms_config()
    sid = cfg["twilio_account_sid"].strip()
    token = cfg["twilio_auth_token"].strip()
    from_number = cfg["twilio_from_number"].strip()
    if not sid or not token or not from_number:
        return False, "Twilio config to'liq emas"
    if not to_number:
        return False, "To number yo'q"

    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
    data = urllib.parse.urlencode({"To": to_number, "From": from_number, "Body": body}).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    basic = f"{sid}:{token}".encode("utf-8")
    auth = "Basic " + (hmac.base64.b64encode(basic).decode("ascii") if hasattr(hmac, "base64") else "")
    # Fallback without relying on hmac.base64 (older confusion): import base64 locally.
    if not auth.strip() or auth.endswith(" "):
        import base64

        auth = "Basic " + base64.b64encode(basic).decode("ascii")
    req.add_header("Authorization", auth)
    req.add_header("Content-Type", "application/x-www-form-urlencoded")

    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            _ = resp.read()
        return True, "sent"
    except Exception as exc:
        return False, str(exc)


def send_sms(to_number: str, body: str) -> tuple[bool, str]:
    provider = get_setting("sms_provider", "none").strip()
    if provider != "twilio":
        return False, "SMS provider sozlanmagan"
    return send_sms_twilio(to_number, body)


def telegram_config() -> dict[str, str]:
    return {
        "bot_token": get_setting("telegram_bot_token", ""),
        "chat_id": get_setting("telegram_chat_id", ""),
    }


def is_valid_telegram_token(token: str) -> bool:
    token = token.strip()
    if not token or any(ch.isspace() for ch in token):
        return False
    return bool(re.fullmatch(r"\d{6,12}:[A-Za-z0-9_-]{20,}", token))


def is_valid_telegram_chat_id(chat_id: str) -> bool:
    chat_id = chat_id.strip()
    if not chat_id or any(ch.isspace() for ch in chat_id):
        return False
    return bool(re.fullmatch(r"-?\d{6,20}", chat_id))


def send_telegram_message(text: str) -> tuple[bool, str]:
    cfg = telegram_config()
    token = cfg["bot_token"].strip()
    chat_id = cfg["chat_id"].strip()
    if not token or not chat_id:
        return False, "Telegram config to'liq emas (bot_token/chat_id)"
    if not is_valid_telegram_token(token):
        return False, "Bot token noto'g'ri formatda. Faqat BotFather bergan tokenni kiriting (bo'sh joysiz)."
    if not is_valid_telegram_chat_id(chat_id):
        return False, "Chat ID noto'g'ri formatda. Masalan: 123456789 yoki -1001234567890"

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = urllib.parse.urlencode({"chat_id": chat_id, "text": text}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with urllib.request.urlopen(req, timeout=8, context=HTTPS_CONTEXT) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return False, raw[:240]
        if data.get("ok") is True:
            return True, "sent"
        return False, str(data.get("description", "telegram error"))
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
            return False, str(data.get("description", raw))[:240]
        except Exception:
            return False, str(exc)
    except Exception as exc:
        return False, str(exc)


def telegram_get_me() -> tuple[bool, dict[str, Any] | str]:
    cfg = telegram_config()
    token = cfg["bot_token"].strip()
    if not token:
        return False, "bot_token yo'q"
    if not is_valid_telegram_token(token):
        return False, "bot_token formati noto'g'ri"
    url = f"https://api.telegram.org/bot{token}/getMe"
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=8, context=HTTPS_CONTEXT) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        data = json.loads(raw)
        return (True, data) if data.get("ok") else (False, data.get("description", raw))
    except Exception as exc:
        return False, str(exc)


def get_phone_bindings() -> dict[str, str]:
    rows = db_query("SELECT mac, phone FROM device_phones")
    return {str(r["mac"]).lower(): str(r["phone"]) for r in rows}


def format_device_sms(device: dict[str, Any]) -> str:
    ip = device.get("ip", "?")
    mac = device.get("mac", "?")
    alias = device.get("alias") or "-"
    limit_row = db_query("SELECT mbps FROM router_limits WHERE ip = ?", (ip,))
    limit_txt = f"{int(limit_row[0]['mbps'])}Mbps" if limit_row else "belgilanmagan"
    return f"WiFi: qurilma ulandi. IP={ip} MAC={mac} ALIAS={alias}. Limit={limit_txt}."


def device_display_name(device: dict[str, Any]) -> str:
    alias = str(device.get("alias") or "").strip()
    if alias:
        return alias
    hostname = str(device.get("hostname") or "").strip()
    if hostname and hostname != "-":
        return hostname
    vendor = str(device.get("vendor") or "").strip()
    dtype = str(device.get("device_type") or "").strip()
    combo = " ".join(part for part in [vendor, dtype] if part)
    return combo or "Unknown"


def format_device_telegram(device: dict[str, Any]) -> str:
    ip = device.get("ip", "?")
    mac = device.get("mac", "?")
    name = device_display_name(device)
    vendor = device.get("vendor", "Unknown")
    dtype = device.get("device_type", "Unknown")
    risk = device.get("risk_level") or device.get("risk_score") or "-"
    policy = device.get("status_label", "normal")
    limit_row = db_query("SELECT mbps FROM router_limits WHERE ip = ?", (str(ip),))
    limit_txt = f"{int(limit_row[0]['mbps'])}Mbps" if limit_row else "belgilanmagan"
    return f"- {name}\n  IP: {ip}\n  MAC: {mac}\n  Type: {vendor} / {dtype}\n  Risk: {risk} | Policy: {policy}\n  Limit: {limit_txt}"


def _should_alert(mac: str, kind: str, window_sec: int = 600) -> bool:
    """
    Prevent repeating alerts for the same device if scans restart/lose state.
    kind: connected|disconnected
    """
    mac = mac.lower().strip()
    if not is_valid_mac(mac):
        return False
    row = db_query("SELECT last_connected_alert_at, last_disconnected_alert_at FROM device_alert_state WHERE mac = ?", (mac,))
    now = now_ts()
    if not row:
        db_execute("INSERT INTO device_alert_state(mac, last_connected_alert_at, last_disconnected_alert_at) VALUES(?, NULL, NULL)", (mac,))
        return True
    field = "last_connected_alert_at" if kind == "connected" else "last_disconnected_alert_at"
    last = row[0][field]
    if last is None:
        return True
    try:
        return (now - int(last)) >= window_sec
    except Exception:
        return True


def _mark_alerted(mac: str, kind: str) -> None:
    mac = mac.lower().strip()
    if not is_valid_mac(mac):
        return
    now = now_ts()
    if kind == "connected":
        db_execute(
            "INSERT INTO device_alert_state(mac, last_connected_alert_at, last_disconnected_alert_at) VALUES(?, ?, NULL) "
            "ON CONFLICT(mac) DO UPDATE SET last_connected_alert_at=excluded.last_connected_alert_at",
            (mac, now),
        )
    else:
        db_execute(
            "INSERT INTO device_alert_state(mac, last_connected_alert_at, last_disconnected_alert_at) VALUES(?, NULL, ?) "
            "ON CONFLICT(mac) DO UPDATE SET last_disconnected_alert_at=excluded.last_disconnected_alert_at",
            (mac, now),
        )


def run_router_ssh(command: str, timeout: int = 12) -> tuple[bool, str]:
    ok, err = router_ready_or_error()
    if not ok:
        return False, err
    cfg = router_config()
    args = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-p", cfg["port"]]
    if cfg["ssh_key"]:
        args.extend(["-i", cfg["ssh_key"]])
    args.append(f"{cfg['user']}@{cfg['host']}")
    args.append(command)
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except Exception as exc:
        return False, str(exc)
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout or "router command failed").strip()
    return True, (proc.stdout or "ok").strip()


def apply_openwrt_limit_rules() -> tuple[bool, str]:
    cfg = router_config()
    iface = cfg["iface"] or "br-lan"
    rows = db_query("SELECT ip, mbps FROM router_limits ORDER BY ip")
    commands = [
        f"tc qdisc replace dev {iface} root handle 1: htb default 30",
        f"tc class replace dev {iface} parent 1: classid 1:30 htb rate 1000mbit ceil 1000mbit",
    ]
    for idx, row in enumerate(rows, start=100):
        ip = str(row["ip"])
        mbps = int(row["mbps"])
        classid = idx
        commands.append(f"tc class replace dev {iface} parent 1: classid 1:{classid} htb rate {mbps}mbit ceil {mbps}mbit")
        commands.append(f"tc filter replace dev {iface} protocol ip parent 1: prio 1 u32 match ip src {ip}/32 flowid 1:{classid}")
        commands.append(f"tc filter replace dev {iface} protocol ip parent 1: prio 1 u32 match ip dst {ip}/32 flowid 1:{classid}")
    return run_router_ssh(" ; ".join(commands), timeout=20)


def get_default_network() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            local_ip = sock.getsockname()[0]
    except OSError:
        local_ip = "192.168.1.10"
    return str(ipaddress.ip_network(f"{local_ip}/24", strict=False))


def get_gateway_ip() -> str | None:
    try:
        gw_ip = conf.route.route("0.0.0.0")[2]
        if gw_ip and gw_ip != "0.0.0.0":
            return str(gw_ip)
    except Exception:
        return None
    return None


def resolve_hostname(ip: str) -> str | None:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return None


def guess_vendor(mac: str) -> str:
    return OUI_VENDOR_MAP.get(mac.upper()[0:8], "Unknown")


def scan_open_ports(ip: str, timeout: float = 0.22) -> list[int]:
    open_ports: list[int] = []
    for port in COMMON_PORTS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((ip, port)) == 0:
                open_ports.append(port)
        except Exception:
            pass
        finally:
            sock.close()
    return open_ports


def ping_latency_ms(ip: str) -> float | None:
    try:
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", "1000", ip],
            capture_output=True,
            text=True,
            timeout=2.5,
            check=False,
        )
        output = proc.stdout + proc.stderr
        marker = "time="
        if marker in output:
            tail = output.split(marker, 1)[1]
            raw = tail.split(" ", 1)[0].replace("ms", "")
            return round(float(raw), 2)
    except Exception:
        return None
    return None


def infer_os(open_ports: list[int], hostname: str | None) -> str:
    hn = (hostname or "").lower()
    if 3389 in open_ports:
        return "Windows-like"
    if 22 in open_ports and any(v in open_ports for v in [80, 443]):
        return "Linux/Unix-like"
    if "iphone" in hn or "android" in hn:
        return "Mobile"
    return "Unknown"


def guess_device_type(hostname: str | None, vendor: str, is_gateway: bool, open_ports: list[int]) -> str:
    if is_gateway:
        return "Router"
    h = (hostname or "").lower()
    if any(word in h for word in ["iphone", "android", "phone", "redmi"]):
        return "Phone"
    if any(word in h for word in ["macbook", "laptop", "desktop", "pc"]):
        return "Computer"
    if any(word in h for word in ["printer", "epson", "canon", "hp-"]):
        return "Printer"
    if any(word in h for word in ["tv", "chromecast", "roku"]):
        return "TV/Media"
    if any(word in h for word in ["cam", "camera", "cctv"]):
        return "Camera"
    if 554 in open_ports:
        return "Camera"
    if vendor in {"Apple", "Samsung", "Xiaomi", "Huawei"}:
        return "Phone"
    if vendor in {"TP-Link", "Google", "Raspberry Pi"}:
        return "IoT"
    return "Unknown"


def load_policies() -> dict[str, str]:
    rows = db_query("SELECT mac, policy FROM mac_policies")
    return {str(r["mac"]).lower(): str(r["policy"]) for r in rows}


def load_aliases() -> dict[str, str]:
    rows = db_query("SELECT mac, alias FROM device_aliases")
    return {str(r["mac"]).lower(): str(r["alias"]) for r in rows}


def calc_risk(device: dict[str, Any], known_before: set[str], policy: str) -> tuple[int, str, str]:
    """
    Simplified 3-level risk model for UI:
    - HIGH: blocked policy
    - MID: new device OR unknown vendor OR sensitive ports
    - LOW: otherwise
    """
    reasons: list[str] = []
    is_new = bool(known_before) and (device["mac"].lower() not in known_before)
    if is_new:
        reasons.append("new-device")
    if device["vendor"] == "Unknown":
        reasons.append("unknown-vendor")
    if any(p in device["ports"] for p in [3389, 445]):
        reasons.append("sensitive-ports")
    if policy == "block":
        return 90, "blocked-mac", "HIGH"
    if is_new or device["vendor"] == "Unknown" or any(p in device["ports"] for p in [3389, 445]):
        return 50, ", ".join(reasons) if reasons else "mid", "MID"
    return 10, "normal", "LOW"


def scan_one_network(network_cidr: str, timeout: int, retries: int, ports_enabled: bool) -> list[dict[str, Any]]:
    gateway_ip = get_gateway_ip()
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network_cidr)
    answered, _ = srp(packet, timeout=timeout, verbose=False, retry=max(retries - 1, 0))
    devices_map: dict[str, dict[str, Any]] = {}
    for _, response in answered:
        ip = str(response.psrc)
        mac = str(response.hwsrc).lower()
        hostname = resolve_hostname(ip)
        ports = scan_open_ports(ip) if ports_enabled else []
        device = {
            "ip": ip,
            "mac": mac,
            "hostname": hostname,
            "vendor": guess_vendor(mac),
            "ports": ports,
            "latency_ms": ping_latency_ms(ip),
            "is_gateway": ip == gateway_ip,
        }
        device["os_guess"] = infer_os(device["ports"], hostname)
        device["device_type"] = guess_device_type(hostname, device["vendor"], device["is_gateway"], ports)
        devices_map[mac] = device
    devices = list(devices_map.values())
    devices.sort(key=lambda item: ipaddress.ip_address(item["ip"]))
    return devices


def latest_known_macs() -> set[str]:
    rows = db_query(
        """
        SELECT mac FROM scan_devices
        WHERE scan_id = (SELECT id FROM scan_runs ORDER BY id DESC LIMIT 1)
        """
    )
    return {str(r["mac"]).lower() for r in rows}


def latest_devices() -> list[dict[str, Any]]:
    rows = db_query(
        """
        SELECT ip, mac, hostname, vendor, device_type, ports, latency_ms, risk_score, risk_reason, is_gateway, status_label
        FROM scan_devices
        WHERE scan_id = (SELECT id FROM scan_runs ORDER BY id DESC LIMIT 1)
        ORDER BY ip
        """
    )
    aliases = load_aliases()
    devices: list[dict[str, Any]] = []
    for r in rows:
        devices.append(
            {
                "ip": r["ip"],
                "mac": r["mac"],
                "hostname": r["hostname"],
                "vendor": r["vendor"],
                "device_type": r["device_type"],
                "ports": json.loads(r["ports"] or "[]"),
                "latency_ms": r["latency_ms"],
                "risk_score": r["risk_score"],
                "risk_reason": r["risk_reason"],
                "risk_level": "HIGH" if int(r["risk_score"] or 0) >= 70 else ("MID" if int(r["risk_score"] or 0) >= 40 else "LOW"),
                "is_gateway": bool(r["is_gateway"]),
                "status_label": r["status_label"],
                "alias": aliases.get(str(r["mac"]).lower(), ""),
            }
        )
    return devices


def perform_scan(network_inputs: list[str], timeout: int, retries: int, ports_enabled: bool, initiator: str) -> dict[str, Any]:
    valid_networks: list[str] = []
    for raw in network_inputs:
        clean = raw.strip()
        if not clean:
            continue
        valid_networks.append(str(ipaddress.ip_network(clean, strict=False)))
    if not valid_networks:
        valid_networks = [get_default_network()]

    started = time.time()
    policies = load_policies()
    aliases = load_aliases()
    known_before = latest_known_macs()
    all_devices: dict[str, dict[str, Any]] = {}

    for network in valid_networks:
        for device in scan_one_network(network, timeout, retries, ports_enabled):
            all_devices[device["mac"]] = device

    devices = list(all_devices.values())
    devices.sort(key=lambda item: ipaddress.ip_address(item["ip"]))

    previous = {d["mac"]: d for d in latest_devices()}
    current = {d["mac"]: d for d in devices}
    new_devices = [d for mac, d in current.items() if mac not in previous]
    lost_devices = [d for mac, d in previous.items() if mac not in current]

    gateway_count = sum(1 for d in devices if d["is_gateway"])
    latencies = [float(d["latency_ms"]) for d in devices if d["latency_ms"] is not None]
    avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else None

    for device in devices:
        policy = policies.get(device["mac"], "normal")
        score, reason, level = calc_risk(device, known_before, policy)
        device["risk_score"] = score
        device["risk_reason"] = reason
        device["risk_level"] = level
        device["status_label"] = policy
        device["alias"] = aliases.get(device["mac"], "")

    duration_ms = int((time.time() - started) * 1000)
    scan_id = db_execute(
        """
        INSERT INTO scan_runs(scanned_at, initiator, networks, total_count, gateway_count, duration_ms, avg_latency_ms, new_count, lost_count)
        VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            now_ts(),
            initiator,
            ", ".join(valid_networks),
            len(devices),
            gateway_count,
            duration_ms,
            avg_latency,
            len(new_devices),
            len(lost_devices),
        ),
    )
    for d in devices:
        db_execute(
            """
            INSERT INTO scan_devices(scan_id, ip, mac, hostname, vendor, device_type, ports, latency_ms, risk_score, risk_reason, is_gateway, status_label)
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                d["ip"],
                d["mac"],
                d["hostname"],
                d["vendor"],
                d["device_type"],
                json.dumps(d["ports"]),
                d["latency_ms"],
                d["risk_score"],
                d["risk_reason"],
                int(d["is_gateway"]),
                d["status_label"],
            ),
        )

    payload = {
        "ok": True,
        "scan_id": scan_id,
        "network": ", ".join(valid_networks),
        "count": len(devices),
        "gateway_count": gateway_count,
        "duration_ms": duration_ms,
        "avg_latency_ms": avg_latency,
        "scanned_at": now_ts(),
        "new_devices": new_devices,
        "lost_devices": lost_devices,
        "devices": devices,
    }
    notify_if_needed(payload)
    broadcast_event("scan_done", payload)
    log_audit(initiator, "scan", f"networks={payload['network']} count={payload['count']}")
    return payload


def notify_if_needed(scan_payload: dict[str, Any]) -> None:
    new_devices = scan_payload.get("new_devices", []) or []
    lost_devices = scan_payload.get("lost_devices", []) or []

    # Connected alerts (dedup)
    new_filtered = []
    for d in new_devices:
        mac = str(d.get("mac", "")).lower()
        if _should_alert(mac, "connected"):
            new_filtered.append(d)
            _mark_alerted(mac, "connected")

    # Disconnected alerts (dedup)
    lost_filtered = []
    for d in lost_devices:
        mac = str(d.get("mac", "")).lower()
        if _should_alert(mac, "disconnected"):
            lost_filtered.append(d)
            _mark_alerted(mac, "disconnected")

    if not new_filtered and not lost_filtered:
        return

    parts: list[str] = []
    if new_filtered:
        parts.append("Ulandi:\n" + "\n\n".join([format_device_telegram(d) for d in new_filtered[:8]]))
    if lost_filtered:
        parts.append("Uzildi:\n" + "\n\n".join([format_device_telegram(d) for d in lost_filtered[:8]]))
    msg = "\n\n".join(parts)

    db_execute("INSERT INTO audit_logs(created_at, actor, action, details) VALUES(?, 'system', 'alert', ?)", (now_ts(), msg))
    webhook = get_setting("alert_webhook_url", "").strip()
    if webhook:
        try:
            subprocess.run(
                [
                    "curl",
                    "-sS",
                    "-X",
                    "POST",
                    "-H",
                    "Content-Type: application/json",
                    "-d",
                    json.dumps({"text": msg}, ensure_ascii=False),
                    webhook,
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except Exception:
            pass

    # SMS alerts (opt-in): send only for "connected" events.
    cfg = sms_config()
    admin_to = cfg["admin_to"].strip()
    bindings = get_phone_bindings()
    for d in new_filtered[:8]:
        body = format_device_sms(d)
        if admin_to:
            ok, err = send_sms(admin_to, body)
            if ok:
                log_audit("system", "sms_admin", body)
            else:
                log_audit("system", "sms_admin_failed", err)
        mac = str(d.get("mac", "")).lower()
        to_number = bindings.get(mac, "").strip()
        if to_number:
            ok, err = send_sms(to_number, body)
            if ok:
                log_audit("system", "sms_device", f"{mac}->{to_number}")
            else:
                log_audit("system", "sms_device_failed", err)

    # Telegram alert (opt-in): send to configured bot/chat.
    ok, err = send_telegram_message(msg)
    if ok:
        log_audit("system", "telegram_alert", msg)
    else:
        # Don't spam logs if not configured.
        if "config" not in err.lower():
            log_audit("system", "telegram_alert_failed", err)


def broadcast_event(event_type: str, payload: dict[str, Any]) -> None:
    message = json.dumps({"event": event_type, "data": payload}, ensure_ascii=False)
    for q in list(SUBSCRIBERS):
        try:
            q.put_nowait(message)
        except Exception:
            pass


def get_actor() -> str:
    if g.get("token_name"):
        return f"token:{g.token_name}"
    return str(session.get("username", "anonymous"))


def current_role() -> str:
    if g.get("token_role"):
        return str(g.token_role)
    return str(session.get("role", "viewer"))


def require_admin() -> None:
    if current_role() != "admin":
        raise PermissionError("Bu amal faqat admin uchun.")


@app.before_request
def protect_routes():
    g.token_name = None
    g.token_role = None
    public_paths = {"/login"}
    if request.path in public_paths or request.path.startswith("/static/"):
        return None

    token = request.headers.get("X-API-Token", "").strip()
    if token and request.path.startswith("/api/external/"):
        rows = db_query("SELECT name, role FROM api_tokens WHERE token = ?", (token,))
        if rows:
            db_execute("UPDATE api_tokens SET last_used_at = ? WHERE token = ?", (now_ts(), token))
            g.token_name = rows[0]["name"]
            g.token_role = rows[0]["role"]
            return None
        return jsonify({"ok": False, "error": "Invalid API token"}), 401

    if session.get("authenticated"):
        return None

    if request.path.startswith("/api/"):
        return jsonify({"ok": False, "error": "Unauthorized. Avval login qiling."}), 401

    return redirect(url_for("login"))


@app.get("/")
def index() -> str:
    return render_template(
        "index.html",
        default_network=get_setting("scheduler_networks", get_default_network()) or get_default_network(),
        username=session.get("username", "user"),
        role=session.get("role", "viewer"),
        scheduler_enabled=get_setting("scheduler_enabled", "0"),
        scheduler_interval=get_setting("scheduler_interval_sec", "60"),
    )


@app.get("/history")
def history_page() -> str:
    return render_template(
        "history.html",
        username=session.get("username", "user"),
        role=session.get("role", "viewer"),
    )


@app.get("/login")
def login() -> str:
    if session.get("authenticated"):
        return redirect(url_for("index"))
    return render_template("login.html", error=None)


@app.post("/login")
def login_post():
    username = str(request.form.get("username", "")).strip()
    password = str(request.form.get("password", ""))
    rows = db_query("SELECT username, password_hash, role FROM users WHERE username = ?", (username,))
    if rows and check_password_hash(rows[0]["password_hash"], password):
        session["authenticated"] = True
        session["username"] = rows[0]["username"]
        session["role"] = rows[0]["role"]
        log_audit(username, "login", "success")
        return redirect(url_for("index"))
    log_audit(username or "unknown", "login", "failed")
    return render_template("login.html", error="Login yoki parol noto'g'ri"), 401


@app.get("/logout")
def logout():
    actor = str(session.get("username", "unknown"))
    session.clear()
    log_audit(actor, "logout", "")
    return redirect(url_for("login"))


@app.get("/api/stream")
def api_stream():
    q: queue.Queue[str] = queue.Queue()
    SUBSCRIBERS.add(q)

    def generate():
        try:
            while True:
                try:
                    msg = q.get(timeout=20)
                    yield f"data: {msg}\n\n"
                except queue.Empty:
                    yield "data: {\"event\":\"heartbeat\",\"data\":{}}\n\n"
        finally:
            SUBSCRIBERS.discard(q)

    return Response(generate(), mimetype="text/event-stream")


@app.get("/api/history")
def api_history():
    rows = db_query(
        """
        SELECT id, scanned_at, initiator, networks, total_count, gateway_count, duration_ms, avg_latency_ms, new_count, lost_count
        FROM scan_runs ORDER BY id DESC LIMIT 20
        """
    )
    history = [dict(r) for r in rows]
    return jsonify({"ok": True, "history": history})


@app.get("/api/trends")
def api_trends():
    rows = db_query(
        "SELECT scanned_at, total_count, new_count, lost_count, avg_latency_ms FROM scan_runs ORDER BY id DESC LIMIT 20"
    )
    ordered = list(reversed([dict(r) for r in rows]))
    return jsonify({"ok": True, "points": ordered})


@app.get("/api/inventory")
def api_inventory():
    return jsonify({"ok": True, "devices": latest_devices()})


@app.get("/api/policies")
def api_policies():
    rows = db_query("SELECT mac, policy, note, updated_at FROM mac_policies ORDER BY updated_at DESC")
    return jsonify({"ok": True, "items": [dict(r) for r in rows]})


@app.post("/api/alias")
def api_alias():
    data = request.get_json(silent=True) or {}
    mac = str(data.get("mac", "")).lower().strip()
    alias = str(data.get("alias", "")).strip()
    if not mac:
        return jsonify({"ok": False, "error": "MAC kerak"}), 400
    if alias:
        db_execute(
            "INSERT INTO device_aliases(mac, alias, updated_at) VALUES(?, ?, ?) ON CONFLICT(mac) DO UPDATE SET alias=excluded.alias, updated_at=excluded.updated_at",
            (mac, alias, now_ts()),
        )
    else:
        db_execute("DELETE FROM device_aliases WHERE mac = ?", (mac,))
    log_audit(get_actor(), "set_alias", f"{mac} => {alias}")
    return jsonify({"ok": True})


@app.post("/api/policy")
def api_policy():
    data = request.get_json(silent=True) or {}
    mac = str(data.get("mac", "")).lower().strip()
    policy = str(data.get("policy", "")).strip().lower()
    note = str(data.get("note", "")).strip()
    if policy not in {"allow", "block", "normal"}:
        return jsonify({"ok": False, "error": "policy allow/block/normal"}), 400
    if not mac:
        return jsonify({"ok": False, "error": "MAC kerak"}), 400
    if policy == "normal":
        db_execute("DELETE FROM mac_policies WHERE mac = ?", (mac,))
    else:
        db_execute(
            "INSERT INTO mac_policies(mac, policy, note, updated_at) VALUES(?, ?, ?, ?) ON CONFLICT(mac) DO UPDATE SET policy=excluded.policy, note=excluded.note, updated_at=excluded.updated_at",
            (mac, policy, note, now_ts()),
        )
    log_audit(get_actor(), "set_policy", f"{mac} => {policy}")
    return jsonify({"ok": True})


@app.get("/api/router/config")
def api_router_config_get():
    cfg = router_config()
    cfg["ssh_key"] = cfg["ssh_key"] or ""
    cfg["alert_webhook_url"] = get_setting("alert_webhook_url", "")
    return jsonify({"ok": True, "config": cfg})


@app.post("/api/router/config")
def api_router_config_set():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    data = request.get_json(silent=True) or {}
    provider = str(data.get("provider", "none")).strip()
    if provider not in {"none", "openwrt_ssh"}:
        return jsonify({"ok": False, "error": "provider: none/openwrt_ssh"}), 400
    set_setting("router_provider", provider)
    set_setting("router_host", str(data.get("host", "")).strip())
    set_setting("router_port", str(data.get("port", "22")).strip() or "22")
    set_setting("router_user", str(data.get("user", "root")).strip() or "root")
    set_setting("router_ssh_key", str(data.get("ssh_key", "")).strip())
    set_setting("router_iface", str(data.get("iface", "br-lan")).strip() or "br-lan")
    set_setting("alert_webhook_url", str(data.get("alert_webhook_url", "")).strip())
    log_audit(get_actor(), "router_config_set", f"provider={provider} host={get_setting('router_host','')}")
    return jsonify({"ok": True})


@app.get("/api/router/limits")
def api_router_limits():
    rows = db_query("SELECT ip, mbps, updated_at FROM router_limits ORDER BY ip")
    return jsonify({"ok": True, "items": [dict(r) for r in rows]})


@app.post("/api/router/disconnect")
def api_router_disconnect():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    data = request.get_json(silent=True) or {}
    mac = str(data.get("mac", "")).lower().strip()
    if not is_valid_mac(mac):
        return jsonify({"ok": False, "error": "MAC formati noto'g'ri"}), 400
    command = (
        "for dev in $(uci show wireless | sed -n \"s/=wifi-iface$//p\" | cut -d. -f1-2); do "
        f"uci -q set $dev.macfilter='deny'; uci -q add_list $dev.maclist='{mac}'; "
        "done; uci commit wireless; wifi reload"
    )
    ok, output = run_router_ssh(command)
    if not ok:
        return jsonify({"ok": False, "error": output}), 400
    log_audit(get_actor(), "router_disconnect", mac)
    return jsonify({"ok": True, "message": output})


@app.post("/api/router/reconnect")
def api_router_reconnect():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    data = request.get_json(silent=True) or {}
    mac = str(data.get("mac", "")).lower().strip()
    if not is_valid_mac(mac):
        return jsonify({"ok": False, "error": "MAC formati noto'g'ri"}), 400
    command = (
        "for dev in $(uci show wireless | sed -n \"s/=wifi-iface$//p\" | cut -d. -f1-2); do "
        f"uci -q del_list $dev.maclist='{mac}'; "
        "done; uci commit wireless; wifi reload"
    )
    ok, output = run_router_ssh(command)
    if not ok:
        return jsonify({"ok": False, "error": output}), 400
    log_audit(get_actor(), "router_reconnect", mac)
    return jsonify({"ok": True, "message": output})


@app.post("/api/router/limit")
def api_router_limit():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    data = request.get_json(silent=True) or {}
    ip = str(data.get("ip", "")).strip()
    mbps = int(data.get("mbps", 1))
    if not is_valid_ip(ip):
        return jsonify({"ok": False, "error": "IP formati noto'g'ri"}), 400
    mbps = min(max(mbps, 1), 1000)
    db_execute(
        "INSERT INTO router_limits(ip, mbps, updated_at) VALUES(?, ?, ?) ON CONFLICT(ip) DO UPDATE SET mbps=excluded.mbps, updated_at=excluded.updated_at",
        (ip, mbps, now_ts()),
    )
    ok, output = apply_openwrt_limit_rules()
    if not ok:
        return jsonify({"ok": False, "error": output}), 400
    log_audit(get_actor(), "router_limit_set", f"{ip}:{mbps}Mbps")
    return jsonify({"ok": True, "message": output})


@app.post("/api/router/unlimit")
def api_router_unlimit():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    data = request.get_json(silent=True) or {}
    ip = str(data.get("ip", "")).strip()
    if not is_valid_ip(ip):
        return jsonify({"ok": False, "error": "IP formati noto'g'ri"}), 400
    db_execute("DELETE FROM router_limits WHERE ip = ?", (ip,))
    ok, output = apply_openwrt_limit_rules()
    if not ok:
        return jsonify({"ok": False, "error": output}), 400
    log_audit(get_actor(), "router_limit_remove", ip)
    return jsonify({"ok": True, "message": output})


@app.post("/api/router/webhook-test")
def api_router_webhook_test():
    data = request.get_json(silent=True) or {}
    msg = str(data.get("message", "Test alert from LAN Scanner")).strip()
    webhook = get_setting("alert_webhook_url", "").strip()
    if not webhook:
        return jsonify({"ok": False, "error": "Webhook URL sozlanmagan"}), 400
    try:
        proc = subprocess.run(
            [
                "curl",
                "-sS",
                "-X",
                "POST",
                "-H",
                "Content-Type: application/json",
                "-d",
                json.dumps({"text": msg}, ensure_ascii=False),
                webhook,
            ],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    if proc.returncode != 0:
        return jsonify({"ok": False, "error": (proc.stderr or "Webhook xato").strip()}), 400
    log_audit(get_actor(), "webhook_test", msg)
    return jsonify({"ok": True, "message": "Webhook yuborildi"})


@app.get("/api/sms/config")
def api_sms_config_get():
    cfg = sms_config()
    # Don't expose auth token back to UI; return masked state only.
    cfg["twilio_auth_token"] = "****" if cfg["twilio_auth_token"] else ""
    return jsonify({"ok": True, "config": cfg})


@app.post("/api/sms/config")
def api_sms_config_set():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    data = request.get_json(silent=True) or {}
    provider = str(data.get("provider", "none")).strip()
    if provider not in {"none", "twilio"}:
        return jsonify({"ok": False, "error": "provider: none/twilio"}), 400
    set_setting("sms_provider", provider)
    set_setting("sms_admin_to", str(data.get("admin_to", "")).strip())
    set_setting("twilio_account_sid", str(data.get("twilio_account_sid", "")).strip())
    token = str(data.get("twilio_auth_token", "")).strip()
    if token and token != "****":
        set_setting("twilio_auth_token", token)
    set_setting("twilio_from_number", str(data.get("twilio_from_number", "")).strip())
    log_audit(get_actor(), "sms_config_set", f"provider={provider} admin_to={get_setting('sms_admin_to','')}")
    return jsonify({"ok": True})


@app.get("/api/sms/bindings")
def api_sms_bindings():
    rows = db_query("SELECT mac, phone, updated_at FROM device_phones ORDER BY updated_at DESC")
    return jsonify({"ok": True, "items": [dict(r) for r in rows]})


@app.post("/api/sms/bind")
def api_sms_bind():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    data = request.get_json(silent=True) or {}
    mac = str(data.get("mac", "")).lower().strip()
    phone = str(data.get("phone", "")).strip()
    if not is_valid_mac(mac):
        return jsonify({"ok": False, "error": "MAC noto'g'ri"}), 400
    if not phone:
        db_execute("DELETE FROM device_phones WHERE mac = ?", (mac,))
        log_audit(get_actor(), "sms_unbind", mac)
        return jsonify({"ok": True})
    db_execute(
        "INSERT INTO device_phones(mac, phone, updated_at) VALUES(?, ?, ?) ON CONFLICT(mac) DO UPDATE SET phone=excluded.phone, updated_at=excluded.updated_at",
        (mac, phone, now_ts()),
    )
    log_audit(get_actor(), "sms_bind", f"{mac}->{phone}")
    return jsonify({"ok": True})


@app.post("/api/sms/test")
def api_sms_test():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    data = request.get_json(silent=True) or {}
    to_number = str(data.get("to", "")).strip() or get_setting("sms_admin_to", "").strip()
    body = str(data.get("body", "LAN Scanner test SMS")).strip()
    ok, err = send_sms(to_number, body)
    return jsonify({"ok": ok, "error": "" if ok else err})


@app.get("/api/telegram/config")
def api_telegram_config_get():
    cfg = telegram_config()
    masked = {
        "bot_token": "****" if cfg["bot_token"].strip() else "",
        "chat_id": cfg["chat_id"],
    }
    return jsonify({"ok": True, "config": masked})


@app.post("/api/telegram/config")
def api_telegram_config_set():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    data = request.get_json(silent=True) or {}
    bot_token = str(data.get("bot_token", "")).strip()
    chat_id = str(data.get("chat_id", "")).strip()
    # Allow clearing token by sending empty string.
    if bot_token == "":
        set_setting("telegram_bot_token", "")
    elif bot_token != "****":
        if not is_valid_telegram_token(bot_token):
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": "Bot token noto'g'ri. Faqat BotFather bergan tokenni kiriting (bo'sh joysiz).",
                    }
                ),
                400,
            )
        set_setting("telegram_bot_token", bot_token)

    if chat_id and not is_valid_telegram_chat_id(chat_id):
        return jsonify({"ok": False, "error": "Chat ID noto'g'ri. Masalan: 123456789 yoki -1001234567890"}), 400
    set_setting("telegram_chat_id", chat_id)
    log_audit(get_actor(), "telegram_config_set", f"chat_id={chat_id}")
    return jsonify({"ok": True})


@app.post("/api/telegram/test")
def api_telegram_test():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    data = request.get_json(silent=True) or {}
    text = str(data.get("text", "LAN Scanner test message")).strip()
    ok, err = send_telegram_message(text)
    return jsonify({"ok": ok, "error": "" if ok else err})


@app.get("/api/telegram/diagnose")
def api_telegram_diagnose():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    me_ok, me_data = telegram_get_me()
    test_ok, test_err = send_telegram_message("LAN Scanner diagnose: test message")
    return jsonify(
        {
            "ok": True,
            "getMe_ok": me_ok,
            "getMe": me_data,
            "sendMessage_ok": test_ok,
            "sendMessage_error": "" if test_ok else test_err,
            "chat_id": telegram_config().get("chat_id", ""),
        }
    )


@app.post("/api/scheduler")
def api_scheduler():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    data = request.get_json(silent=True) or {}
    enabled = bool(data.get("enabled", False))
    interval = int(data.get("interval_sec", 60))
    networks = str(data.get("networks", get_default_network())).strip()
    interval = min(max(interval, 15), 3600)
    set_setting("scheduler_enabled", "1" if enabled else "0")
    set_setting("scheduler_interval_sec", str(interval))
    set_setting("scheduler_networks", networks)
    log_audit(get_actor(), "scheduler_update", f"enabled={enabled} interval={interval} networks={networks}")
    return jsonify({"ok": True})


@app.post("/api/scan")
def api_scan():
    data = request.get_json(silent=True) or {}
    raw_networks = str(data.get("network", get_default_network()))
    timeout = int(data.get("timeout", get_setting("scan_timeout", "2")))
    retries = int(data.get("retries", get_setting("scan_retries", "2")))
    with_ports = bool(data.get("with_ports", get_setting("scan_ports_enabled", "1") == "1"))
    timeout = min(max(timeout, 1), 10)
    retries = min(max(retries, 1), 5)
    networks = [x.strip() for x in raw_networks.split(",") if x.strip()]

    with SCAN_LOCK:
        try:
            payload = perform_scan(networks, timeout, retries, with_ports, initiator=get_actor())
            set_setting("scan_timeout", str(timeout))
            set_setting("scan_retries", str(retries))
            set_setting("scan_ports_enabled", "1" if with_ports else "0")
            if networks:
                set_setting("scheduler_networks", ", ".join(networks))
            return jsonify(payload)
        except PermissionError:
            return jsonify({"ok": False, "error": "Sudo kerak (Scapy raw socket)."}), 500
        except Exception as exc:
            return jsonify({"ok": False, "error": f"Xatolik: {exc}"}), 500


@app.get("/api/report")
def api_report():
    format_name = request.args.get("format", "html")
    scan_rows = db_query(
        """
        SELECT id, scanned_at, networks, total_count, new_count, lost_count, avg_latency_ms
        FROM scan_runs ORDER BY id DESC LIMIT 1
        """
    )
    if not scan_rows:
        return jsonify({"ok": False, "error": "Report uchun scan mavjud emas"}), 404
    scan = dict(scan_rows[0])
    devices = latest_devices()
    if format_name == "csv":
        lines = ["ip,mac,alias,hostname,vendor,device_type,risk_score,status,ports,latency_ms"]
        for d in devices:
            lines.append(
                f"{d['ip']},{d['mac']},{(d['alias'] or '').replace(',', ' ')},{(d['hostname'] or '').replace(',', ' ')},{d['vendor']},{d['device_type']},{d['risk_score']},{d['status_label']},\"{'|'.join(str(p) for p in d['ports'])}\",{d['latency_ms'] or ''}"
            )
        return Response("\n".join(lines), mimetype="text/csv")
    if format_name == "pdf":
        try:
            from reportlab.lib.pagesizes import A4  # type: ignore
            from reportlab.pdfgen import canvas  # type: ignore
            from io import BytesIO

            buf = BytesIO()
            c = canvas.Canvas(buf, pagesize=A4)
            y = 800
            c.setFont("Helvetica-Bold", 12)
            c.drawString(40, y, "Local Network Scan Report")
            y -= 20
            c.setFont("Helvetica", 10)
            c.drawString(40, y, f"Network: {scan['networks']} | Count: {scan['total_count']} | New: {scan['new_count']} | Lost: {scan['lost_count']}")
            y -= 20
            for d in devices[:35]:
                c.drawString(40, y, f"{d['ip']} {d['mac']} {d['vendor']} {d['device_type']} risk={d['risk_score']}")
                y -= 14
                if y < 60:
                    c.showPage()
                    y = 800
            c.save()
            pdf = buf.getvalue()
            return Response(pdf, mimetype="application/pdf")
        except Exception:
            return jsonify({"ok": False, "error": "PDF uchun reportlab o'rnatilmagan. `pip install reportlab`"}), 400

    html = render_template("report.html", scan=scan, devices=devices)
    return Response(html, mimetype="text/html")


@app.get("/api/audit")
def api_audit():
    rows = db_query("SELECT created_at, actor, action, details FROM audit_logs ORDER BY id DESC LIMIT 100")
    return jsonify({"ok": True, "items": [dict(r) for r in rows]})


@app.post("/api/admin/user")
def api_admin_user():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", "")).strip()
    role = str(data.get("role", "viewer")).strip()
    if role not in {"admin", "viewer"} or not username or not password:
        return jsonify({"ok": False, "error": "username/password/role noto'g'ri"}), 400
    db_execute(
        "INSERT INTO users(username, password_hash, role, created_at) VALUES(?, ?, ?, ?)",
        (username, generate_password_hash(password), role, now_ts()),
    )
    log_audit(get_actor(), "create_user", f"{username}:{role}")
    return jsonify({"ok": True})


@app.post("/api/admin/token")
def api_admin_token():
    try:
        require_admin()
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "integration")).strip() or "integration"
    role = str(data.get("role", "viewer")).strip()
    if role not in {"admin", "viewer"}:
        return jsonify({"ok": False, "error": "role admin/viewer bo'lishi kerak"}), 400
    token = secrets.token_urlsafe(32)
    db_execute(
        "INSERT INTO api_tokens(name, token, role, created_at) VALUES(?, ?, ?, ?)",
        (name, token, role, now_ts()),
    )
    log_audit(get_actor(), "create_api_token", f"{name}:{role}")
    return jsonify({"ok": True, "token": token})


@app.get("/api/external/latest")
def api_external_latest():
    return jsonify({"ok": True, "devices": latest_devices()})


@app.get("/api/external/history")
def api_external_history():
    rows = db_query(
        """
        SELECT id, scanned_at, initiator, networks, total_count, gateway_count, duration_ms, avg_latency_ms, new_count, lost_count
        FROM scan_runs ORDER BY id DESC LIMIT 10
        """
    )
    return jsonify({"ok": True, "history": [dict(r) for r in rows]})


@app.post("/api/external/scan")
def api_external_scan():
    if current_role() != "admin":
        return jsonify({"ok": False, "error": "admin token required"}), 403
    data = request.get_json(silent=True) or {}
    raw_networks = str(data.get("network", get_default_network()))
    timeout = int(data.get("timeout", get_setting("scan_timeout", "2")))
    retries = int(data.get("retries", get_setting("scan_retries", "2")))
    with_ports = bool(data.get("with_ports", get_setting("scan_ports_enabled", "1") == "1"))
    timeout = min(max(timeout, 1), 10)
    retries = min(max(retries, 1), 5)
    networks = [x.strip() for x in raw_networks.split(",") if x.strip()]
    with SCAN_LOCK:
        payload = perform_scan(networks, timeout, retries, with_ports, initiator=get_actor())
    # Keep response small for bot
    return jsonify(
        {
            "ok": True,
            "scan_id": payload.get("scan_id"),
            "network": payload.get("network"),
            "count": payload.get("count"),
            "new_devices": payload.get("new_devices", []),
            "lost_devices": payload.get("lost_devices", []),
        }
    )


def scheduler_loop() -> None:
    while not SCHEDULER_STOP.is_set():
        try:
            enabled = get_setting("scheduler_enabled", "0") == "1"
            if enabled:
                interval = int(get_setting("scheduler_interval_sec", "60"))
                networks = get_setting("scheduler_networks", get_default_network())
                timeout = int(get_setting("scan_timeout", "2"))
                retries = int(get_setting("scan_retries", "2"))
                with_ports = get_setting("scan_ports_enabled", "1") == "1"
                with SCAN_LOCK:
                    perform_scan(
                        [n.strip() for n in networks.split(",") if n.strip()],
                        timeout,
                        retries,
                        with_ports,
                        initiator="scheduler",
                    )
                SCHEDULER_STOP.wait(interval)
            else:
                SCHEDULER_STOP.wait(5)
        except Exception:
            SCHEDULER_STOP.wait(5)


def start_scheduler_once() -> None:
    global SCHEDULER_THREAD
    if SCHEDULER_THREAD and SCHEDULER_THREAD.is_alive():
        return
    SCHEDULER_THREAD = threading.Thread(target=scheduler_loop, daemon=True)
    SCHEDULER_THREAD.start()


DB_PATH = resolve_db_path()
init_db()
start_scheduler_once()


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)
