from __future__ import annotations

import json
import os
import time
import ssl
import urllib.parse
import urllib.request
import urllib.error
from typing import Any


BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
ADMIN_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()
SCANNER_BASE_URL = os.getenv("SCANNER_BASE_URL", "http://127.0.0.1:5050").strip().rstrip("/")
SCANNER_API_TOKEN = os.getenv("SCANNER_API_TOKEN", "").strip()


def make_ssl_context() -> ssl.SSLContext:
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


HTTPS_CONTEXT = make_ssl_context()


def _urlopen(req: urllib.request.Request, timeout: int) -> str:
    with urllib.request.urlopen(req, timeout=timeout, context=HTTPS_CONTEXT) as resp:
        return resp.read().decode("utf-8", errors="replace")


def tg_api(method: str, payload: dict[str, Any] | None = None, *, long_poll_sec: int = 0) -> dict[str, Any]:
    """
    Telegram long polling can block up to `timeout` seconds on their side.
    Make sure our socket timeout is > long_poll_sec to avoid local TimeoutError.
    """
    payload = payload or {}
    query = urllib.parse.urlencode(payload)
    if method == "getUpdates":
        url = f"https://api.telegram.org/bot{BOT_TOKEN}/{method}?{query}"
        req = urllib.request.Request(url, method="GET")
        raw = _urlopen(req, timeout=max(30, long_poll_sec + 15))
        return json.loads(raw)

    url = f"https://api.telegram.org/bot{BOT_TOKEN}/{method}"
    data = query.encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    raw = _urlopen(req, timeout=30)
    return json.loads(raw)


def send_message(chat_id: str, text: str) -> None:
    tg_api("sendMessage", {"chat_id": chat_id, "text": text})


def scanner_api(path: str, method: str = "GET", payload: dict[str, Any] | None = None) -> dict[str, Any]:
    url = f"{SCANNER_BASE_URL}{path}"
    data = None
    headers = {"Content-Type": "application/json"}
    if SCANNER_API_TOKEN:
        headers["X-API-Token"] = SCANNER_API_TOKEN
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    raw = _urlopen(req, timeout=60)
    return json.loads(raw)


def device_name(d: dict[str, Any]) -> str:
    return (d.get("alias") or d.get("hostname") or f"{d.get('vendor','')} {d.get('device_type','')}".strip() or "Unknown").strip()


def format_devices(devs: list[dict[str, Any]], title: str) -> str:
    if not devs:
        return f"{title}: yo'q"
    lines = [f"{title} ({len(devs)}):"]
    for d in devs[:10]:
        lines.append(f"- {device_name(d)} | {d.get('ip')} | {d.get('mac')}")
    if len(devs) > 10:
        lines.append(f"... +{len(devs)-10}")
    return "\n".join(lines)


def handle_command(chat_id: str, text: str) -> None:
    cmd, *rest = text.strip().split(maxsplit=1)
    arg = rest[0] if rest else ""

    if cmd in ("/start", "/help"):
        send_message(
            chat_id,
            "Buyruqlar:\n"
            "/scan [cidr] - scan qilish (admin token kerak)\n"
            "/last - oxirgi inventory\n"
            "/history - oxirgi 10 scan history\n",
        )
        return

    if cmd == "/scan":
        network = arg.strip() or ""
        payload = {"network": network} if network else {}
        data = scanner_api("/api/external/scan", method="POST", payload=payload)
        if not data.get("ok"):
            send_message(chat_id, f"Scan xato: {data.get('error')}")
            return
        msg = (
            f"Scan done. Network={data.get('network')} Count={data.get('count')}\n\n"
            + format_devices(data.get("new_devices", []), "Ulandi")
            + "\n\n"
            + format_devices(data.get("lost_devices", []), "Uzildi")
        )
        send_message(chat_id, msg[:3800])
        return

    if cmd == "/last":
        data = scanner_api("/api/external/latest")
        if not data.get("ok"):
            send_message(chat_id, f"Xato: {data.get('error')}")
            return
        devs = data.get("devices", [])
        lines = [f"Oxirgi inventory: {len(devs)} ta"]
        for d in devs[:20]:
            lines.append(f"- {device_name(d)} | {d.get('ip')} | risk={d.get('risk_level', d.get('risk_score'))}")
        send_message(chat_id, "\n".join(lines)[:3800])
        return

    if cmd == "/history":
        data = scanner_api("/api/external/history")
        if not data.get("ok"):
            send_message(chat_id, f"Xato: {data.get('error')}")
            return
        items = data.get("history", [])
        lines = ["History (last 10):"]
        for it in items:
            lines.append(
                f"- {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(it['scanned_at']))} "
                f"{it['networks']} count={it['total_count']} +{it['new_count']}/-{it['lost_count']}"
            )
        send_message(chat_id, "\n".join(lines)[:3800])
        return

    send_message(chat_id, "Noma'lum buyruq. /help")


def main() -> None:
    if not BOT_TOKEN:
        raise SystemExit("TELEGRAM_BOT_TOKEN env yo'q")
    if not ADMIN_CHAT_ID:
        raise SystemExit("TELEGRAM_CHAT_ID env yo'q")
    if not SCANNER_API_TOKEN:
        raise SystemExit("SCANNER_API_TOKEN env yo'q (admin token tavsiya)")

    offset = 0
    send_message(ADMIN_CHAT_ID, "LAN Scanner bot ishga tushdi. /help")
    while True:
        try:
            long_poll = 25
            res = tg_api("getUpdates", {"timeout": long_poll, "offset": offset}, long_poll_sec=long_poll)
        except (TimeoutError, ConnectionResetError, ssl.SSLError):
            # network flaps happen; keep the bot alive
            time.sleep(1)
            continue
        except (urllib.error.URLError, OSError, json.JSONDecodeError):
            time.sleep(2)
            continue
        for upd in res.get("result", []):
            offset = max(offset, int(upd["update_id"]) + 1)
            msg = upd.get("message") or upd.get("edited_message")
            if not msg:
                continue
            chat_id = str(msg["chat"]["id"])
            if chat_id != ADMIN_CHAT_ID:
                continue
            text = msg.get("text") or ""
            if not text.startswith("/"):
                continue
            try:
                handle_command(chat_id, text)
            except Exception as exc:
                send_message(chat_id, f"Bot xato: {exc}")


if __name__ == "__main__":
    main()
