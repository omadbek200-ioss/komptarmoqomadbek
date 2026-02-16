# Local Network Scanner Pro

Flask + Scapy asosidagi kengaytirilgan LAN monitoring tizimi.

## Qo'shilgan funksiyalar

- Real-time live mode (`/api/stream`, SSE)
- Device profiling: `vendor`, `device_type`, `os_guess`, `open ports`
- Device naming (alias saqlash)
- Risk scoring (unknown/new/blocked/sensitive ports)
- Notifications (dashboard alert + audit event)
- Blacklist/Whitelist (`mac_policies`)
- QoS insight (`ping` latency va average latency)
- Multi-subnet scan (`CIDR1, CIDR2`)
- Scheduled scans (interval bilan)
- Trend charts (oxirgi 20 scan)
- Audit logs (`login/scan/admin actions`)
- Role-based access (`admin`, `viewer`)
- Report generator (`HTML`, `CSV`, `PDF`)
- API token auth (`X-API-Token`) tashqi integratsiya uchun
- Docker deploy (`Dockerfile`, `docker-compose.yml`)
- Router control (OpenWrt SSH): disconnect/reconnect + bandwidth limit (Mbps)
- SMS alert (Twilio): yangi qurilma ulanganda SMS
- Telegram alert: yangi qurilma ulanganda Telegram bot orqali xabar

## O'rnatish

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Ishga tushirish (macOS/Linux)

Scapy raw socket sabab `sudo` kerak bo'lishi mumkin:

```bash
export SECRET_KEY="very-strong-secret"
export ADMIN_USERNAME="admin"
export ADMIN_PASSWORD="admin123"
sudo env PORT=5050 XDG_CACHE_HOME="$PWD/.cache" .venv/bin/python app.py
```

Brauzer:

- `http://127.0.0.1:5050`

## Login

- Default: `admin / admin123`
- Qo'shimcha viewer userni env bilan ham berish mumkin:
  - `VIEWER_USERNAME=viewer`
  - `VIEWER_PASSWORD=viewer123`

## API token

Admin paneldan token yarating va tashqi chaqiruvda yuboring:

```bash
curl -H "X-API-Token: <token>" http://127.0.0.1:5050/api/external/latest
```

## Routerdan qurilma uzish va Mbps cheklash

Dashboard `Admin Tools -> Router Control` bo'limida sozlang:

- `Provider`: `openwrt_ssh`
- `Router host/IP`: masalan `192.168.1.1`
- `SSH user`: odatda `root`
- `LAN iface`: odatda `br-lan`

Keyin inventory jadvalida:
- `Disconnect` / `Reconnect` (MAC bo'yicha)
- `Limit` / `Unlimit` (IP bo'yicha, Mbps)

Eslatma:
- Bu real routerga SSH buyruq yuboradi.
- Faqat o'zingiz boshqaradigan tarmoqda ishlating.

## SMS (Twilio) - yangi qurilma ulanganida

Telefon raqamini tarmoqdan avtomatik topib bo'lmaydi. Shuning uchun bir marta `MAC -> phone` bog'lanadi.

1. Twilio hisob oching va `From` raqam oling.
2. Dashboard `Admin Tools -> SMS Alerts (Twilio)` bo'limida:
   - provider: `twilio`
   - admin_to: sizning raqamingiz (ixtiyoriy)
   - SID, Token, From
3. (ixtiyoriy) `Bind/Unbind` orqali MAC'ni telefon raqamiga bog'lang.

Yangi qurilma ulanganda SMS matnida `Limit=...` ham ko'rsatiladi (router limit qo'yilgan bo'lsa).

## Telegram bot - yangi qurilma ulanganida

1. Telegramda `@BotFather` orqali bot yarating va token oling.
2. Botga xabar yuboriladigan chatni toping:
   - o'zingizga: botga `/start` yozing, keyin chat id ni olish uchun `@userinfobot` kabi botlardan foydalaning
   - guruhga: botni guruhga qo'shing (chat id odatda `-100...`)
3. Dashboard `Admin Tools -> Telegram Alerts` bo'limida:
   - `Bot token`
   - `Chat ID`
   - `Telegram Save` va `Telegram Test`

Yangi qurilma ulanganida Telegramga avtomatik xabar boradi.

## Telegram Bot (buyruqlar orqali)

`bot.py` botga buyruq bersangiz, serverdan olib javob beradi.

Kerakli env:
- `TELEGRAM_BOT_TOKEN`
- `TELEGRAM_CHAT_ID` (faqat shu chatdan buyruq qabul qiladi)
- `SCANNER_BASE_URL` (default `http://127.0.0.1:5050`)
- `SCANNER_API_TOKEN` (admin token bo'lsa `/scan` ishlaydi)

Buyruqlar:
- `/help`
- `/scan [cidr]`
- `/last`
- `/history`

Birga run qilish:

```bash
sudo env PORT=5050 XDG_CACHE_HOME="$PWD/.cache" \
  TELEGRAM_BOT_TOKEN="..." TELEGRAM_CHAT_ID="..." \
  SCANNER_API_TOKEN="..." \
  .venv/bin/python run_all.py
```

## Docker

```bash
docker compose up --build
```

## Eslatma

- Guest Wi-Fi, VLAN yoki client isolation bo'lsa hamma qurilma ko'rinmasligi mumkin.
- Port scan va ping tarmoq siyosatiga bog'liq.
