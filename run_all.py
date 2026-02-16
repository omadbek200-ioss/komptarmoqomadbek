from __future__ import annotations

import os
import threading

import app as scanner_app


def run_flask() -> None:
    port = int(os.getenv("PORT", "5050"))
    scanner_app.app.run(host="0.0.0.0", port=port, debug=False)


def run_bot() -> None:
    import bot

    bot.main()


if __name__ == "__main__":
    t = threading.Thread(target=run_flask, daemon=True)
    t.start()
    run_bot()

