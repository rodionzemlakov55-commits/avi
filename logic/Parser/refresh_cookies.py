"""Обновление cookies Avito через Playwright. Работает ЦИКЛОМ (раз в час).

Запуск: xvfb-run -a python logic/Parser/refresh_cookies.py
"""

import asyncio
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path
import os
from playwright.async_api import async_playwright
OUT_FILE = Path(os.getenv("DATA_DIR", "/app/data")) / "cookies.json"
URL = "https://www.avito.ru/all/lichnye_veschi?q=iphone"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)
MAX_ATTEMPTS = 3
RETRY_DELAY = 5
MIN_COOKIES = 20

# ===== ЦИКЛ: раз в час (с jitter, чтобы не ровно по часам) =====
REFRESH_INTERVAL_MIN = 3000    # 50 мин
REFRESH_INTERVAL_MAX = 4200    # 70 мин


async def _scrape() -> list[dict] | None:
    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=False,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-blink-features=AutomationControlled",
                "--disable-gpu",
            ],
        )
        context = await browser.new_context(
            user_agent=USER_AGENT,
            locale="ru-RU",
            timezone_id="Europe/Moscow",
            viewport={"width": 1920, "height": 1080},
        )
        page = await context.new_page()
        await page.goto(URL, wait_until="domcontentloaded", timeout=60_000)
        await page.wait_for_timeout(8000)
        cookies = await context.cookies()
        await browser.close()

    avito = [c for c in cookies if "avito" in c.get("domain", "").lower()]
    if len(avito) < MIN_COOKIES:
        return None

    return [
        {
            "name": c["name"],
            "value": c["value"],
            "domain": c["domain"],
            "path": c.get("path", "/"),
            "secure": c.get("secure", False),
            "httpOnly": c.get("httpOnly", False),
            "sameSite": c.get("sameSite", "Lax"),
            "expirationDate": c.get("expires", -1),
        }
        for c in avito
    ]


def _save_atomically(cookies: list[dict]) -> None:
    tmp = OUT_FILE.with_suffix(".json.tmp")
    tmp.write_text(
        json.dumps(cookies, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    tmp.replace(OUT_FILE)   # атомарно на POSIX


def _log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


async def _refresh_once() -> bool:
    """Одна попытка обновления (с retry внутри). True = успех."""
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            cookies = await _scrape()
            if cookies:
                _save_atomically(cookies)
                _log(f"OK: {len(cookies)} cookies → {OUT_FILE}")
                return True
            _log(f"attempt {attempt}/{MAX_ATTEMPTS}: <{MIN_COOKIES} cookies (капча?)")
        except Exception as e:
            _log(f"attempt {attempt}/{MAX_ATTEMPTS}: {type(e).__name__}: {e}")

        if attempt < MAX_ATTEMPTS:
            await asyncio.sleep(RETRY_DELAY)
    return False


async def main() -> None:
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    _log("refresh_cookies: старт цикла (раз в час)")

    # Первый refresh — сразу при старте
    ok = await _refresh_once()
    if not ok:
        import logging
        logging.getLogger("logic.Parser.refresh_cookies").error(
            "Playwright failed %dx — cookies.json НЕ обновлён", MAX_ATTEMPTS
        )

    # ===== БЕСКОНЕЧНЫЙ ЦИКЛ =====
    while True:
        sleep_sec = random.uniform(REFRESH_INTERVAL_MIN, REFRESH_INTERVAL_MAX)
        _log(f"следующий refresh через {sleep_sec/60:.1f} мин")
        await asyncio.sleep(sleep_sec)

        ok = await _refresh_once()
        if not ok:
            _log("refresh провалился — попробую через час")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        _log("остановлен (Ctrl+C)")
