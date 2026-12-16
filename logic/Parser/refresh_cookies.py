"""Обновление cookies Avito через Playwright. Цикл раз в час.

Playwright идёт ЧЕРЕЗ ТОТ ЖЕ прокси, что и бот → cookies от того же IP.
"""

import asyncio
import json
import logging
import os
import random
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from playwright.async_api import async_playwright

from system.Bd import porster

OUT_FILE = Path(os.getenv("DATA_DIR", "/app/data")) / "cookies.json"

URL = "https://www.avito.ru/all/lichnye_veschi?q=iphone"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)
MAX_ATTEMPTS = 3
RETRY_DELAY = 5
MIN_COOKIES = 20

REFRESH_INTERVAL_MIN = 3000
REFRESH_INTERVAL_MAX = 4200

log = logging.getLogger("logic.Parser.refresh_cookies")


def _parse_proxy(proxy_url: str) -> dict:
    """http://user:pass@host:port → {server, username, password}.

    Playwright ждёт отдельные username/password, а не user:pass@ в URL.
    """
    p = urlparse(proxy_url)
    result = {"server": f"{p.scheme}://{p.hostname}:{p.port}"}
    if p.username:
        result["username"] = p.username
    if p.password:
        result["password"] = p.password
    return result


async def _get_proxy() -> str | None:
    """Берёт прокси из БД (тот же, что у бота)."""
    try:
        proxies = await porster.get_free_proxies(limit=1)
        if proxies:
            log.info("refresh_cookies: прокси из БД")
            return proxies[0]
    except Exception as e:
        log.warning("refresh_cookies: не удалось прочитать прокси из БД: %s", e)
    log.warning("refresh_cookies: прокси в БД нет — Playwright с домашнего IP")
    return None


async def _scrape() -> list[dict] | None:
    proxy_url = await _get_proxy()

    launch_kwargs = {
        "headless": False,
        "args": [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-blink-features=AutomationControlled",
            "--disable-gpu",
        ],
    }

    if proxy_url:
        # ===== ФИКС: разобрать URL на server/username/password =====
        launch_kwargs["proxy"] = _parse_proxy(proxy_url)
        log.info(
            "refresh_cookies: Playwright через прокси %s",
            launch_kwargs["proxy"]["server"],
        )

    async with async_playwright() as p:
        browser = await p.chromium.launch(**launch_kwargs)
        try:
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
        finally:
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
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT_FILE.with_suffix(".json.tmp")
    tmp.write_text(
        json.dumps(cookies, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    tmp.replace(OUT_FILE)


def _log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


async def _refresh_once() -> bool:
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
    _log(f"refresh_cookies: старт, файл {OUT_FILE}")

    ok = await _refresh_once()
    if not ok:
        log.error("Playwright failed %dx — cookies.json НЕ обновлён", MAX_ATTEMPTS)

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
        _log("остановлен (Ctrl+C)")"""Обновление cookies Avito через Playwright. Цикл раз в час.

Playwright идёт ЧЕРЕЗ ТОТ ЖЕ прокси, что и бот → cookies от того же IP.
"""

import asyncio
import json
import logging
import os
import random
from datetime import datetime, timezone
from pathlib import Path

from playwright.async_api import async_playwright

from system.Bd import porster   # ← прокси из БД

# ===== ПРАВКА: DATA_DIR =====
OUT_FILE = Path(os.getenv("DATA_DIR", "/app/data")) / "cookies.json"

URL = "https://www.avito.ru/all/lichnye_veschi?q=iphone"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)
MAX_ATTEMPTS = 3
RETRY_DELAY = 5
MIN_COOKIES = 20

REFRESH_INTERVAL_MIN = 3000
REFRESH_INTERVAL_MAX = 4200

log = logging.getLogger("logic.Parser.refresh_cookies")

async def _get_proxy() -> str | None:
    try:
        # ===== ФИКС: auto-init БД, если не инициализирована =====
        if porster._pool is None:
            log.info("refresh_cookies: БД не инициализирована — init()")
            await porster.init()

        proxies = await porster.get_free_proxies(limit=1)
        if proxies:
            log.info("refresh_cookies: прокси из БД")
            return proxies[0]
    except Exception as e:
        log.warning("refresh_cookies: прокси из БД не получен: %s", e)
    log.warning("refresh_cookies: прокси в БД нет — Playwright с домашнего IP")
    return None


async def _scrape() -> list[dict] | None:
    proxy_url = await _get_proxy()

    launch_kwargs = {
        "headless": False,
        "args": [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-blink-features=AutomationControlled",
            "--disable-gpu",
        ],
    }
    if proxy_url:
        launch_kwargs["proxy"] = {"server": proxy_url}
        log.info("refresh_cookies: Playwright через прокси")

    async with async_playwright() as p:
        browser = await p.chromium.launch(**launch_kwargs)
        try:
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
        finally:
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
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT_FILE.with_suffix(".json.tmp")
    tmp.write_text(
        json.dumps(cookies, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    tmp.replace(OUT_FILE)


def _log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


async def _refresh_once() -> bool:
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
    _log(f"refresh_cookies: старт, файл {OUT_FILE}")

    ok = await _refresh_once()
    if not ok:
        log.error("Playwright failed %dx — cookies.json НЕ обновлён", MAX_ATTEMPTS)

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
