"""Обновление cookies Avito через Playwright.

Playwright → локальный прокси 127.0.0.1:8888 (без auth)
          → локальный прокси читает upstream из БД при каждом CONNECT
          → upstream (mobpool) с правильным Basic auth
"""

import asyncio
import base64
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

LOCAL_PROXY_HOST = "127.0.0.1"
LOCAL_PROXY_PORT = 8888

log = logging.getLogger("logic.Parser.refresh_cookies")


# ============================================================
# ЛОКАЛЬНЫЙ ПРОКСИ (читает upstream из БД при каждом CONNECT)
# ============================================================

async def _get_upstream_from_db() -> str | None:
    """Берёт первый свободный прокси из БД. None если пусто."""
    try:
        if porster._pool is None:
            await porster.init()
        proxies = await porster.get_free_proxies(limit=1)
        return proxies[0] if proxies else None
    except Exception as e:
        log.warning("local-proxy: не прочитать прокси из БД: %s", e)
        return None


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
        pass


async def _local_proxy_handle(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
) -> None:
    """Обработка одного CONNECT. Читает upstream из БД КАЖДЫЙ раз."""
    up_writer = None
    try:
        # 1) Получаем upstream из БД (динамически — каждый запрос)
        upstream_url = await _get_upstream_from_db()
        if not upstream_url:
            log.warning("local-proxy: в БД нет прокси")
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await client_writer.drain()
            return

        u = urlparse(upstream_url)
        if not u.hostname or not u.port:
            log.warning("local-proxy: битый URL в БД: %s", upstream_url)
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await client_writer.drain()
            return

        # 2) Читаем CONNECT от Playwright (без auth)
        first_line = await asyncio.wait_for(client_reader.readline(), timeout=15)
        parts = first_line.split()
        if len(parts) < 2 or parts[0] != b"CONNECT":
            log.warning("local-proxy: не CONNECT: %r", first_line[:100])
            client_writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            await client_writer.drain()
            return

        target = parts[1].decode()  # "host:port"

        # Съедаем оставшиеся заголовки от Playwright
        while True:
            h = await asyncio.wait_for(client_reader.readline(), timeout=5)
            if h in (b"\r\n", b"\n", b""):
                break

        # 3) Подключаемся к upstream (mobpool)
        up_reader, up_writer = await asyncio.wait_for(
            asyncio.open_connection(u.hostname, u.port),
            timeout=15,
        )

        # 4) Отправляем CONNECT с Basic auth на upstream
        credentials = f"{u.username}:{u.password}"
        auth = base64.b64encode(credentials.encode("utf-8")).decode("ascii")
        req = (
            f"CONNECT {target} HTTP/1.1\r\n"
            f"Host: {target}\r\n"
            f"Proxy-Authorization: Basic {auth}\r\n"
            f"Proxy-Connection: keep-alive\r\n"
            f"\r\n"
        )
        up_writer.write(req.encode("ascii"))
        await up_writer.drain()

        # 5) Читаем ответ upstream
        resp = await asyncio.wait_for(
            up_reader.readuntil(b"\r\n\r\n"),
            timeout=15,
        )
        status_line = resp.split(b"\r\n", 1)[0]
        status_parts = status_line.split()
        if len(status_parts) < 2 or status_parts[1] != b"200":
            log.warning("local-proxy: upstream ответил: %s", status_line[:100])
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await client_writer.drain()
            return

        # 6) Говорим Playwright "ОК" — теперь просто перекачиваем байты
        client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_writer.drain()

        log.info("local-proxy: CONNECT %s → %s:%s OK",
                 target, u.hostname, u.port)

        # 7) Прозрачный туннель
        await asyncio.gather(
            _pipe(client_reader, up_writer),
            _pipe(up_reader, client_writer),
            return_exceptions=True,
        )

    except asyncio.TimeoutError:
        log.warning("local-proxy: timeout")
    except Exception as e:
        log.exception("local-proxy: ошибка: %s", e)
    finally:
        if up_writer is not None:
            up_writer.close()
            try:
                await up_writer.wait_closed()
            except Exception:
                pass
        client_writer.close()
        try:
            await client_writer.wait_closed()
        except Exception:
            pass


async def _start_local_proxy() -> asyncio.AbstractServer:
    """Запускает локальный прокси на 127.0.0.1:8888."""
    server = await asyncio.start_server(
        _local_proxy_handle,
        host=LOCAL_PROXY_HOST,
        port=LOCAL_PROXY_PORT,
        backlog=50,
    )
    log.info("local-proxy: слушаю %s:%d", LOCAL_PROXY_HOST, LOCAL_PROXY_PORT)
    return server


# ============================================================
# SCRAPE через локальный прокси
# ============================================================

async def _scrape() -> list[dict] | None:
    """Playwright → 127.0.0.1:8888 (без auth) → upstream из БД → Avito."""

    launch_kwargs = {
        "headless": False,
        "args": [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-blink-features=AutomationControlled",
            "--disable-gpu",
        ],
        # Локальный прокси — БЕЗ auth (auth делает сам local proxy)
        "proxy": {
            "server": f"http://{LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}",
        },
    }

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

    # 1) Запускаем локальный прокси (один раз на весь цикл)
    server = await _start_local_proxy()

    try:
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
    finally:
        server.close()
        try:
            await server.wait_closed()
        except Exception:
            pass
        _log("local-proxy остановлен")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        _log("остановлен (Ctrl+C)")
