"""Обновление cookies Avito через Playwright с локальным прокси.

Playwright → 127.0.0.1:8888 (без auth)
          → локальный прокси читает upstream из БД (с кэшем 60 сек)
          → CONNECT с Basic auth → mobpool → Avito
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

# ===== КЭШ upstream (1 SELECT вместо 200) =====
UPSTREAM_CACHE_TTL = 60.0
_upstream_cache: str | None = None
_upstream_cache_ts: float = 0.0

log = logging.getLogger("logic.Parser.refresh_cookies")


# ============================================================
# ЛОКАЛЬНЫЙ ПРОКСИ
# ============================================================

_proxy_tasks: set[asyncio.Task] = set()


async def _get_upstream_from_db() -> str | None:
    """Берёт прокси из БД с кэшем на 60 сек."""
    global _upstream_cache, _upstream_cache_ts

    now = asyncio.get_event_loop().time()
    if _upstream_cache and (now - _upstream_cache_ts) < UPSTREAM_CACHE_TTL:
        return _upstream_cache

    try:
        if porster._pool is None:
            log.info("local-proxy: БД не инициализирована — init()")
            await porster.init()

        proxies = await porster.get_free_proxies(limit=1)
        if proxies:
            _upstream_cache = proxies[0]
            _upstream_cache_ts = now
            log.info(
                "local-proxy: upstream из БД (кэш на %ds)",
                int(UPSTREAM_CACHE_TTL),
            )
            return _upstream_cache
    except Exception as e:
        log.warning("local-proxy: не прочитать прокси из БД: %s", e)

    _upstream_cache = None
    return None


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError):
        pass
    except asyncio.CancelledError:
        raise


async def _local_proxy_handle(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
) -> None:
    up_writer = None
    pipe_tasks: list[asyncio.Task] = []

    try:
        upstream_url = await _get_upstream_from_db()
        if not upstream_url:
            log.warning("local-proxy: в БД нет прокси")
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await client_writer.drain()
            return

        u = urlparse(upstream_url)
        if not u.hostname or not u.port:
            log.warning("local-proxy: битый URL: %s", upstream_url)
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await client_writer.drain()
            return

        # Читаем CONNECT от Playwright (без auth)
        first_line = await asyncio.wait_for(client_reader.readline(), timeout=15)
        parts = first_line.split()
        if len(parts) < 2 or parts[0] != b"CONNECT":
            log.warning("local-proxy: не CONNECT: %r", first_line[:100])
            client_writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            await client_writer.drain()
            return

        target = parts[1].decode()

        # Съедаем заголовки Playwright до пустой строки
        while True:
            h = await asyncio.wait_for(client_reader.readline(), timeout=5)
            if h in (b"\r\n", b"\n", b""):
                break

        # Подключаемся к upstream (mobpool)
        up_reader, up_writer = await asyncio.wait_for(
            asyncio.open_connection(u.hostname, u.port),
            timeout=15,
        )

        # CONNECT с Basic auth (base64 в Python — UTF-8 работает)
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

        # Читаем ответ upstream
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

        # Говорим Playwright "ОК" — дальше прозрачный pipe
        client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_writer.drain()

        log.info(
            "local-proxy: CONNECT %s → %s:%s OK",
            target, u.hostname, u.port,
        )

        # Прозрачный туннель: wait FIRST_COMPLETED (не gather)
        pipe_tasks = [
            asyncio.create_task(_pipe(client_reader, up_writer)),
            asyncio.create_task(_pipe(up_reader, client_writer)),
        ]
        _, pending = await asyncio.wait(
            pipe_tasks, return_when=asyncio.FIRST_COMPLETED,
        )
        for t in pending:
            t.cancel()
        await asyncio.gather(*pipe_tasks, return_exceptions=True)

    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        log.warning("local-proxy: timeout")
    except Exception as e:
        log.exception("local-proxy: ошибка: %s", e)
    finally:
        for t in pipe_tasks:
            if not t.done():
                t.cancel()
        if pipe_tasks:
            await asyncio.gather(*pipe_tasks, return_exceptions=True)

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


def _handle_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    """Обёртка: start_server ждёт sync-callback, создаём задачу и храним."""
    task = asyncio.create_task(_local_proxy_handle(reader, writer))
    _proxy_tasks.add(task)
    task.add_done_callback(_proxy_tasks.discard)


async def _start_local_proxy() -> asyncio.AbstractServer:
    server = await asyncio.start_server(
        _handle_client,
        host=LOCAL_PROXY_HOST,
        port=LOCAL_PROXY_PORT,
        backlog=50,
    )
    log.info("local-proxy: слушаю %s:%d", LOCAL_PROXY_HOST, LOCAL_PROXY_PORT)
    return server


async def _stop_local_proxy(server: asyncio.AbstractServer) -> None:
    """Закрывает сервер и отменяет/ждёт все pending-задачи."""
    server.close()
    try:
        await server.wait_closed()
    except Exception:
        pass

    if _proxy_tasks:
        log.info("local-proxy: отменяю %d pending-задач", len(_proxy_tasks))
        for t in list(_proxy_tasks):
            if not t.done():
                t.cancel()
        try:
            await asyncio.wait_for(
                asyncio.gather(*_proxy_tasks, return_exceptions=True),
                timeout=5.0,
            )
        except asyncio.TimeoutError:
            log.warning("local-proxy: не все задачи завершились за 5 сек")


# ============================================================
# SCRAPE через локальный прокси
# ============================================================

async def _scrape() -> list[dict] | None:
    launch_kwargs = {
        "headless": False,
        "args": [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-blink-features=AutomationControlled",
            "--disable-gpu",
        ],
        "proxy": {"server": f"http://{LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}"},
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
        await _stop_local_proxy(server)
        _log("local-proxy остановлен")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        _log("остановлен (Ctrl+C)")
