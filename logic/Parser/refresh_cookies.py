"""Обновление cookies Avito через Playwright с локальным прокси.

Playwright → 127.0.0.1:8888 (без auth)
          → локальный прокси читает upstream из БД (с кэшем 60 сек)
          → CONNECT с Basic auth → mobpool → Avito

Диагностика:
- Startup pre-flight upstream (informational, не блокирует scrape)
- Каждый CONNECT логируется: тайминги, статус upstream (пробрасывается
  как есть — 504/407/502, не маскируется в 502), байты, длительность
- Кэш upstream сбрасывается при не-200 и перед каждой retry-попыткой
- Скриншот + HTML при провале scrape
- Счётчики туннелей и ошибок по типам

Диагностика через system/Diag.py:
- Diag.proxies(porster) — read-only кол-во прокси в БД (на старте)
- Diag.html(page, reason) — title/url/len/head при провале scrape
- Diag.cookies(OUT_FILE, force=True) — снимок cookies.json после успеха
- Diag.exception("scrape", exc) — цепочка исключений Playwright
"""

import asyncio
import base64
import json
import logging
import os
import random
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, unquote

from playwright.async_api import async_playwright

from system.Bd import porster
from system import Diag

# ===== DATA_DIR =====
DATA_DIR = Path(os.getenv("DATA_DIR", "/app/data"))
OUT_FILE = DATA_DIR / "cookies.json"
TRIGGER_FILE = DATA_DIR / "cookies.refresh.trigger"
DIAG_DIR = DATA_DIR / "diagnostics"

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

# Таймауты
CONNECT_READ_TIMEOUT = 15
CONNECT_UPSTREAM_TIMEOUT = 30
CONNECT_RESPONSE_TIMEOUT = 30

DIAGNOSTICS_ENABLED = True

# ===== КЭШ upstream (1 SELECT вместо 200) =====
UPSTREAM_CACHE_TTL = 60.0
_upstream_cache: str | None = None
_upstream_cache_ts: float = 0.0

log = logging.getLogger("logic.Parser.refresh_cookies")
if not log.handlers:
    _h = logging.StreamHandler()
    _h.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    )
    log.addHandler(_h)
    log.setLevel(logging.INFO)


# ============================================================
# РАЗБОР UPSTREAM
# ============================================================

def _parse_proxy(proxy_url: str) -> dict:
    proxy_url = proxy_url.strip()
    if "://" not in proxy_url:
        proxy_url = "http://" + proxy_url
    p = urlparse(proxy_url)
    if not p.hostname or not p.port:
        raise ValueError(f"bad proxy url: {proxy_url!r}")
    return {
        "host": p.hostname,
        "port": p.port,
        "username": unquote(p.username) if p.username else None,
        "password": unquote(p.password) if p.password else None,
    }


# ============================================================
# КЭШ UPSTREAM
# ============================================================

def _invalidate_upstream_cache() -> None:
    global _upstream_cache, _upstream_cache_ts
    _upstream_cache = None
    _upstream_cache_ts = 0.0


async def _get_upstream_from_db() -> str | None:
    """Берёт прокси из БД с кэшем на 60 сек."""
    global _upstream_cache, _upstream_cache_ts

    now = asyncio.get_event_loop().time()
    if _upstream_cache and (now - _upstream_cache_ts) < UPSTREAM_CACHE_TTL:
        return _upstream_cache

    try:
        if porster._pool is None:
            _log("local-proxy: БД не инициализирована — init()")
            await porster.init()

        proxies = await porster.get_free_proxies(limit=1)
        if proxies:
            _upstream_cache = proxies[0]
            _upstream_cache_ts = now
            _log(
                f"local-proxy: upstream из БД "
                f"(кэш на {int(UPSTREAM_CACHE_TTL)}s) "
                f"{_upstream_cache.split('@')[-1]}"
            )
            return _upstream_cache
    except Exception as e:
        _log(f"local-proxy: не прочитать прокси из БД: {e}")

    _upstream_cache = None
    return None


# ============================================================
# ЛОКАЛЬНЫЙ ПРОКСИ
# ============================================================

_proxy_tasks: set[asyncio.Task] = set()
_active_tunnels = 0
_total_tunnels = 0
_upstream_errors: dict[str, int] = {}


def _bump_error(kind: str) -> None:
    _upstream_errors[kind] = _upstream_errors.get(kind, 0) + 1


async def _pipe(reader, writer, stats: dict) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
            stats["bytes"] += len(data)
    except (ConnectionResetError, BrokenPipeError):
        stats["broken"] = True
    except asyncio.CancelledError:
        raise


async def _local_proxy_handle(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
) -> None:
    global _active_tunnels, _total_tunnels

    started = time.monotonic()
    tunnel_id = _total_tunnels
    _total_tunnels += 1
    _active_tunnels += 1

    up_writer = None
    pipe_tasks: list[asyncio.Task] = []
    target = "?"
    bytes_c2u = {"bytes": 0, "broken": False}
    bytes_u2c = {"bytes": 0, "broken": False}

    try:
        upstream_url = await _get_upstream_from_db()
        if not upstream_url:
            _log(f"[{tunnel_id}] в БД нет прокси")
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await client_writer.drain()
            return

        try:
            u = _parse_proxy(upstream_url)
        except ValueError as e:
            _log(f"[{tunnel_id}] битый URL: {upstream_url!r}: {e}")
            _invalidate_upstream_cache()
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await client_writer.drain()
            return

        # 1. CONNECT от Playwright
        t0 = time.monotonic()
        first_line = await asyncio.wait_for(
            client_reader.readline(), timeout=CONNECT_READ_TIMEOUT,
        )
        t_connect_read = time.monotonic() - t0

        parts = first_line.split()
        if len(parts) < 2 or parts[0] != b"CONNECT":
            _log(f"[{tunnel_id}] не CONNECT: {first_line[:120]!r}")
            client_writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            await client_writer.drain()
            return

        target = parts[1].decode(errors="replace")

        while True:
            h = await asyncio.wait_for(client_reader.readline(), timeout=5)
            if h in (b"\r\n", b"\n", b""):
                break

        # 2. TCP до upstream
        t1 = time.monotonic()
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(u["host"], u["port"]),
                timeout=CONNECT_UPSTREAM_TIMEOUT,
            )
        except asyncio.TimeoutError:
            _log(
                f"[{tunnel_id}] target={target} — TCP к "
                f"{u['host']}:{u['port']} timeout {CONNECT_UPSTREAM_TIMEOUT}s"
            )
            _bump_error("tcp_timeout")
            _invalidate_upstream_cache()
            client_writer.write(b"HTTP/1.1 504 Gateway Timeout\r\n\r\n")
            await client_writer.drain()
            return
        t_upstream_tcp = time.monotonic() - t1

        # 3. CONNECT с Basic auth
        if u["username"]:
            creds = f"{u['username']}:{u['password'] or ''}"
            auth = base64.b64encode(creds.encode("utf-8")).decode("ascii")
            auth_line = f"Proxy-Authorization: Basic {auth}\r\n"
        else:
            auth_line = ""

        req = (
            f"CONNECT {target} HTTP/1.1\r\n"
            f"Host: {target}\r\n"
            f"{auth_line}"
            f"Proxy-Connection: keep-alive\r\n"
            f"\r\n"
        )
        up_writer.write(req.encode("ascii"))
        await up_writer.drain()

        # 4. Ответ upstream
        t2 = time.monotonic()
        try:
            resp = await asyncio.wait_for(
                up_reader.readuntil(b"\r\n\r\n"),
                timeout=CONNECT_RESPONSE_TIMEOUT,
            )
        except asyncio.TimeoutError:
            _log(
                f"[{tunnel_id}] target={target} — upstream не ответил на "
                f"CONNECT за {CONNECT_RESPONSE_TIMEOUT}s "
                f"(tcp={t_upstream_tcp:.2f}s)"
            )
            _bump_error("response_timeout")
            _invalidate_upstream_cache()
            client_writer.write(b"HTTP/1.1 504 Gateway Timeout\r\n\r\n")
            await client_writer.drain()
            return
        t_upstream_resp = time.monotonic() - t2

        status_line = resp.split(b"\r\n", 1)[0]
        status_parts = status_line.split()
        upstream_status = (
            status_parts[1].decode(errors="replace")
            if len(status_parts) >= 2 else "?"
        )

        # 5. Не 200 — пробрасываем РЕАЛЬНЫЙ статус
        if upstream_status != "200":
            _log(
                f"[{tunnel_id}] target={target} — upstream={upstream_status} "
                f"(connect={t_connect_read:.2f}s tcp={t_upstream_tcp:.2f}s "
                f"resp={t_upstream_resp:.2f}s "
                f"total={time.monotonic()-started:.2f}s) "
                f"| {status_line[:120].decode(errors='replace')}"
            )
            _log(f"[{tunnel_id}] upstream_headers={resp[:400]!r}")
            _bump_error(f"upstream_{upstream_status}")
            _invalidate_upstream_cache()

            error_responses = {
                "407": (
                    "HTTP/1.1 407 Proxy Authentication Required\r\n"
                    "Proxy-Authenticate: Basic\r\n\r\n"
                ),
                "504": "HTTP/1.1 504 Gateway Timeout\r\n\r\n",
                "502": "HTTP/1.1 502 Bad Gateway\r\n\r\n",
                "403": "HTTP/1.1 403 Forbidden\r\n\r\n",
            }
            client_writer.write(
                error_responses.get(
                    upstream_status,
                    f"HTTP/1.1 {upstream_status} Upstream Error\r\n\r\n",
                ).encode()
            )
            await client_writer.drain()
            return

        # 6. OK — начинаем туннель
        client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_writer.drain()

        _log(
            f"[{tunnel_id}] CONNECT {target} → {u['host']}:{u['port']} OK "
            f"(tcp={t_upstream_tcp:.2f}s resp={t_upstream_resp:.2f}s "
            f"total={time.monotonic()-started:.2f}s)"
        )

        pipe_tasks = [
            asyncio.create_task(_pipe(client_reader, up_writer, bytes_c2u)),
            asyncio.create_task(_pipe(up_reader, client_writer, bytes_u2c)),
        ]
        _, pending = await asyncio.wait(
            pipe_tasks, return_when=asyncio.FIRST_COMPLETED,
        )
        for t in pending:
            t.cancel()
        await asyncio.gather(*pipe_tasks, return_exceptions=True)

        _log(
            f"[{tunnel_id}] closed target={target} "
            f"c→u={bytes_c2u['bytes']} u→c={bytes_u2c['bytes']} "
            f"dur={time.monotonic()-started:.2f}s "
            f"broken=({bytes_c2u['broken']},{bytes_u2c['broken']})"
        )

    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        _log(
            f"[{tunnel_id}] target={target} — timeout "
            f"(total={time.monotonic()-started:.2f}s)"
        )
        _bump_error("timeout")
    except Exception as e:
        log.exception("[%d] target=%s — ошибка: %s", tunnel_id, target, e)
        _bump_error(f"exception:{type(e).__name__}")
    finally:
        _active_tunnels -= 1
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


def _handle_client(reader, writer) -> None:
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
    _log(f"local-proxy: слушаю {LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}")
    return server


async def _stop_local_proxy(server: asyncio.AbstractServer) -> None:
    server.close()
    try:
        await server.wait_closed()
    except Exception:
        pass
    if _proxy_tasks:
        _log(f"local-proxy: отменяю {len(_proxy_tasks)} pending-задач")
        for t in list(_proxy_tasks):
            if not t.done():
                t.cancel()
        try:
            await asyncio.wait_for(
                asyncio.gather(*_proxy_tasks, return_exceptions=True),
                timeout=5.0,
            )
        except asyncio.TimeoutError:
            _log("local-proxy: не все задачи завершились за 5 сек")


# ============================================================
# PRE-FLIGHT ТЕСТ UPSTREAM
# ============================================================

async def _test_upstream(target: str = "www.avito.ru:443") -> bool:
    """Быстрый CONNECT-тест upstream без Playwright.

    Берёт прокси из БД, логирует полный ответ. Informational only —
    не блокирует scrape.
    """
    upstream_url = await _get_upstream_from_db()
    if not upstream_url:
        _log("test_upstream: в БД нет прокси")
        return False

    try:
        u = _parse_proxy(upstream_url)
    except ValueError as e:
        _log(f"test_upstream: битый URL: {e}")
        _invalidate_upstream_cache()
        return False

    t0 = time.monotonic()
    up_writer = None
    try:
        up_reader, up_writer = await asyncio.wait_for(
            asyncio.open_connection(u["host"], u["port"]),
            timeout=CONNECT_UPSTREAM_TIMEOUT,
        )
        tcp = time.monotonic() - t0

        if u["username"]:
            creds = f"{u['username']}:{u['password'] or ''}"
            auth = base64.b64encode(creds.encode("utf-8")).decode("ascii")
            auth_line = f"Proxy-Authorization: Basic {auth}\r\n"
        else:
            auth_line = ""

        req = (
            f"CONNECT {target} HTTP/1.1\r\n"
            f"Host: {target}\r\n"
            f"{auth_line}"
            f"\r\n"
        )
        up_writer.write(req.encode("ascii"))
        await up_writer.drain()

        t1 = time.monotonic()
        resp = await asyncio.wait_for(
            up_reader.readuntil(b"\r\n\r\n"),
            timeout=CONNECT_RESPONSE_TIMEOUT,
        )
        resp_time = time.monotonic() - t1
        total = time.monotonic() - t0

        status_line = resp.split(b"\r\n", 1)[0].decode(errors="replace")
        ok = b" 200 " in resp[:20]

        _log(
            f"test_upstream: {upstream_url.split('@')[-1]} → {target} "
            f"tcp={tcp:.2f}s resp={resp_time:.2f}s total={total:.2f}s "
            f"status={status_line!r} ok={ok}"
        )
        if not ok:
            _log(f"test_upstream: upstream_headers={resp[:400]!r}")
            _invalidate_upstream_cache()
        return ok

    except asyncio.TimeoutError:
        _log(
            f"test_upstream: TIMEOUT t={time.monotonic()-t0:.2f}s "
            f"({upstream_url.split('@')[-1]})"
        )
        _invalidate_upstream_cache()
        return False
    except Exception as e:
        _log(f"test_upstream: {type(e).__name__}: {e}")
        _invalidate_upstream_cache()
        return False
    finally:
        if up_writer is not None:
            up_writer.close()
            try:
                await up_writer.wait_closed()
            except Exception:
                pass


# ============================================================
# SCRAPE через локальный прокси
# ============================================================

async def _save_diagnostics(page, reason: str) -> None:
    if not DIAGNOSTICS_ENABLED:
        return
    try:
        # ===== DIAG: title/url/len/head — сразу в лог [DIAG] =====
        await Diag.html(page, reason)

        DIAG_DIR.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        prefix = DIAG_DIR / f"{ts}_{reason}"
        try:
            await page.screenshot(path=f"{prefix}.png")
            _log(f"diag: screenshot → {prefix}.png")
        except Exception as e:
            _log(f"diag: screenshot failed: {e}")
        try:
            html = await page.content()
            Path(f"{prefix}.html").write_text(html, encoding="utf-8")
            _log(f"diag: html → {prefix}.html ({len(html)} bytes)")
        except Exception as e:
            _log(f"diag: html failed: {e}")
    except Exception as e:
        _log(f"diag: save failed: {e}")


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

            page.on("pageerror", lambda err: _log(f"page.error: {err}"))

            t0 = time.monotonic()
            try:
                response = await page.goto(
                    URL, wait_until="domcontentloaded", timeout=60_000,
                )
            except Exception as e:
                _log(f"goto failed: {type(e).__name__}: {e}")
                await _save_diagnostics(page, "goto_failed")
                Diag.exception("goto", e, URL)
                raise

            status = response.status if response else None
            _log(
                f"page.goto: status={status} "
                f"elapsed={time.monotonic()-t0:.2f}s url={page.url}"
            )

            await page.wait_for_timeout(8000)

            try:
                title = await page.title()
            except Exception:
                title = "?"
            try:
                body_len = len(await page.content())
            except Exception:
                body_len = -1
            _log(f"page: title={title!r} body_len={body_len} url={page.url}")

            cookies = await context.cookies()

            avito_all = [
                c for c in cookies if "avito" in c.get("domain", "").lower()
            ]
            _log(
                f"cookies: total={len(cookies)} avito={len(avito_all)} "
                f"min={MIN_COOKIES}"
            )
            if len(avito_all) < MIN_COOKIES:
                await _save_diagnostics(
                    page, f"low_cookies_{len(avito_all)}",
                )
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


def _log_stats() -> None:
    _log(
        f"stats: total={_total_tunnels} active={_active_tunnels} "
        f"errors={dict(_upstream_errors) or '{}'}"
    )


async def _refresh_once() -> bool:
    for attempt in range(1, MAX_ATTEMPTS + 1):
        # Форсируем свежий прокси из БД на каждую попытку —
        # иначе 3 retry идут через один и тот же мёртвый прокси
        _invalidate_upstream_cache()

        try:
            cookies = await _scrape()
            if cookies:
                _save_atomically(cookies)
                _log(f"OK: {len(cookies)} cookies → {OUT_FILE}")
                # ===== DIAG: снимок cookies.json после успеха =====
                Diag.cookies(OUT_FILE, force=True)
                return True
            _log(
                f"attempt {attempt}/{MAX_ATTEMPTS}: "
                f"<{MIN_COOKIES} cookies (капча?)"
            )
        except Exception as e:
            _log(f"attempt {attempt}/{MAX_ATTEMPTS}: {type(e).__name__}: {e}")

        _log_stats()

        if attempt < MAX_ATTEMPTS:
            await asyncio.sleep(RETRY_DELAY)
    return False


async def main() -> None:
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    DIAG_DIR.mkdir(parents=True, exist_ok=True)

    _log(f"refresh_cookies: старт, файл {OUT_FILE}")
    _log(f"refresh_cookies: diagnostics → {DIAG_DIR}")

    # ===== DIAG: read-only кол-во прокси в БД (до pre-flight) =====
    await Diag.proxies(porster)

    # Startup pre-flight: одна строка в лог, НЕ блокирует scrape
    _log("startup pre-flight...")
    ok_preflight = await _test_upstream()
    _log(
        f"startup pre-flight {'OK' if ok_preflight else 'FAIL'} "
        f"(informational)"
    )

    server = await _start_local_proxy()
    try:
        ok = await _refresh_once()
        if not ok:
            log.error(
                "Playwright failed %dx — cookies.json НЕ обновлён",
                MAX_ATTEMPTS,
            )

        while True:
            sleep_sec = random.uniform(
                REFRESH_INTERVAL_MIN, REFRESH_INTERVAL_MAX,
            )
            _log(f"следующий refresh через {sleep_sec/60:.1f} мин")

            # ждём либо таймер, либо файл-триггер (проверка раз в 2 сек)
            deadline = time.monotonic() + sleep_sec
            triggered = False
            while time.monotonic() < deadline:
                if TRIGGER_FILE.exists():
                    try:
                        TRIGGER_FILE.unlink()
                    except Exception:
                        pass
                    _log("trigger: внешний запрос на смену cookies")
                    triggered = True
                    break
                await asyncio.sleep(2.0)

            if not triggered:
                _log("refresh по таймеру")

            ok = await _refresh_once()
            if not ok:
                _log("refresh провалился — попробую позже")
    finally:
        await _stop_local_proxy(server)
        _log("local-proxy остановлен")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        _log("остановлен (Ctrl+C)")
