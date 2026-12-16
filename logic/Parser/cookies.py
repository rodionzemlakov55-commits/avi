"""Маскировка для avito_sdk: cookies + HEADERS + TLS, чтение cookies.json при каждом запросе.

Патч A: SDK переписывает www.avito.ru → m.avito.ru для страниц (avito_sdk/http.py).
Наш wrapper возвращает URL обратно на www.avito.ru (кроме /api/ — enrich оставлен на m),
и переписывает referer m.avito.ru → www.avito.ru.

Все остальные сигналы (HEADERS desktop Linux, impersonate=chrome124, cookies с www.avito.ru)
уже согласованы — не трогаем.

Диагностика через system/Diag.py:
- Diag.cookies()   — снимок cookies.json на старте
- Diag.transport() — снимок transport (impersonate, session и т.п.)
- Diag.req()       — снимок исходящего запроса (cookie_n, ua, referer, sec-ch)
- Diag.exception() — цепочка исключений + тело ответа 403/439

Исправлено: COOKIES_FILE теперь /app/data/cookies.json (было /app/logic/Parser/cookies.json —
монитор читал старый файл, refresh писал в новый, cookies не синхронизировались).
"""

import importlib
import json
import os                          # ← БЫЛО ПРОПУЩЕНО
from pathlib import Path
from urllib.parse import urlparse

from curl_cffi import requests as cffi_requests

try:
    import browser_cookie3
    HAS_BROWSER_COOKIE3 = True
except ImportError:
    HAS_BROWSER_COOKIE3 = False

from avito_sdk import AsyncAvitoClient
from system.Logger import get_logger
from system import Diag

log = get_logger(__name__)

DATA_DIR = Path(os.getenv("DATA_DIR", "/app/data"))
COOKIES_FILE = DATA_DIR / "cookies.json"

# Десктопный Chrome 124 Linux — консистентно с TLS (impersonate=chrome124)
HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
    "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
    "Cache-Control": "max-age=0",
    "Connection": "keep-alive",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Upgrade-Insecure-Requests": "1",
    "Sec-CH-UA": '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"',
    "Sec-CH-UA-Mobile": "?0",
    "Sec-CH-UA-Platform": '"Linux"',
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
}


def _cookie_matches(cookie_domain: str, request_host: str) -> bool:
    if not cookie_domain:
        return True
    d = cookie_domain.lstrip(".").lower()
    h = request_host.lower()
    if cookie_domain.startswith("."):
        return h == d or h.endswith("." + d)
    return h == d


def _load_cookies_from_file() -> list[dict]:
    """Читает cookies.json (Cookie-Editor формат: список с domain/path)."""
    if not COOKIES_FILE.exists():
        return []
    try:
        data = json.loads(COOKIES_FILE.read_text(encoding="utf-8"))
    except Exception as e:
        log.warning("cookies.json битый: %s", e)
        return []

    if not isinstance(data, list):
        return []

    result = []
    for c in data:
        if not (isinstance(c, dict) and "name" in c and "value" in c):
            continue
        result.append({
            "name": c["name"],
            "value": c["value"],
            "domain": c.get("domain") or ".avito.ru",
            "path": c.get("path") or "/",
        })
    return result


def _get_fresh_cookies() -> list[dict]:
    """Fallback: browser_cookie3 (ноутбук) → curl_cffi (3 cookies)."""
    if HAS_BROWSER_COOKIE3:
        try:
            cj = browser_cookie3.chrome(domain_name="avito.ru")
            result = [
                {"name": c.name, "value": c.value,
                 "domain": c.domain or ".avito.ru",
                 "path": c.path or "/"}
                for c in cj
            ]
            if result:
                log.info("cookies из браузера: %d шт.", len(result))
                return result
        except Exception as e:
            log.debug("browser_cookie3: %s", e)

    try:
        session = cffi_requests.Session(impersonate="chrome124")
        session.get("https://m.avito.ru/", timeout=10, headers=HEADERS)
        result = []
        jar = getattr(session.cookies, "jar", session.cookies)
        for c in jar:
            result.append({
                "name": c.name, "value": c.value,
                "domain": getattr(c, "domain", "") or ".avito.ru",
                "path": getattr(c, "path", "") or "/",
            })
        if result:
            log.info("cookies через curl_cffi: %d шт.", len(result))
            return result
    except Exception as e:
        log.debug("curl_cffi: %s", e)

    return []


def _patch_sdk_referer() -> None:
    """Патч A2b: если SDK кладёт referer m.avito.ru внутри original_request,
    патчим дефолтный словарь в avito_sdk.http. Безопасно — try/except.
    """
    try:
        sdk_http = importlib.import_module("avito_sdk.http")
    except Exception as e:
        log.debug("referer patch: avito_sdk.http не импортируется: %s", e)
        return

    patched = 0
    for attr in dir(sdk_http):
        try:
            val = getattr(sdk_http, attr)
        except Exception:
            continue
        if not isinstance(val, dict):
            continue
        for key in ("referer", "Referer"):
            v = val.get(key)
            if isinstance(v, str) and "m.avito.ru" in v:
                val[key] = v.replace("m.avito.ru", "www.avito.ru")
                patched += 1

    if patched:
        log.info("monitor: referer патч в avito_sdk.http: %d ключей", patched)
    else:
        log.debug("monitor: referer патч — нечего менять")


def _setup_auto_masking(client: AsyncAvitoClient) -> None:
    """Патчит transport ОДИН РАЗ. Cookies читаются из файла при КАЖДОМ запросе."""

    # ===== ФИКС №1: TLS-отпечаток Chrome 124 =====
    try:
        client.transport.impersonate = "chrome124"
        log.info("monitor: impersonate = chrome124 (desktop Linux)")
    except Exception:
        log.exception("monitor: не удалось установить impersonate")

    # ===== ФИКС A2b: referer в дефолтах SDK =====
    _patch_sdk_referer()

    original_request = client.transport.request

    # первичная загрузка — если файла нет, пробуем fetch (ноутбук)
    if not COOKIES_FILE.exists():
        fresh = _get_fresh_cookies()
        if fresh:
            COOKIES_FILE.write_text(
                json.dumps(fresh, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            log.info("cookies.json создан из fallback: %d шт.", len(fresh))

    async def request_with_cookies(method, url, headers=None, **kwargs):
        if headers is None:
            headers = {}

        # ===== ФИКС A1: SDK переписывает www → m для страниц;
        #      возвращаем www. /api/ не трогаем (enrich остаётся на m) =====
        s = str(url)
        if "://m.avito.ru/" in s and "/api/" not in s:
            url = s.replace("://m.avito.ru/", "://www.avito.ru/")
            new_host = (urlparse(str(url)).hostname or "").lower()
            if new_host == "www.avito.ru":
                log.info("monitor: rewrite m→www: %s", url)
            else:
                log.debug("monitor: rewrite m→www: %s", url)

        # ===== ФИКС A2a: referer m.avito.ru → www.avito.ru =====
        for key in ("referer", "Referer"):
            v = headers.get(key)
            if isinstance(v, str) and "m.avito.ru" in v:
                headers[key] = v.replace("m.avito.ru", "www.avito.ru")

        # ===== cookies из файла при каждом запросе =====
        if "Cookie" not in headers:
            all_cookies = _load_cookies_from_file()
            if all_cookies:
                host = (urlparse(str(url)).hostname or "").lower()
                selected = [c for c in all_cookies if _cookie_matches(c["domain"], host)]
                if selected:
                    headers["Cookie"] = "; ".join(
                        f'{c["name"]}={c["value"]}' for c in selected
                    )

        # ===== дефолтные HEADERS (desktop Linux) =====
        for k, v in HEADERS.items():
            if k not in headers and k != "Cookie":
                headers[k] = v

        # ===== DIAG: снимок исходящего запроса (cookie_n, ua, referer, sec-ch) =====
        if "/all/" in str(url) or "/api/" in str(url):
            Diag.req("scrape", url, headers)

        # ===== DIAG: при ошибке — цепочка исключений + тело 403/439 =====
        try:
            return await original_request(method, url, headers=headers, **kwargs)
        except Exception as exc:
            Diag.exception("scrape", exc, url)
            raise

    client.transport.request = request_with_cookies
    log.info("monitor: авто-маскировка включена (cookies.json читается каждый запрос)")

    # ===== DIAG: снимок cookies.json и transport — один раз при setup =====
    Diag.cookies(COOKIES_FILE, force=True)
    Diag.transport(client)
