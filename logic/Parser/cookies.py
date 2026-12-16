"""Маскировка для avito_sdk: cookies + HEADERS + TLS, чтение cookies.json при каждом запросе."""

import json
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

log = get_logger(__name__)

COOKIES_FILE = Path(__file__).resolve().parent / "cookies.json"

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


def _setup_auto_masking(client: AsyncAvitoClient) -> None:
    """Патчит transport ОДИН РАЗ. Cookies читаются из файла при КАЖДОМ запросе."""

    # ===== ФИКС №1: TLS-отпечаток Chrome 124 =====
    try:
        client.transport.impersonate = "chrome124"
        log.info("monitor: impersonate = chrome124 (desktop Linux)")
    except Exception:
        log.exception("monitor: не удалось установить impersonate")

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

        if "Cookie" not in headers:
            all_cookies = _load_cookies_from_file()   # ← каждый запрос
            if all_cookies:
                host = (urlparse(str(url)).hostname or "").lower()
                selected = [c for c in all_cookies if _cookie_matches(c["domain"], host)]
                if selected:
                    headers["Cookie"] = "; ".join(
                        f'{c["name"]}={c["value"]}' for c in selected
                    )

        for k, v in HEADERS.items():
            if k not in headers and k != "Cookie":
                headers[k] = v

        return await original_request(method, url, headers=headers, **kwargs)

    client.transport.request = request_with_cookies
    log.info("monitor: авто-маскировка включена (cookies.json читается каждый запрос)")
