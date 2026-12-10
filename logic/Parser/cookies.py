"""Автоматическая маскировка для avito_sdk через curl_cffi."""
from urllib.parse import urlparse          # <-- ДОБАВИТЬ ЭТУ СТРОКУ

import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
from curl_cffi import requests as cffi_requests

try:
    import browser_cookie3
    HAS_BROWSER_COOKIE3 = True
except ImportError:
    HAS_BROWSER_COOKIE3 = False

from avito_sdk import AsyncAvitoClient
from system.Logger import get_logger

log = get_logger(__name__)
BASE_DIR = Path(__file__).parent
COOKIES_FILE = BASE_DIR / "cookies.json"

def _load_cookies_from_file() -> dict:
    """Читает cookies из data/cookies.json.

    Поддерживает три формата:
      1) Cookie-Editor:            [{"name": "...", "value": "..."}, ...]
      2) Обёртка с меткой времени: {"saved_at": <ts>, "cookies": {...}}
      3) Плоский словарь:          {"name1": "val1", "name2": "val2", ...}
    """
    if not COOKIES_FILE.exists():
        return {}
    try:
        data = json.loads(COOKIES_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}

    # (2) обёртка {"saved_at": ..., "cookies": ...} — раскрываем
    if isinstance(data, dict) and "cookies" in data and isinstance(data["cookies"], (dict, list)):
        data = data["cookies"]

    # (1) Cookie-Editor: список словарей
    if isinstance(data, list):
        return {
            c["name"]: c["value"]
            for c in data
            if isinstance(c, dict) and "name" in c and "value" in c
        }

    # (3) плоский словарь (сюда же попадает развёрнутый "cookies")
    if isinstance(data, dict):
        return {k: v for k, v in data.items() if isinstance(v, (str, int, float))}

    return {}

# Заголовки должны соответствовать Android Chrome 124.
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
    "Sec-CH-UA-Mobile": "?1",
    "Sec-CH-UA-Platform": '"Android"',
    "User-Agent": "Mozilla/5.0 (Linux; Android 13; SM-S908B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
}


def _cookie_matches(cookie_domain: str, request_host: str) -> bool:
    """Подходит ли cookie с данным domain к хосту запроса.

    .avito.ru  → m.avito.ru, www.avito.ru, api.avito.ru (поддомены)
    m.avito.ru → только m.avito.ru (host-only)
    """
    if not cookie_domain:
        return True

    d = cookie_domain.lstrip(".").lower()
    h = request_host.lower()

    if cookie_domain.startswith("."):
        return h == d or h.endswith("." + d)

    return h == d


def _load_cookies_from_file() -> list[dict]:
    """Читает cookies из cookies.json, СОХРАНЯЯ domain и path.

    Поддерживает форматы:
      1) Cookie-Editor: [{"name","value","domain","path",...}, ...]
      2) {"saved_at": ..., "cookies": [...] или {...}}
      3) Плоский словарь {"name": "value"} — domain по умолчанию ".avito.ru"
    """
    if not COOKIES_FILE.exists():
        return []

    try:
        data = json.loads(COOKIES_FILE.read_text(encoding="utf-8"))
    except Exception:
        return []

    # (2) обёртка {"saved_at": ..., "cookies": ...}
    if isinstance(data, dict) and "cookies" in data and isinstance(data["cookies"], (dict, list)):
        data = data["cookies"]

    # (1) Cookie-Editor: список словарей с domain/path
    if isinstance(data, list):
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

    # (3) плоский словарь — domain неизвестен, ставим .avito.ru
    if isinstance(data, dict):
        return [
            {"name": k, "value": str(v), "domain": ".avito.ru", "path": "/"}
            for k, v in data.items()
            if isinstance(v, (str, int, float))
        ]

    return []


def _get_fresh_cookies() -> list[dict]:
    """Получает свежие cookies из браузера или через curl_cffi.

    Возвращает список с domain/path (как _load_cookies_from_file).
    """
    # Способ 1: локальный браузер — CookieJar, у него есть .domain/.path
    if HAS_BROWSER_COOKIE3:
        try:
            cj = browser_cookie3.chrome(domain_name="avito.ru")
            result = [
                {
                    "name": c.name,
                    "value": c.value,
                    "domain": c.domain or ".avito.ru",
                    "path": c.path or "/",
                }
                for c in cj
            ]
            if result:
                log.info("monitor: cookies из браузера (%s шт.)", len(result))
                return result
        except Exception as e:
            log.warning("Не удалось прочитать cookies из браузера: %s", e)

    # Способ 2: curl_cffi — session.cookies.jar
    try:
        session = cffi_requests.Session(impersonate="chrome124")
        session.get("https://m.avito.ru/", timeout=10, headers=HEADERS)

        result = []
        jar = getattr(session.cookies, "jar", session.cookies)
        for c in jar:
            result.append({
                "name": c.name,
                "value": c.value,
                "domain": getattr(c, "domain", "") or ".avito.ru",
                "path": getattr(c, "path", "") or "/",
            })

        if result:
            log.info("monitor: cookies через curl_cffi (%s шт.)", len(result))
            return result

        log.warning("curl_cffi не вернул cookies")
        return []
    except Exception as e:
        log.warning("Не удалось получить cookies через curl_cffi: %s", e)
        return []


def _setup_auto_masking(client: AsyncAvitoClient) -> None:
    """Маскировка: cookies + HEADERS, cookies фильтруются по домену URL."""

    all_cookies = _load_cookies_from_file()

    if all_cookies:
        log.info("monitor: cookies из файла: %d шт. (с domain/path)", len(all_cookies))
    else:
        log.warning("monitor: cookies.json не найден — пробую browser_cookie3/curl_cffi")
        all_cookies = _get_fresh_cookies()

    if not all_cookies:
        log.warning("monitor: cookies не получены, работаем без них")
        return

    original_request = client.transport.request

    async def request_with_cookies(method, url, headers=None, **kwargs):
        host = (urlparse(str(url)).hostname or "").lower()

        # Отбираем ТОЛЬКО cookies, чей domain подходит под хост запроса
        selected = [c for c in all_cookies if _cookie_matches(c["domain"], host)]
        cookie_string = "; ".join(f'{c["name"]}={c["value"]}' for c in selected)

        if headers is None:
            headers = {}

        if cookie_string:
            headers["Cookie"] = cookie_string

        for key, value in HEADERS.items():
            if key not in headers and key != "Cookie":
                headers[key] = value

        log.debug(
            "monitor: %s → %d cookies (из %d)",
            host, len(selected), len(all_cookies),
        )

        return await original_request(method, url, headers=headers, **kwargs)

    client.transport.request = request_with_cookies

    log.info("monitor: авто-маскировка включена (фильтр cookies по домену)")


# Пример использования (для теста)
async def test_masking():
    """Тестовая функция для проверки работы маскировки."""

    async with AsyncAvitoClient(
        proxy=None,
        timeout=25,
        max_retries=2,
        tracker_db=None,
        enable_tracking=False,
    ) as client:

        _setup_auto_masking(client)

        test_url = "https://m.avito.ru/kostroma/tovary_dlya_detey_i_igrushki?q=lego"

        try:
            items = await client.scrape_page_items(test_url)
            log.info(f"Успешно получено {len(items)} объявлений")
        except Exception as e:
            log.error(f"Ошибка при запросе: {e}")


if __name__ == "__main__":
    asyncio.run(test_masking())
