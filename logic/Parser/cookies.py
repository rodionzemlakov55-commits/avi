"""Автоматическая маскировка для avito_sdk через curl_cffi."""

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
COOKIES_FILE = Path("data/cookies.json")


def _load_cookies_from_file() -> dict:
    """Читает cookies из data/cookies.json (формат Cookie-Editor)."""
    if not COOKIES_FILE.exists():
        return {}
    try:
        data = json.loads(COOKIES_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}
    # формат Cookie-Editor: список словарей
    if isinstance(data, list):
        return {
            c["name"]: c["value"]
            for c in data
            if isinstance(c, dict) and "name" in c and "value" in c
        }
    # если вдруг уже словарь
    if isinstance(data, dict):
        return data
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
    "User-Agent": "Mozilla/5.0 (Linux; Android 13; SM-S908B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
}


def _get_fresh_cookies() -> dict:
    """Получает свежие cookies из браузера или через curl_cffi."""
    
    # Способ 1: Пытаемся взять из локального браузера
    if HAS_BROWSER_COOKIE3:
        try:
            cj = browser_cookie3.chrome(domain_name='avito.ru')
            cookies = {c.name: c.value for c in cj}
            if cookies:
                log.info("monitor: cookies получены из локального браузера (%s шт.)", len(cookies))
                return cookies
        except Exception as e:
            log.warning(f"Не удалось прочитать cookies из браузера: {e}")
    
    # Способ 2: Делаем запрос через curl_cffi для получения базовых cookies
    try:
        session = cffi_requests.Session(impersonate="chrome124")
        response = session.get("https://m.avito.ru/", timeout=10, headers=HEADERS)
        cookies = dict(session.cookies)
        
        if cookies:
            log.info("monitor: cookies получены через curl_cffi (%s шт.)", len(cookies))
            return cookies
        else:
            log.warning("curl_cffi не вернул cookies")
            return {}
    except Exception as e:
        log.warning(f"Не удалось получить cookies через curl_cffi: {e}")
        return {}


def _setup_auto_masking(client: AsyncAvitoClient) -> None:
    """Настраивает автоматическую маскировку поверх SDK."""
    file_cookies = _load_cookies_from_file()
    if file_cookies:
        log.info("monitor: cookies из файла: %d шт.", len(file_cookies))
        # прокидываем в transport клиента
        try:
            client.transport.cookies = file_cookies
        except Exception:
            log.exception("monitor: не удалось установить cookies из файла")
    else:
        log.warning("monitor: data/cookies.json не найден — буду пробовать browser_cookie3")
    
    # Получаем cookies один раз при старте
    cookies = _get_fresh_cookies()
    
    if not cookies:
        log.warning("monitor: cookies не получены, работаем без них")
        return
    
    # Преобразуем cookies в строку для заголовков
    cookie_string = "; ".join([f"{k}={v}" for k, v in cookies.items()])
    
    # Модифицируем transport SDK, чтобы он добавлял cookies в каждый запрос
    original_request = client.transport.request

    async def request_with_cookies(method, url, headers=None, **kwargs):
        if headers is None:
            headers = {}
        
        # Добавляем cookies, если их нет в заголовках
        if "Cookie" not in headers and cookie_string:
            headers["Cookie"] = cookie_string
        
        # Добавляем остальные заголовки из HEADERS, если их нет
        for key, value in HEADERS.items():
            if key not in headers and key != "Cookie":
                headers[key] = value
        
        return await original_request(method, url, headers=headers, **kwargs)

    client.transport.request = request_with_cookies
    
    log.info(
        "monitor: авто-маскировка включена, cookies: %s шт.",
        len(cookies)
    )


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
        
        # Настраиваем авто-маскировку
        _setup_auto_masking(client)
        
        # Пробуем сделать запрос
        test_url = "https://m.avito.ru/kostroma/tovary_dlya_detey_i_igrushki?q=lego"
        
        try:
            items = await client.scrape_page_items(test_url)
            log.info(f"Успешно получено {len(items)} объявлений")
        except Exception as e:
            log.error(f"Ошибка при запросе: {e}")


if __name__ == "__main__":
    asyncio.run(test_masking())
