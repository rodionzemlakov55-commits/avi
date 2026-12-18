"""Упрощённый мониторинг Avito для MVP. Схему PostgreSQL не меняет.
Ротация прокси на 429/439/403 без cooldown и health-check.
Интеграция с внешним Avito-Parser для решения капчи (PoW/QRATOR/GeeTest)."""
from urllib.parse import urlparse
import asyncio
import inspect  # === NEW
import random
from datetime import datetime, timezone
from aiogram import Bot
from avito_sdk import AdsFilter, AsyncAvitoClient
from .cookies import _setup_auto_masking
from logic.Tg.usersparser import send_new_item
from system.Bd import oberkared, porster
from system.Logger import get_logger
from system.conf.CONFIG import (
    ADMIN_IDS,
    MONITOR_CHECK_INTERVAL_SEC,
    MONITOR_MIN_AGE_SEC,
    MONITOR_RATE_LIMIT_BACKOFF_SEC,
    MONITOR_SCRAPE_TIMEOUT_SEC,
    MONITOR_SEARCH_PAUSE_SEC,
    MONITOR_SEEN_LIMIT,
)

log = get_logger(__name__)

MIN_AGE_SEC            = MONITOR_MIN_AGE_SEC
SEEN_LIMIT             = MONITOR_SEEN_LIMIT
RATE_LIMIT_BACKOFF_SEC = MONITOR_RATE_LIMIT_BACKOFF_SEC

SEARCH_PAUSE_MIN = max(MONITOR_SEARCH_PAUSE_SEC, 105)
SEARCH_PAUSE_MAX = SEARCH_PAUSE_MIN + 90

SEARCH_PAUSE_AFTER_429_MIN = 180
SEARCH_PAUSE_AFTER_429_MAX = 300

WARMUP_MIN = 5
WARMUP_MAX = 30

CHECK_INTERVAL_MIN = max(MONITOR_CHECK_INTERVAL_SEC, 720)
CHECK_INTERVAL_MAX = CHECK_INTERVAL_MIN + 360

SCRAPE_TIMEOUT_MIN = max(MONITOR_SCRAPE_TIMEOUT_SEC, 75)
SCRAPE_TIMEOUT_MAX = SCRAPE_TIMEOUT_MIN + 30

ENRICH_TIMEOUT_MIN = 35
ENRICH_TIMEOUT_MAX = 55

ENRICH_PAUSE_MIN = 4.0
ENRICH_PAUSE_MAX = 9.0

PROCESS_TIMEOUT = 300

CLIENT_TIMEOUT = 30
CLIENT_MAX_RETRIES = 1

MAX_ROTATIONS_PER_SEARCH = 3
PROXY_POOL_LIMIT = 10

# === NEW: лимиты для попыток решения капчи через Avito-Parser ===
CAPTCHA_SOLVE_MAX_ATTEMPTS = 2
CAPTCHA_SOLVE_TIMEOUT_SEC = 180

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

_last_check: dict[int, datetime] = {}
_seen: dict[int, set[str]] = {}


def _jitter(min_sec: float, max_sec: float) -> float:
    return random.uniform(min_sec, max_sec)


def _set_headers(client: AsyncAvitoClient) -> None:
    original_request = client.transport.request

    async def request_with_headers(method, url, headers=None, **kwargs):
        return await original_request(method, url, headers=HEADERS, **kwargs)

    client.transport.request = request_with_headers

    try:
        import curl_cffi  # noqa: F401
    except ImportError:
        log.warning("curl_cffi отсутствует: TLS-отпечаток Chrome 124 недоступен")
    else:
        client.transport.impersonate = "auto"
        log.info("monitor: TLS-отпечаток chrome124 применён")


def _id(item) -> str:
    value = getattr(item, "id", None) or getattr(item, "item_id", None)
    return str(value).strip() if value is not None else ""


def _date(item) -> datetime | None:
    value = getattr(item, "published_at", None)
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _remember(search_id: int, item_id: str) -> None:
    ids = _seen.setdefault(search_id, set())
    ids.add(item_id)
    if len(ids) > SEEN_LIMIT:
        ids.pop()


def _needs_rotation(exc: BaseException) -> bool:
    cause = exc.__cause__ or exc

    status = getattr(cause, "status", None) or getattr(cause, "status_code", None)
    if status in (403, 429, 439):
        return True

    text = f"{exc} {cause}".lower()
    if any(k in text for k in (
        "429", "439", "403",
        "rate limited", "too many requests", "forbidden",
    )):
        return True
    if any(k in text for k in (
        "proxy", "tunnel", "connection refused",
        "connection reset", "connect timeout",
    )):
        return True
    if isinstance(exc, RuntimeError) and "attempts" in text:
        return True
    return False


# =====================================================================
# === NEW: интеграция внешнего Avito-Parser для решения капчи ===
# =====================================================================

def _normalize_cookies(raw) -> dict:
    """Приводит cookies из любого формата к {name: value}.

    Поддерживает:
      - dict {name: value}
      - dict {cookies: [...]} / {cookies: {name: value}}
      - list [{name, value}, ...] (browser export)
      - dict {name: {value: ...}} (browser storage)
      - JSON-строку
    """
    if not raw:
        return {}
    if isinstance(raw, str):
        try:
            import json
            raw = json.loads(raw)
        except Exception:
            return {}
    if isinstance(raw, dict):
        # Оборачивающий ключ 'cookies'
        if "cookies" in raw and isinstance(raw["cookies"], (list, dict)):
            return _normalize_cookies(raw["cookies"])
        result: dict[str, str] = {}
        for k, v in raw.items():
            if isinstance(v, dict) and "value" in v:
                result[str(k)] = str(v["value"])
            elif isinstance(v, (str, int, float)):
                result[str(k)] = str(v)
        return result
    if isinstance(raw, list):
        result: dict[str, str] = {}
        for item in raw:
            if isinstance(item, dict):
                name = item.get("name") or item.get("Name")
                value = item.get("value") or item.get("Value")
                if name and value is not None:
                    result[str(name)] = str(value)
        return result
    return {}


def _get_cookie_container(client):
    """Ищет контейнер cookies на клиенте (curl_cffi Cookies)."""
    for path in (
        ("transport", "cookies"),
        ("transport", "session", "cookies"),
        ("transport", "client", "cookies"),
        ("session", "cookies"),
        ("cookies",),
    ):
        obj = client
        ok = True
        for attr in path:
            obj = getattr(obj, attr, None)
            if obj is None:
                ok = False
                break
        if ok:
            return obj
    return None


async def _get_client_cookies(client) -> dict:
    """Извлекает текущие cookies с клиента."""
    try:
        container = _get_cookie_container(client)
        if container is None:
            return {}
        if hasattr(container, "get_dict"):
            try:
                return dict(container.get_dict())
            except Exception:
                pass
        if hasattr(container, "items"):
            return {str(k): str(v) for k, v in container.items()}
    except Exception:
        log.exception("monitor: ошибка извлечения cookies клиента")
    return {}


async def _apply_cookies(client, cookies: dict) -> int:
    """Применяет cookies к транспорту клиента. Возвращает число применённых."""
    if not cookies:
        return 0
    container = _get_cookie_container(client)
    if container is None:
        log.warning("monitor: не найден контейнер cookies на клиенте")
        return 0
    applied = 0
    for name, value in cookies.items():
        if not name:
            continue
        try:
            if hasattr(container, "set"):
                container.set(str(name), str(value))
            else:
                container[str(name)] = str(value)
            applied += 1
        except Exception:
            log.exception("monitor: не удалось применить cookie %s", name)
    return applied


async def _invoke_solver(solver, cookies: dict, url: str = ""):
    """Вызывает функцию решения из avito_parser с гибкой сигнатурой.

    Пробует: solver(cookies=..., url=...) -> solver(cookies=...) -> solver().
    Поддерживает sync и async функции.
    """
    def _call():
        try:
            return solver(cookies=cookies, url=url)
        except TypeError:
            try:
                return solver(cookies=cookies)
            except TypeError:
                return solver()

    if inspect.iscoroutinefunction(solver):
        return await _call()

    result = await asyncio.to_thread(_call)
    if inspect.iscoroutine(result):
        result = await result
    return result


async def _try_solve_captcha(client, search_id: int, url: str = "") -> bool:
    """Пытается решить капчу Avito через внешний Avito-Parser.

    Возвращает True, если удалось получить и применить cookies.
    """
    try:
        import avito_parser  # noqa: F401
    except ImportError:
        log.warning(
            "monitor: Avito-Parser не установлен — капча не решается, "
            "работает только ротация прокси"
        )
        return False

    # Ищем точку входа среди типичных имён экспортов
    solver = None
    solver_name = None
    for name in (
        "solve_captcha",
        "solve_captcha_for_url",
        "solve",
        "run",
        "run_solver",
        "run_avito_parser",
    ):
        fn = getattr(avito_parser, name, None)
        if callable(fn):
            solver = fn
            solver_name = name
            break

    if solver is None:
        log.warning(
            "monitor: Avito-Parser не экспортирует функцию решения "
            "(проверь экспорты модуля avito_parser)"
        )
        return False

    current_cookies = await _get_client_cookies(client)

    try:
        result = await asyncio.wait_for(
            _invoke_solver(solver, current_cookies, url),
            timeout=CAPTCHA_SOLVE_TIMEOUT_SEC,
        )
    except asyncio.TimeoutError:
        log.warning(
            "monitor: Avito-Parser таймаут (>%d сек) на поиске %s",
            CAPTCHA_SOLVE_TIMEOUT_SEC, search_id,
        )
        return False
    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception(
            "monitor: ошибка Avito-Parser (%s) на поиске %s",
            solver_name, search_id,
        )
        return False

    # Разбираем результат: dict / объект с .cookies / путь к JSON / True
    new_cookies: dict = {}

    if isinstance(result, dict):
        new_cookies = result.get("cookies", result)
    elif hasattr(result, "cookies"):
        cookies_attr = getattr(result, "cookies")
        if isinstance(cookies_attr, (dict, list)):
            new_cookies = cookies_attr
    elif isinstance(result, str):
        # Путь к JSON-файлу
        try:
            import json
            with open(result, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                new_cookies = data.get("cookies", data)
        except Exception:
            log.exception("monitor: не удалось прочитать JSON из %s", result)
    elif result is True:
        # Солвер сохранил cookies сам — пробуем штатные лоадеры
        for loader_name in ("load_cookies", "get_cookies", "read_cookies"):
            loader = getattr(avito_parser, loader_name, None)
            if callable(loader):
                try:
                    loaded = loader()
                    if inspect.isawaitable(loaded):
                        loaded = await loaded
                    if isinstance(loaded, (dict, list)):
                        new_cookies = loaded
                        break
                except Exception:
                    log.exception(
                        "monitor: ошибка вызова %s", loader_name,
                    )

    new_cookies = _normalize_cookies(new_cookies)

    if not new_cookies:
        log.warning(
            "monitor: Avito-Parser вернул пустые cookies на поиске %s",
            search_id,
        )
        return False

    applied = await _apply_cookies(client, new_cookies)
    if applied > 0:
        log.info(
            "monitor: поиск %s — капча решена через Avito-Parser, "
            "применено cookies: %d",
            search_id, applied,
        )
        return True

    log.warning(
        "monitor: Avito-Parser вернул %d cookies, но ни одно не применилось",
        len(new_cookies),
    )
    return False


# =====================================================================
# === конец блока интеграции Avito-Parser ===
# =====================================================================


async def _active_searches() -> list[dict]:
    return await oberkared.get_active_searches()


async def _get_proxy_pool() -> list[str | None]:
    try:
        proxies = await porster.get_free_proxies(limit=PROXY_POOL_LIMIT)
    except Exception:
        log.exception("monitor: не удалось прочитать proxies из БД")
        return [None]

    if not proxies:
        log.warning("monitor: прокси в БД нет — работаю со своего IP, жди 429")
        return [None]

    log.info("monitor: получено %d прокси из БД", len(proxies))
    return list(proxies)


async def _create_client(proxy: str | None) -> AsyncAvitoClient:
    client = AsyncAvitoClient(
        proxy=proxy,
        timeout=CLIENT_TIMEOUT,
        max_retries=CLIENT_MAX_RETRIES,
        tracker_db=None,
        enable_tracking=False,
    )
    await client.__aenter__()
    _setup_auto_masking(client)
   # _set_headers(client) для ебаната тупого это спецально
    return client


async def _close_client(client: AsyncAvitoClient | None) -> None:
    if client is None:
        return
    try:
        await client.__aexit__(None, None, None)
    except Exception:
        log.exception("monitor: ошибка закрытия клиента")


async def _process_search(
    bot: Bot,
    client: AsyncAvitoClient,
    row: dict,
) -> bool:
    search_id = int(row["search_id"])
    tg_id = int(row["tg_id"])
    url = str(row["url"] or "").strip()

    if not url:
        log.warning("monitor: у поиска %s пустая ссылка", search_id)
        return True

    scrape_timeout = _jitter(SCRAPE_TIMEOUT_MIN, SCRAPE_TIMEOUT_MAX)
    log.info("monitor: поиск %s — scrape (timeout=%.1f сек)", search_id, scrape_timeout)
    try:
        items = await asyncio.wait_for(
            client.scrape_page_items(url),
            timeout=scrape_timeout,
        )
    except asyncio.TimeoutError:
        log.warning(
            "monitor: таймаут scrape на поиске %s (>%.1f сек) — пропуск",
            search_id, scrape_timeout,
        )
        return True
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        if _needs_rotation(exc):
            log.warning(
                "monitor: поиск %s — 403/429 на scrape (%s), нужна ротация",
                search_id, type(exc).__name__,
            )
            return False
        raise

    now = datetime.now(timezone.utc)
    checkpoint = _last_check.get(search_id)

    if checkpoint is None:
        if items:
            test_item = items[0]
            test_item_id = _id(test_item)

            if test_item_id:
                log.info(
                    "monitor: ТЕСТ - отправляю первое объявление %s администраторам",
                    test_item_id,
                )

                for admin_id in ADMIN_IDS:
                    success = await send_new_item(bot, admin_id, test_item)

                    if success:
                        log.info(
                            "monitor: ТЕСТ УСПЕХ - объявление %s отправлено админу %s",
                            test_item_id, admin_id,
                        )
                    else:
                        log.error(
                            "monitor: ТЕСТ ПРОВАЛ - не удалось отправить объявление %s админу %s",
                            test_item_id, admin_id,
                        )

        for item in items:
            item_id = _id(item)
            if item_id:
                _remember(search_id, item_id)

        _last_check[search_id] = now
        log.info(
            "monitor: поиск %s инициализирован; объявлений: %s",
            search_id, len(items),
        )
        return True

    age_window = max(MIN_AGE_SEC, int((now - checkpoint).total_seconds()) + 120)
    seen_ids = _seen.get(search_id, set())
    enriched_dates = 0
    enrich_blocked = False
    hit_rate_limit = False

    for item in items:
        item_id = _id(item)

        if not item_id or item_id in seen_ids:
            continue

        if _date(item) is None:
            if enrich_blocked:
                continue

            await asyncio.sleep(_jitter(ENRICH_PAUSE_MIN, ENRICH_PAUSE_MAX))

            enrich_timeout = _jitter(ENRICH_TIMEOUT_MIN, ENRICH_TIMEOUT_MAX)
            try:
                await asyncio.wait_for(
                    client.enrich_item(item),
                    timeout=enrich_timeout,
                )
            except asyncio.TimeoutError:
                log.warning(
                    "monitor: таймаут enrich поиска %s (>%.1f сек) — стоп enrich",
                    search_id, enrich_timeout,
                )
                enrich_blocked = True
                continue
            except asyncio.CancelledError:
                raise
            except Exception as enrich_exc:
                if _needs_rotation(enrich_exc):
                    log.warning(
                        "monitor: enrich 403/429 на поиске %s — стоп enrich, "
                        "сигнал ротации",
                        search_id,
                    )
                    enrich_blocked = True
                    hit_rate_limit = True
                    continue
                raise

            if _date(item) is not None:
                enriched_dates += 1

    if enriched_dates:
        log.info(
            "monitor: поиск %s — получены даты для %s новых объявлений",
            search_id, enriched_dates,
        )

    recent = AdsFilter(max_age=age_window).apply(items)
    candidates = []
    candidate_ids = set()
    missing_dates = 0

    for item in recent:
        item_id = _id(item)
        published = _date(item)

        if not item_id or item_id in seen_ids:
            continue
        if item_id in candidate_ids:
            continue

        if published is not None:
            if published > checkpoint:
                candidates.append((item_id, item))
                candidate_ids.add(item_id)
            continue

        missing_dates += 1
        continue

    if missing_dates:
        log.warning(
            "monitor: %s объявлений поиска %s без published_at; "
            "проверка новых по позиции в выдаче",
            missing_dates, search_id,
        )

    all_ok = True

    for item_id, item in candidates:
        if not await send_new_item(bot, tg_id, item):
            _remember(search_id, item_id)
            continue

        try:
            await porster.create_notification(
                search_id=search_id,
                avito_id=item_id,
                title=str(getattr(item, "title", None) or ""),
                price=str(
                    getattr(item, "price_string", None)
                    or getattr(item, "price", None)
                    or ""
                ),
                url=str(getattr(item, "url", None) or ""),
            )
            _remember(search_id, item_id)
        except Exception:
            all_ok = False
            log.exception(
                "monitor: объявление %s отправлено, но не сохранено в БД",
                item_id,
            )

    if all_ok:
        _last_check[search_id] = now

    if candidates:
        log.info(
            "monitor: поиск %s — свежих объявлений: %s",
            search_id, len(candidates),
        )

    return not hit_rate_limit


async def monitor_loop(bot: Bot) -> None:
    log.info(
        "monitor: запущен | пауза между поисками=%d-%d сек | "
        "между циклами=%d-%d сек | retries=%d | "
        "scrape timeout=%d-%d | enrich timeout=%d-%d | "
        "ротаций на поиск=%d | пул прокси=%d | "
        "капча: Avito-Parser (макс. попыток=%d, таймаут=%d сек)",
        SEARCH_PAUSE_MIN, SEARCH_PAUSE_MAX,
        CHECK_INTERVAL_MIN, CHECK_INTERVAL_MAX,
        CLIENT_MAX_RETRIES,
        SCRAPE_TIMEOUT_MIN, SCRAPE_TIMEOUT_MAX,
        ENRICH_TIMEOUT_MIN, ENRICH_TIMEOUT_MAX,
        MAX_ROTATIONS_PER_SEARCH, PROXY_POOL_LIMIT,
        CAPTCHA_SOLVE_MAX_ATTEMPTS, CAPTCHA_SOLVE_TIMEOUT_SEC,
    )

    while True:
        try:
            warmup = _jitter(WARMUP_MIN, WARMUP_MAX)
            log.info("monitor: warmup %.1f сек", warmup)
            await asyncio.sleep(warmup)

            searches = await _active_searches()

            if searches:
                random.shuffle(searches)
                log.info(
                    "monitor: порядок поисков — %s",
                    [s["search_id"] for s in searches],
                )

                proxies = await _get_proxy_pool()
                proxy_idx = 0
                client = None
                total_429 = 0

                try:
                    client = await _create_client(proxies[proxy_idx])
                    log.info(
                        "monitor: стартовый прокси — %s",
                        "свой IP" if proxies[proxy_idx] is None
                        else f"#{proxy_idx + 1}",
                    )

                    for i, row in enumerate(searches):
                        if client is None:
                            log.warning(
                                "monitor: клиент недоступен — пропуск оставшихся поисков"
                            )
                            break

                        search_id = row["search_id"]
                        search_url = str(row.get("url") or "").strip()

                        # === MODIFIED: while-цикл с раздельными счётчиками
                        # ротаций и попыток решения капчи ===
                        rotation_attempt = 0
                        captcha_attempts = 0

                        while rotation_attempt <= MAX_ROTATIONS_PER_SEARCH:
                            if client is None:
                                log.warning(
                                    "monitor: поиск %s — клиент недоступен, пропуск",
                                    search_id,
                                )
                                break

                            try:
                                ok = await asyncio.wait_for(
                                    _process_search(bot, client, row),
                                    timeout=PROCESS_TIMEOUT,
                                )
                            except asyncio.TimeoutError:
                                log.warning(
                                    "monitor: таймаут обработки поиска %s (>%d сек)",
                                    search_id, PROCESS_TIMEOUT,
                                )
                                ok = True
                            except asyncio.CancelledError:
                                raise
                            except Exception:
                                log.exception(
                                    "monitor: ошибка поиска %s", search_id,
                                )
                                ok = True

                            if ok:
                                break

                            total_429 += 1
                            log.warning(
                                "monitor: поиск %s — 403/429 "
                                "(ротация %d/%d, капча %d/%d)",
                                search_id,
                                rotation_attempt + 1,
                                MAX_ROTATIONS_PER_SEARCH + 1,
                                captcha_attempts,
                                CAPTCHA_SOLVE_MAX_ATTEMPTS,
                            )

                            # === NEW: сначала пробуем решить капчу через Avito-Parser.
                            # Решение капчи НЕ расходует лимит ротаций.
                            if (
                                captcha_attempts < CAPTCHA_SOLVE_MAX_ATTEMPTS
                                and client is not None
                            ):
                                captcha_attempts += 1
                                solved = await _try_solve_captcha(
                                    client, search_id, search_url,
                                )
                                if solved:
                                    log.info(
                                        "monitor: поиск %s — капча решена "
                                        "(попытка %d/%d), повтор без ротации прокси",
                                        search_id,
                                        captcha_attempts,
                                        CAPTCHA_SOLVE_MAX_ATTEMPTS,
                                    )
                                    # повторяем тот же поиск на том же прокси,
                                    # НЕ инкрементируя rotation_attempt
                                    continue

                            # === Ротация прокси (оригинальная логика) ===
                            rotation_attempt += 1

                            if rotation_attempt > MAX_ROTATIONS_PER_SEARCH:
                                log.warning(
                                    "monitor: поиск %s — исчерпан лимит ротаций (%d), пропуск",
                                    search_id, MAX_ROTATIONS_PER_SEARCH,
                                )
                                break

                            next_idx = (proxy_idx + 1) % len(proxies)
                            if next_idx == proxy_idx:
                                log.warning(
                                    "monitor: поиск %s — прокси для ротации нет "
                                    "(в БД один/ноль), пропуск",
                                    search_id,
                                )
                                break

                            proxy_idx = next_idx
                            log.info(
                                "monitor: поиск %s — ротация прокси на #%d",
                                search_id, proxy_idx + 1,
                            )

                            await _close_client(client)
                            client = None

                            try:
                                client = await _create_client(proxies[proxy_idx])
                            except Exception:
                                log.exception(
                                    "monitor: не удалось создать клиент на прокси #%d",
                                    proxy_idx + 1,
                                )

                        if i < len(searches) - 1 and client is not None:
                            if total_429 > 0:
                                pause = _jitter(
                                    SEARCH_PAUSE_AFTER_429_MIN,
                                    SEARCH_PAUSE_AFTER_429_MAX,
                                )
                                log.info(
                                    "monitor: пауза %.1f сек после 429 перед поиском %s",
                                    pause, searches[i + 1]["search_id"],
                                )
                            else:
                                pause = _jitter(
                                    SEARCH_PAUSE_MIN,
                                    SEARCH_PAUSE_MAX,
                                )
                                log.info(
                                    "monitor: пауза %.1f сек перед поиском %s",
                                    pause, searches[i + 1]["search_id"],
                                )

                            await asyncio.sleep(pause)

                    if total_429:
                        log.warning(
                            "monitor: цикл завершён, 403/429 на %d попытках",
                            total_429,
                        )
                    else:
                        log.info(
                            "monitor: цикл завершён БЕЗ 403/429 (%d поисков)",
                            len(searches),
                        )

                finally:
                    await _close_client(client)

            else:
                log.debug("monitor: активных поисков нет")

        except asyncio.CancelledError:
            log.info("monitor: остановлен")
            raise
        except Exception:
            log.exception("monitor: ошибка цикла")

        sleep_between = _jitter(CHECK_INTERVAL_MIN, CHECK_INTERVAL_MAX)
        log.info("monitor: пауза %.0f сек до следующего цикла", sleep_between)
        await asyncio.sleep(sleep_between)
