"""Упрощённый мониторинг Avito для MVP. Схему PostgreSQL не меняет.
Ротация прокси на 429/439/403 без cooldown и health-check."""
from urllib.parse import urlparse
import asyncio
import os
import random
from datetime import datetime, timezone
from pathlib import Path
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

# ===== ТРИГГЕР ВНЕОЧЕРЕДНОЙ СМЕНЫ COOKIES =====
TRIGGER_FILE = Path(os.getenv("DATA_DIR", "/app/data")) / "cookies.refresh.trigger"


def _trigger_cookies_refresh() -> None:
    """Ставит файл-триггер для refresh_cookies.py — тот обновит cookies.json."""
    try:
        TRIGGER_FILE.parent.mkdir(parents=True, exist_ok=True)
        TRIGGER_FILE.touch()
        log.info("monitor: запрошена внеочередная смена cookies")
    except Exception as e:
        log.warning("monitor: не удалось поставить trigger смены cookies: %s", e)


# ===== ОРИГИНАЛЬНЫЕ (из конфига) — но с «полом» =====
MIN_AGE_SEC            = MONITOR_MIN_AGE_SEC
SEEN_LIMIT             = MONITOR_SEEN_LIMIT
RATE_LIMIT_BACKOFF_SEC = MONITOR_RATE_LIMIT_BACKOFF_SEC

# ===== ДОПОЛНЕНИЕ ИЗ ТЕСТА: пауза между поисками ≥105 сек (jitter) =====
SEARCH_PAUSE_MIN = max(MONITOR_SEARCH_PAUSE_SEC, 105)
SEARCH_PAUSE_MAX = SEARCH_PAUSE_MIN + 90                     # 105-195

# После 429 — больше (дать IP отдохнуть)
SEARCH_PAUSE_AFTER_429_MIN = 180
SEARCH_PAUSE_AFTER_429_MAX = 300

# Warmup перед циклом (циклы не ровно по часам)
WARMUP_MIN = 5
WARMUP_MAX = 30

# Между циклами — jitter от конфига
CHECK_INTERVAL_MIN = max(MONITOR_CHECK_INTERVAL_SEC, 720)
CHECK_INTERVAL_MAX = CHECK_INTERVAL_MIN + 360                 # 720-1080

# Scrape timeout — jitter с полом от конфига
SCRAPE_TIMEOUT_MIN = max(MONITOR_SCRAPE_TIMEOUT_SEC, 75)
SCRAPE_TIMEOUT_MAX = SCRAPE_TIMEOUT_MIN + 30                  # 75-105

# Enrich timeout — jitter
ENRICH_TIMEOUT_MIN = 35
ENRICH_TIMEOUT_MAX = 55

# Пауза перед КАЖДЫМ enrich — jitter
ENRICH_PAUSE_MIN = 4.0
ENRICH_PAUSE_MAX = 9.0

# Верхняя граница на весь _process_search
PROCESS_TIMEOUT = 300

# HTTP-соединение в клиенте
CLIENT_TIMEOUT = 30
CLIENT_MAX_RETRIES = 1

# ===== НОВОЕ: ротация прокси =====
# Сколько раз пробуем сменить прокси на один поиск, прежде чем пропустить его.
MAX_ROTATIONS_PER_SEARCH = 3
# Сколько прокси тянем из БД за раз.
PROXY_POOL_LIMIT = 10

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

# Временное состояние в RAM.
_last_check: dict[int, datetime] = {}
_seen: dict[int, set[str]] = {}


# ===== JITTER-ХЕЛПЕРЫ =====
def _jitter(min_sec: float, max_sec: float) -> float:
    return random.uniform(min_sec, max_sec)


def _set_headers(client: AsyncAvitoClient) -> None:
    """Попытка установить заголовки через transport SDK."""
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


# ===== НОВОЕ: детектор «нужна ротация прокси» =====
def _needs_rotation(exc: BaseException) -> bool:
    """403/429/439 от Avito или сбой прокси → нужно менять IP."""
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


# ===== БД: поиски и прокси =====
async def _active_searches() -> list[dict]:
    return await oberkared.get_active_searches()


async def _get_proxy_pool() -> list[str | None]:
    """Пул прокси из БД. Если пусто/БД недоступна — [None] (свой IP)."""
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


# ===== НОВОЕ: жизненный цикл клиента =====
async def _create_client(proxy: str | None) -> AsyncAvitoClient:
    """Создаёт и «входит» в новый клиент с заданным прокси + маскировкой."""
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


# ===== ОБРАБОТКА ОДНОГО ПОИСКА =====
async def _process_search(
    bot: Bot,
    client: AsyncAvitoClient,
    row: dict,
) -> bool:
    """True = всё чисто; False = был 429/439/403 → нужна ротация прокси."""

    search_id = int(row["search_id"])
    tg_id = int(row["tg_id"])
    url = str(row["url"] or "").strip()

    if not url:
        log.warning("monitor: у поиска %s пустая ссылка", search_id)
        return True

    # ===== ТАЙМАУТ: scrape (jitter) =====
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

    # ПЕРВЫЙ ПРОХОД: тест-блок админам (как в оригинале)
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

            # пауза 4-9 сек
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


# ===== ФОНОВЫЙ ЦИКЛ =====
async def monitor_loop(bot: Bot) -> None:
    log.info(
        "monitor: запущен | пауза между поисками=%d-%d сек | "
        "между циклами=%d-%d сек | retries=%d | "
        "scrape timeout=%d-%d | enrich timeout=%d-%d | "
        "ротаций на поиск=%d | пул прокси=%d",
        SEARCH_PAUSE_MIN, SEARCH_PAUSE_MAX,
        CHECK_INTERVAL_MIN, CHECK_INTERVAL_MAX,
        CLIENT_MAX_RETRIES,
        SCRAPE_TIMEOUT_MIN, SCRAPE_TIMEOUT_MAX,
        ENRICH_TIMEOUT_MIN, ENRICH_TIMEOUT_MAX,
        MAX_ROTATIONS_PER_SEARCH, PROXY_POOL_LIMIT,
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
                        refresh_triggered = False  # один триггер на поиск

                        # ===== ЦИКЛ РЕТРАЕВ С РОТАЦИЕЙ ПРОКСИ =====
                        for attempt in range(MAX_ROTATIONS_PER_SEARCH + 1):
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
                                ok = True  # таймаут ≠ бан, не ротируем
                            except asyncio.CancelledError:
                                raise
                            except Exception:
                                log.exception(
                                    "monitor: ошибка поиска %s", search_id,
                                )
                                ok = True  # прочие ошибки не ротируем

                            if ok:
                                break

                            total_429 += 1
                            log.warning(
                                "monitor: поиск %s — 403/429 (attempt %d/%d)",
                                search_id, attempt + 1,
                                MAX_ROTATIONS_PER_SEARCH + 1,
                            )

                            # ===== ТРИГГЕР СМЕНЫ COOKIES (один раз на поиск) =====
                            if not refresh_triggered:
                                _trigger_cookies_refresh()
                                refresh_triggered = True

                            if attempt >= MAX_ROTATIONS_PER_SEARCH:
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
                                # client остаётся None → выйдем из цикла поисков

                        # ===== ПАУЗА МЕЖДУ ПОИСКАМИ =====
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
