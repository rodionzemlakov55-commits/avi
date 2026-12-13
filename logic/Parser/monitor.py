"""Упрощённый мониторинг Avito для MVP. Схему PostgreSQL не меняет."""
from urllib.parse import urlparse
import asyncio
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

# Адаптив: 429 на >=N поисках → паузы ×M
RATE_LIMIT_ADAPT_THRESHOLD = 2
RATE_LIMIT_ADAPT_MULTIPLIER = 1.5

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


def _is_rate_limited(exc: BaseException) -> bool:
    """429/439 от avito-sdk."""
    cause = exc.__cause__ or exc
    status = getattr(cause, "status", None) or getattr(cause, "status_code", None)
    if status == 429 or status == 439:
        return True
    text = f"{exc} {cause}".lower()
    if "429" in text or "439" in text or "rate limited" in text or "too many requests" in text:
        return True
    if isinstance(exc, RuntimeError) and "attempts" in text:
        return True
    return False


# ===== БД: поиски и прокси (как в оригинале) =====
async def _active_searches() -> list[dict]:
    return await oberkared.get_active_searches()


async def _pick_proxy() -> str | None:
    try:
        proxies = await porster.get_free_proxies(limit=1)
    except Exception:
        log.exception("monitor: не удалось прочитать proxies из БД")
        return None

    if proxies:
        log.info("monitor: использую прокси из БД")
        return proxies[0]

    log.warning("monitor: прокси в БД нет — работаю со своего IP, жди 429")
    return None


# ===== ОБРАБОТКА ОДНОГО ПОИСКА (оригинал + bool + таймауты) =====
async def _process_search(
    bot: Bot,
    client: AsyncAvitoClient,
    row: dict,
) -> bool:
    """True = прошёл, False = 429 (для adaptive)."""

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
        if _is_rate_limited(exc):
            # ===== ДОПОЛНЕНИЕ: НЕ sleep(600) — return False, adaptive сам разберётся =====
            log.warning("monitor: 429 на поиске %s — пропуск", search_id)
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

    for item in items:
        item_id = _id(item)

        if not item_id or item_id in seen_ids:
            continue

        if _date(item) is None:
            if enrich_blocked:
                continue

            # ===== ДОПОЛНЕНИЕ: пауза 4-9 сек (было 2.5-5.5) =====
            await asyncio.sleep(_jitter(ENRICH_PAUSE_MIN, ENRICH_PAUSE_MAX))

            # ===== ДОПОЛНЕНИЕ: enrich timeout jitter (в оригинале — без) =====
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
            except Exception as enrich_exc:
                if _is_rate_limited(enrich_exc):
                    log.warning(
                        "monitor: enrich 429/403 на поиске %s — прекращаю enrich",
                        search_id,
                    )
                    enrich_blocked = True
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

    # first_seen_index — как в оригинале (мёртвый код, но оставил)
    first_seen_index = next(
        (
            index
            for index, item in enumerate(recent)
            if _id(item) in seen_ids
        ),
        None,
    )

    for index, item in enumerate(recent):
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

    # Отправка объявлений строго по одному (как в оригинале)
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

    return True


# ===== ФОНОВЫЙ ЦИКЛ (оригинал + warmup + shuffle + adaptive) =====
async def monitor_loop(bot: Bot) -> None:
    log.info(
        "monitor: запущен | пауза между поисками=%d-%d сек | "
        "между циклами=%d-%d сек | retries=%d | "
        "scrape timeout=%d-%d | enrich timeout=%d-%d",
        SEARCH_PAUSE_MIN, SEARCH_PAUSE_MAX,
        CHECK_INTERVAL_MIN, CHECK_INTERVAL_MAX,
        CLIENT_MAX_RETRIES,
        SCRAPE_TIMEOUT_MIN, SCRAPE_TIMEOUT_MAX,
        ENRICH_TIMEOUT_MIN, ENRICH_TIMEOUT_MAX,
    )

    while True:
        try:
            # ===== ДОПОЛНЕНИЕ: warmup 5-30 сек =====
            warmup = _jitter(WARMUP_MIN, WARMUP_MAX)
            log.info("monitor: warmup %.1f сек", warmup)
            await asyncio.sleep(warmup)

            searches = await _active_searches()

            if searches:
                # ===== ДОПОЛНЕНИЕ: shuffle порядок =====
                random.shuffle(searches)
                log.info(
                    "monitor: порядок поисков — %s",
                    [s["search_id"] for s in searches],
                )

                proxy = await _pick_proxy()

                async with AsyncAvitoClient(
                    proxy=proxy,
                    timeout=CLIENT_TIMEOUT,
                    max_retries=CLIENT_MAX_RETRIES,
                    tracker_db=None,
                    enable_tracking=False,
                ) as client:
                    _setup_auto_masking(client)

                    rate_limited_count = 0

                    for i, row in enumerate(searches):
                        try:
                            # ===== ДОПОЛНЕНИЕ: таймаут на весь _process_search =====
                            ok = await asyncio.wait_for(
                                _process_search(bot, client, row),
                                timeout=PROCESS_TIMEOUT,
                            )
                            if not ok:
                                rate_limited_count += 1
                        except asyncio.TimeoutError:
                            log.warning(
                                "monitor: таймаут обработки поиска %s (>%d сек)",
                                row["search_id"], PROCESS_TIMEOUT,
                            )
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            log.exception(
                                "monitor: ошибка поиска %s",
                                row["search_id"],
                            )

                        # ===== ДОПОЛНЕНИЕ: пауза между поисками (jitter + adaptive) =====
                        if i < len(searches) - 1:
                            mult = (
                                RATE_LIMIT_ADAPT_MULTIPLIER
                                if rate_limited_count >= RATE_LIMIT_ADAPT_THRESHOLD
                                else 1.0
                            )

                            if rate_limited_count > 0:
                                pause = _jitter(
                                    SEARCH_PAUSE_AFTER_429_MIN,
                                    SEARCH_PAUSE_AFTER_429_MAX,
                                ) * mult
                                log.info(
                                    "monitor: пауза %.1f сек после 429 "
                                    "(mult=%.1f) перед поиском %s",
                                    pause, mult, searches[i + 1]["search_id"],
                                )
                            else:
                                pause = _jitter(
                                    SEARCH_PAUSE_MIN,
                                    SEARCH_PAUSE_MAX,
                                ) * mult
                                log.info(
                                    "monitor: пауза %.1f сек перед поиском %s",
                                    pause, searches[i + 1]["search_id"],
                                )

                            await asyncio.sleep(pause)

                    if rate_limited_count:
                        log.warning(
                            "monitor: цикл завершён, 429 на %d/%d поисках",
                            rate_limited_count, len(searches),
                        )
                    else:
                        log.info(
                            "monitor: цикл завершён БЕЗ 429 (%d поисков)",
                            len(searches),
                        )

            else:
                log.debug("monitor: активных поисков нет")

        except asyncio.CancelledError:
            log.info("monitor: остановлен")
            raise
        except Exception:
            log.exception("monitor: ошибка цикла")

        # ===== ДОПОЛНЕНИЕ: пауза между циклами (jitter) =====
        sleep_between = _jitter(CHECK_INTERVAL_MIN, CHECK_INTERVAL_MAX)
        log.info("monitor: пауза %.0f сек до следующего цикла", sleep_between)
        await asyncio.sleep(sleep_between)
