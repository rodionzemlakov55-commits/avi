"""Упрощённый мониторинг Avito для MVP. Схему PostgreSQL не меняет."""

import asyncio
from collections import deque
from datetime import datetime, timezone, timedelta
import random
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

CHECK_INTERVAL_SEC     = MONITOR_CHECK_INTERVAL_SEC
SCRAPE_TIMEOUT_SEC     = MONITOR_SCRAPE_TIMEOUT_SEC
MIN_AGE_SEC            = MONITOR_MIN_AGE_SEC
SEEN_LIMIT             = MONITOR_SEEN_LIMIT
SEARCH_PAUSE_SEC       = MONITOR_SEARCH_PAUSE_SEC
RATE_LIMIT_BACKOFF_SEC = MONITOR_RATE_LIMIT_BACKOFF_SEC

# --- Лимит HTTP-запросов: 30 в минуту (sliding window 60 сек) ---
RATE_LIMIT_PER_MIN = 30
RATE_WINDOW_SEC    = 60
_request_times: deque = deque()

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
# После перезапуска первый проход будет базовым.
_last_check: dict[int, datetime] = {}
_seen: dict[int, set[str]] = {}


def _set_headers(client: AsyncAvitoClient) -> None:
    """Попытка установить заголовки через transport SDK."""
    original_request = client.transport.request

    async def request_with_headers(method, url, headers=None, **kwargs):
        return await original_request(
            method,
            url,
            headers=HEADERS,
            **kwargs,
        )

    client.transport.request = request_with_headers

    try:
        import curl_cffi  # noqa: F401
    except ImportError:
        log.warning(
            "curl_cffi отсутствует: TLS-отпечаток Chrome 124 недоступен"
        )
    else:
        client.transport.impersonate = "chrome124"
        log.info("monitor: TLS-отпечаток chrome124 применён")


def _instrument_rate_limit(client: AsyncAvitoClient) -> None:
    """Считает КАЖДЫЙ HTTP-запрос (scrape + enrich + любые ретраи)
    и держит 30 запросов / 60 сек (sliding window).
    """
    orig = client.transport.request

    async def wrapped(method, url, **kwargs):
        while True:
            now = datetime.now(timezone.utc)
            cutoff = now - timedelta(seconds=RATE_WINDOW_SEC)

            # выбрасываем всё, что старше окна
            while _request_times and _request_times[0] < cutoff:
                _request_times.popleft()

            if len(_request_times) < RATE_LIMIT_PER_MIN:
                _request_times.append(now)
                break

            wait = max(
                0.5,
                (_request_times[0] + timedelta(seconds=RATE_WINDOW_SEC) - now).total_seconds(),
            )
            log.debug("monitor: rate limit %s/мин — жду %.1f сек", RATE_LIMIT_PER_MIN, wait)
            await asyncio.sleep(wait)

        return await orig(method, url, **kwargs)

    client.transport.request = wrapped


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
    """429 от avito-sdk.

    SDK кидает RuntimeError('... failed after N attempts: <url>') from last_error.
    Ни в тексте, ни в __cause__ нет надёжного .status == 429,
    поэтому считаем любую такую ошибку rate-limit'ом.
    """
    cause = exc.__cause__ or exc
    status = getattr(cause, "status", None) or getattr(cause, "status_code", None)
    if status == 429 or status == 439 or status == 403:
        return True

    text = f"{exc} {cause}".lower()
    if "429" in text or "439" in text or "rate limited" in text or "too many requests" in text:
        return True

    if isinstance(exc, RuntimeError) and "attempts" in text:
        return True

    return False


async def _active_searches() -> list[dict]:
    """Получить поиски через фасад."""
    return await oberkared.get_active_searches()


async def _pick_proxy() -> str | None:
    """Берёт первый свободный прокси из БД, если он есть.

    Пока прокси в БД нет — работаем со своего IP.
    Формат строки, которую ждёт AsyncAvitoClient, сверяй по доке SDK
    (обычно 'http://user:pass@host:port').
    """
    try:
        proxies = await porster.get_free_proxies(limit=1)
    except Exception:
        log.exception("monitor: не удалось прочитать proxies из БД")
        return None

    if proxies:
        log.info("monitor: использую прокси из БД")
        return proxies[0]

    log.warning(
        "monitor: прокси в БД нет — работаю со своего IP, жди 429"
    )
    return None


async def _process_search(
    bot: Bot,
    client: AsyncAvitoClient,
    row: dict,
) -> None:

    search_id = int(row["search_id"])
    tg_id = int(row["tg_id"])
    url = str(row["url"] or "").strip()

    if not url:
        log.warning(
            "monitor: у поиска %s пустая ссылка",
            search_id,
        )
        return

    # Рандомная пауза перед запросом — не бьём «ровно по таймеру».
    await asyncio.sleep(random.uniform(1.5, 4.0))

    # Один запрос Avito для одного поиска.
    try:
        items = await asyncio.wait_for(
            client.scrape_page_items(url),
            timeout=SCRAPE_TIMEOUT_SEC,
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        if _is_rate_limited(exc):
            log.warning(
                "monitor: 429 на поиске %s — пауза %s сек",
                search_id,
                RATE_LIMIT_BACKOFF_SEC,
            )
            await asyncio.sleep(RATE_LIMIT_BACKOFF_SEC)
            return
        raise

    now = datetime.now(timezone.utc)
    checkpoint = _last_check.get(search_id)

    # ПЕРВЫЙ ПРОХОД: тестируем отправку первого объявления администраторам.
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
                    success = await send_new_item(
                        bot,
                        admin_id,
                        test_item,
                    )

                    if success:
                        log.info(
                            "monitor: ТЕСТ УСПЕХ - объявление %s отправлено админу %s",
                            test_item_id,
                            admin_id,
                        )
                    else:
                        log.error(
                            "monitor: ТЕСТ ПРОВАЛ - не удалось отправить объявление %s админу %s",
                            test_item_id,
                            admin_id,
                        )

        # Запоминаем все объявления.
        for item in items:
            item_id = _id(item)
            if item_id:
                _remember(search_id, item_id)

        _last_check[search_id] = now

        log.info(
            "monitor: поиск %s инициализирован; объявлений: %s",
            search_id,
            len(items),
        )
        return

    age_window = max(
        MIN_AGE_SEC,
        int((now - checkpoint).total_seconds()) + 120,
    )
    seen_ids = _seen.get(search_id, set())
    enriched_dates = 0

    for item in items:
        item_id = _id(item)

        if not item_id or item_id in seen_ids:
            continue

        if _date(item) is None:
            # Человеческая пауза перед запросом к API (рандом расширен).
            await asyncio.sleep(random.uniform(2.5, 6.5))

            try:
                await client.enrich_item(item)
            except Exception as enrich_exc:
                if _is_rate_limited(enrich_exc) or "403" in str(enrich_exc):
                    log.warning("monitor: enrich_item заблокирован (403/429). Пропускаем.")
                    continue
                raise

            if _date(item) is not None:
                enriched_dates += 1

    if enriched_dates:
        log.info(
            "monitor: поиск %s — получены даты для %s новых объявлений",
            search_id,
            enriched_dates,
        )
    recent = AdsFilter(max_age=age_window).apply(items)

    candidates = []
    candidate_ids = set()
    missing_dates = 0

    # Находим позицию первого уже известного объявления.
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

        # Если дата есть — используем её.
        if published is not None:
            if published > checkpoint:
                candidates.append((item_id, item))
                candidate_ids.add(item_id)
            continue

        # Если даты нет — проверяем позицию в выдаче.
        missing_dates += 1
        continue

    if missing_dates:
        log.warning(
            "monitor: %s объявлений поиска %s без published_at; "
            "проверка новых по позиции в выдаче",
            missing_dates,
            search_id,
        )

    # Отправка объявлений строго по одному.
    all_ok = True

    for item_id, item in candidates:

        if not await send_new_item(bot, tg_id, item):
            # Не повторяем неудачную отправку каждый цикл.
            _remember(search_id, item_id)
            continue

        # Сохраняем историю после успешной отправки.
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

    # Двигаем контрольную точку после обработки.
    if all_ok:
        _last_check[search_id] = now

    if candidates:
        log.info(
            "monitor: поиск %s — свежих объявлений: %s",
            search_id,
            len(candidates),
        )


async def monitor_loop(bot: Bot) -> None:
    """Фоновый цикл. Вызывается из run.py как monitor_loop(bot)."""

    log.info(
        "monitor: запущен, интервал %s сек., пауза между поисками %s сек., "
        "лимит %s зап/мин.",
        CHECK_INTERVAL_SEC,
        SEARCH_PAUSE_SEC,
        RATE_LIMIT_PER_MIN,
    )

    while True:
        try:
            searches = await _active_searches()

            if searches:
                proxy = await _pick_proxy()

                async with AsyncAvitoClient(
                    proxy=proxy,
                    timeout=40,          # было 25 — меньше обрывов, меньше ретраев
                    max_retries=0,       # было 2 — SDK-ретраи 2–4 сек добивают до 403
                    tracker_db=None,
                    enable_tracking=False,
                ) as client:
                    _setup_auto_masking(client)
                    _instrument_rate_limit(client)   # лимитер 30/мин на транспорт

                    # Важно: последовательная обработка.
                    # Никакого asyncio.gather для ссылок.
                    for i, row in enumerate(searches):
                        try:
                            await _process_search(bot, client, row)

                        except asyncio.CancelledError:
                            raise

                        except Exception:
                            log.exception(
                                "monitor: ошибка поиска %s",
                                row["search_id"],
                            )

                        # Пауза между поисками, кроме последнего.
                        if i < len(searches) - 1:
                            await asyncio.sleep(
                                SEARCH_PAUSE_SEC + random.uniform(1.0, 4.0)
                            )

            else:
                log.debug("monitor: активных поисков нет")

        except asyncio.CancelledError:
            log.info("monitor: остановлен")
            raise

        except Exception:
            log.exception("monitor: ошибка цикла")

        await asyncio.sleep(CHECK_INTERVAL_SEC)
