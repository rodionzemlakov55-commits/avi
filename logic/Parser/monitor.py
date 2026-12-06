"""Упрощённый мониторинг Avito для MVP. Схему PostgreSQL не меняет."""

import asyncio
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

# --- Настройки смены прокси ---
PROXY_POOL_SIZE              = 5      # максимум прокси из БД
PROXY_COOLDOWN_MINUTES       = 30     # сколько минут прокси «сгоревший» после 403
MAX_PROXY_SWITCHES_PER_SEARCH = 3     # защита от бесконечного цикла

# In-memory cooldown: {proxy_url: until_datetime}
_proxy_cooldown: dict[str, datetime] = {}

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


class _ProxyBurned(Exception):
    """Сигнал наверх: текущий прокси получил 403, нужен новый."""

    def __init__(self, proxy: str | None):
        self.proxy = proxy
        super().__init__(f"proxy burned: {proxy}")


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


def _burn_proxy(proxy: str | None) -> None:
    if not proxy:
        return
    until = datetime.now(timezone.utc) + timedelta(minutes=PROXY_COOLDOWN_MINUTES)
    _proxy_cooldown[proxy] = until
    log.warning(
        "monitor: прокси %s в cooldown до %s (403)",
        proxy,
        until.strftime("%H:%M:%S"),
    )


def _is_proxy_burned(proxy: str) -> bool:
    until = _proxy_cooldown.get(proxy)
    if until is None:
        return False
    if datetime.now(timezone.utc) >= until:
        _proxy_cooldown.pop(proxy, None)
        return False
    return True


def _status_of(exc: BaseException) -> int | None:
    """Достаёт HTTP-статус из исключения SDK, если он есть."""
    cause = exc.__cause__ or exc
    for attr in ("status", "status_code", "code"):
        val = getattr(cause, attr, None)
        if isinstance(val, int):
            return val

    text = f"{exc} {cause}".lower()
    if "403" in text:
        return 403
    if "429" in text or "439" in text:
        return 429
    return None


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
    if status == 429 or status == 439:
        return True

    text = f"{exc} {cause}".lower()
    if (
        "429" in text
        or "439" in text
        or "rate limited" in text
        or "too many requests" in text
    ):
        return True

    if isinstance(exc, RuntimeError) and "attempts" in text:
        return True

    return False


async def _active_searches() -> list[dict]:
    """Получить поиски через фасад."""
    return await oberkared.get_active_searches()


async def _pick_proxy() -> str | None:
    """Берёт из БД прокси, который НЕ в cooldown.

    Если все в cooldown — возвращает None (вызывающий ждёт).
    """
    try:
        proxies = await porster.get_free_proxies(limit=PROXY_POOL_SIZE)
    except Exception:
        log.exception("monitor: не удалось прочитать proxies из БД")
        return None

    if not proxies:
        log.warning("monitor: прокси в БД нет — работаю со своего IP")
        return None

    alive = [p for p in proxies if not _is_proxy_burned(p)]

    if not alive:
        log.warning(
            "monitor: все %s прокси в cooldown, жду",
            len(proxies),
        )
        return None

    chosen = random.choice(alive)
    log.info("monitor: использую прокси из БД (%s)", chosen)
    return chosen


async def _process_search(
    bot: Bot,
    client: AsyncAvitoClient,
    row: dict,
    proxy: str | None,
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

    # --- SCRAPE ---
    try:
        items = await asyncio.wait_for(
            client.scrape_page_items(url),
            timeout=SCRAPE_TIMEOUT_SEC,
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        status = _status_of(exc)

        if status == 403:
            log.warning(
                "monitor: 403 на scrape поиска %s — меняю прокси",
                search_id,
            )
            _burn_proxy(proxy)
            raise _ProxyBurned(proxy)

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

    # --- ПЕРВЫЙ ПРОХОД: тест админам + запоминание ---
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
                            test_item_id,
                            admin_id,
                        )
                    else:
                        log.error(
                            "monitor: ТЕСТ ПРОВАЛ - не удалось отправить объявление %s админу %s",
                            test_item_id,
                            admin_id,
                        )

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

    # --- ENRICH ---
    age_window = max(
        MIN_AGE_SEC,
        int((now - checkpoint).total_seconds()) + 120,
    )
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

            # Пауза перед КАЖДЫМ enrich — API карточек самый чувствительный
            await asyncio.sleep(random.uniform(2.5, 5.5))

            try:
                await client.enrich_item(item)
            except Exception as enrich_exc:
                status = _status_of(enrich_exc)

                if status == 403:
                    # 403 на enrich — прокси сгорел, но поиск НЕ прерываем:
                    # уже полученные items важнее одной даты.
                    log.warning(
                        "monitor: 403 на enrich поиска %s — "
                        "помечаю прокси сгоревшим, enrich до след. цикла",
                        search_id,
                    )
                    _burn_proxy(proxy)
                    enrich_blocked = True
                    continue

                if _is_rate_limited(enrich_exc):
                    log.warning(
                        "monitor: 429 на enrich поиска %s — "
                        "прекращаю enrich до след. цикла",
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
            search_id,
            enriched_dates,
        )

    # --- ФИЛЬТРАЦИЯ ---
    recent = AdsFilter(max_age=age_window).apply(items)

    candidates = []
    candidate_ids = set()
    missing_dates = 0

    # Мёртвый код оставлен по просьбе — не используется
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
            missing_dates,
            search_id,
        )

    # --- ОТПРАВКА ---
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
            search_id,
            len(candidates),
        )


async def monitor_loop(bot: Bot) -> None:
    """Фоновый цикл. Вызывается из run.py как monitor_loop(bot)."""

    log.info(
        "monitor: запущен, интервал %s сек., пауза между поисками %s сек., "
        "пул прокси: %s, cooldown: %s мин.",
        CHECK_INTERVAL_SEC,
        SEARCH_PAUSE_SEC,
        PROXY_POOL_SIZE,
        PROXY_COOLDOWN_MINUTES,
    )

    while True:
        try:
            searches = await _active_searches()

            if not searches:
                log.debug("monitor: активных поисков нет")
                await asyncio.sleep(CHECK_INTERVAL_SEC)
                continue

            i = 0
            switches_for_current = 0

            while i < len(searches):
                proxy = await _pick_proxy()

                if proxy is None and _proxy_cooldown:
                    log.warning("monitor: нет живых прокси, жду 60 сек")
                    await asyncio.sleep(60)
                    continue

                burned = False

                try:
                    async with AsyncAvitoClient(
                        proxy=proxy,
                        timeout=25,
                        max_retries=2,
                        tracker_db=None,
                        enable_tracking=False,
                    ) as client:
                        _setup_auto_masking(client)

                        while i < len(searches):
                            row = searches[i]

                            try:
                                await _process_search(bot, client, row, proxy)

                            except _ProxyBurned:
                                burned = True
                                break

                            except asyncio.CancelledError:
                                raise

                            except Exception:
                                log.exception(
                                    "monitor: ошибка поиска %s",
                                    row["search_id"],
                                )

                            i += 1
                            switches_for_current = 0

                            if i < len(searches):
                                await asyncio.sleep(SEARCH_PAUSE_SEC)

                except _ProxyBurned:
                    burned = True

                if burned:
                    switches_for_current += 1

                    if switches_for_current >= MAX_PROXY_SWITCHES_PER_SEARCH:
                        log.error(
                            "monitor: поиск %s — %s прокси подряд сгорели, "
                            "пропускаю поиск",
                            searches[i]["search_id"],
                            switches_for_current,
                        )
                        i += 1
                        switches_for_current = 0
                    else:
                        log.warning(
                            "monitor: меняю прокси для поиска %s (попытка %s/%s)",
                            searches[i]["search_id"],
                            switches_for_current,
                            MAX_PROXY_SWITCHES_PER_SEARCH,
                        )
                    # i не увеличиваем — повторяем тот же поиск с новым прокси

        except asyncio.CancelledError:
            log.info("monitor: остановлен")
            raise

        except Exception:
            log.exception("monitor: ошибка цикла")

        await asyncio.sleep(CHECK_INTERVAL_SEC)
