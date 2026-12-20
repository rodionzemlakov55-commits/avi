"""Релизный мониторинг Avito на Camoucat/AvitoParser.

Сохраняет интеграцию релиза с PostgreSQL и Telegram.
CAPTCHA solver отключён.

При сетевой ошибке, тайм-ауте или отсутствии HTML выполняется
ровно одна резервная загрузка через другой прокси из БД.

HTTP 403/429/439 считаются ограничением доступа:
текущий цикл запросов прекращается.
"""

import asyncio
import logging
import random
import re
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo

from aiogram import Bot

from vendor.avito_monitor_bot.parser.engine import AvitoParser
from .cookies import load_cookies, apply_cookies_to_parser
from logic.Tg.usersparser import send_new_item
from system.Bd import oberkared, porster
from system.Logger import get_logger
from system.conf.CONFIG import (
    MONITOR_MIN_AGE_SEC,
    MONITOR_SEEN_LIMIT,
)


log = get_logger(__name__)


# ============================================================
# НАСТРОЙКИ МОНИТОРИНГА
# ============================================================

HEADLESS = True

# Avito использует московское время в отображаемых датах.
AVITO_TZ = ZoneInfo("Europe/Moscow")

# Жёсткое ограничение: не отправлять объявления старше 20 минут.
# CONFIG может сделать окно строже, но не может увеличить его.
MIN_AGE_SEC = max(
    0,
    min(20 * 60, int(MONITOR_MIN_AGE_SEC)),
)

SEEN_LIMIT = max(1, int(MONITOR_SEEN_LIMIT))

# Параметры из тестового монитора.
SEARCH_PAUSE_MIN = 105
SEARCH_PAUSE_MAX = 195

CHECK_INTERVAL_MIN = 720
CHECK_INTERVAL_MAX = 1080

WARMUP_MIN = 5
WARMUP_MAX = 30

SCRAPE_TIMEOUT_MIN = 75
SCRAPE_TIMEOUT_MAX = 105

PROCESS_TIMEOUT = 300

# Прокси.
PROXY_POOL_LIMIT = 10

# Ровно одна резервная попытка при сетевой ошибке.
PROXY_FALLBACK_ATTEMPTS = 1

# Пауза после HTTP 403/429/439.
RATE_LIMIT_PAUSE_MIN = 180
RATE_LIMIT_PAUSE_MAX = 300


# ============================================================
# СТАТУСЫ ЗАГРУЗКИ
# ============================================================

FETCH_OK = "ok"
FETCH_NETWORK_ERROR = "network_error"
FETCH_RESTRICTED = "restricted"
FETCH_ERROR = "error"


# ============================================================
# СТАТИСТИКА
# ============================================================

# capcha_* оставлены для совместимости с otchet.py.
# CAPTCHA solver при этом нигде не вызывается.

_stats = {
    "avito_errors": 0,
    "capcha_attempts": 0,
    "capcha_success": 0,
    "capcha_fail": 0,
    "capcha_fail_pauses": 0,
    "proxy_fallback_attempts": 0,
    "proxy_fallback_success": 0,
    "rate_limit_events": 0,
}

_last_check: dict[int, datetime] = {}
_seen: dict[int, set[str]] = {}


# ============================================================
# ОБЩИЕ ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
# ============================================================


def _jitter(min_sec: float, max_sec: float) -> float:
    return random.uniform(min_sec, max_sec)


def _value(
    item: Any,
    *names: str,
    default: Any = None,
) -> Any:
    """Читает поле из dict или объекта."""

    for name in names:
        if isinstance(item, dict):
            value = item.get(name)
        else:
            value = getattr(item, name, None)

        if value is not None and value != "":
            return value

    return default


class ParserItem(dict):
    """Словарь объявления с доступом к полям через атрибуты."""

    def __getattr__(self, name: str) -> Any:
        aliases = {
            "item_id": "id",
            "price_string": "price",
            "published_at": "published_at",
        }

        key = aliases.get(name, name)

        try:
            return self[key]
        except KeyError:
            return None


def _as_item(item: Any) -> ParserItem:
    """Приводит результат парсера к единому формату."""

    if isinstance(item, ParserItem):
        return item

    if isinstance(item, dict):
        return ParserItem(item)

    data: dict[str, Any] = {}

    fields = (
        "id",
        "item_id",
        "title",
        "price",
        "price_string",
        "description",
        "url",
        "published_at",
        "created_at",
        "date",
    )

    for key in fields:
        value = getattr(item, key, None)

        if value is not None:
            data[key] = value

    return ParserItem(data)


def _id(item: Any) -> str:
    value = _value(item, "id", "item_id")

    if value is None:
        return ""

    return str(value).strip()


# ============================================================
# ОБРАБОТКА ДАТЫ ПУБЛИКАЦИИ
# ============================================================


def _parse_datetime(value: Any) -> datetime | None:
    """Преобразует дату объявления в timezone-aware UTC datetime."""

    if isinstance(value, datetime):
        parsed = value

    elif isinstance(value, (int, float)):
        # Unix timestamp: секунды или миллисекунды.
        timestamp = float(value)

        if timestamp > 10_000_000_000:
            timestamp /= 1000

        try:
            parsed = datetime.fromtimestamp(
                timestamp,
                tz=timezone.utc,
            )
        except (OverflowError, OSError, ValueError):
            return None

    elif isinstance(value, str):
        raw = value.strip()

        if not raw:
            return None

        # Иногда timestamp приходит строкой.
        if re.fullmatch(r"\d{10,13}", raw):
            try:
                timestamp = float(raw)

                if len(raw) == 13:
                    timestamp /= 1000

                parsed = datetime.fromtimestamp(
                    timestamp,
                    tz=timezone.utc,
                )

            except (OverflowError, OSError, ValueError):
                return None

        else:
            try:
                parsed = datetime.fromisoformat(
                    raw.replace("Z", "+00:00")
                )
            except ValueError:
                return None

    else:
        return None

    # Если дата пришла без временной зоны,
    # считаем её московским временем Avito.
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=AVITO_TZ)

    return parsed.astimezone(timezone.utc)


def _date(item: Any) -> datetime | None:
    """Получает дату публикации из полей объявления."""

    value = _value(
        item,
        "published_at",
        "publishedAt",
        "created_at",
        "createdAt",
        "publication_date",
        "date_created",
        "timestamp",
        "date",
    )

    return _parse_datetime(value)


# ============================================================
# УЧЁТ УЖЕ ОБРАБОТАННЫХ ОБЪЯВЛЕНИЙ
# ============================================================


def _remember(search_id: int, item_id: str) -> None:
    """Запоминает ID объявления с ограничением размера истории."""

    if not item_id:
        return

    ids = _seen.setdefault(search_id, set())
    ids.add(item_id)

    while len(ids) > SEEN_LIMIT:
        ids.pop()


# ============================================================
# ОБРАБОТКА ОШИБОК
# ============================================================


def _exception_status(exc: BaseException) -> int | None:
    """Пытается получить HTTP-статус из исключения."""

    current: BaseException | None = exc
    visited: set[int] = set()

    while current is not None and id(current) not in visited:
        visited.add(id(current))

        status = (
            getattr(current, "status", None)
            or getattr(current, "status_code", None)
        )

        if status is not None:
            try:
                return int(status)
            except (TypeError, ValueError):
                pass

        current = current.__cause__ or current.__context__

    match = re.search(
        r"(?<!\d)(403|429|439)(?!\d)",
        str(exc),
    )

    return int(match.group(1)) if match else None


def _is_restricted_status(status: int | None) -> bool:
    return status in (403, 429, 439)


def _is_network_error(exc: BaseException) -> bool:
    """Распознаёт сетевые ошибки для резервной попытки."""

    if _is_restricted_status(_exception_status(exc)):
        return False

    message = f"{type(exc).__name__}: {exc}".lower()

    markers = (
        "ns_error_proxy_gateway_timeout",
        "ns_error_net_timeout",
        "proxy_gateway_timeout",
        "proxy connection refused",
        "proxy_connection_failed",
        "err_proxy_connection_failed",
        "err_connection_timed_out",
        "net::err_timed_out",
        "connection refused",
        "connection reset",
        "connect timeout",
        "connection timed out",
        "network is unreachable",
        "temporary failure in name resolution",
        "name or service not known",
        "dns",
        "timed out",
        "timeout",
    )

    return any(marker in message for marker in markers)


def _is_protection_page(html: str | None) -> bool:
    """Проверяет, не вернулась ли вместо выдачи страница ограничения."""

    if not html:
        return False

    text = html.lower()

    markers = (
        "firewallcaptcha",
        "firewallpow",
        "pow_challenge",
        "проверка безопасности",
        "доступ ограничен",
        "подтвердите, что вы не робот",
    )

    return any(marker in text for marker in markers)


# ============================================================
# POSTGRESQL: ПОИСКИ И ПРОКСИ
# ============================================================


async def _active_searches() -> list[dict]:
    return await oberkared.get_active_searches()


async def _get_proxy_pool() -> list[str | None]:
    """Загружает прокси из PostgreSQL."""

    try:
        proxies = await porster.get_free_proxies(
            limit=PROXY_POOL_LIMIT,
        )

    except Exception:
        log.exception(
            "monitor: не удалось получить прокси из БД"
        )
        return [None]

    if not proxies:
        log.warning(
            "monitor: в БД нет прокси; резервный запрос недоступен"
        )
        return [None]

    result: list[str | None] = []

    for proxy in proxies:
        if proxy is None:
            continue

        proxy = str(proxy).strip()

        if proxy and proxy not in result:
            result.append(proxy)

    if not result:
        log.warning(
            "monitor: список прокси из БД пуст после проверки"
        )
        return [None]

    log.info(
        "monitor: из БД загружено прокси: %d",
        len(result),
    )

    return result


def _get_backup_proxy(
    proxies: list[str | None],
    primary_proxy: str | None,
) -> str | None:
    """Находит другой прокси для одной резервной попытки."""

    for proxy in proxies:
        if proxy and proxy != primary_proxy:
            return proxy

    return None


# ============================================================
# CAMOUCAT / COOKIES
# ============================================================


async def _load_cookies(parser: AvitoParser) -> int:
    """Загружает cookies в Camoucat."""

    try:
        cookies = load_cookies()

        if not cookies:
            log.warning(
                "monitor: cookies.json пуст или cookies не найдены"
            )
            return 0

        result = apply_cookies_to_parser(
            parser,
            cookies,
        )

        if hasattr(result, "__await__"):
            await result

        log.info(
            "monitor: в Camoucat загружено cookies: %d",
            len(cookies),
        )

        return len(cookies)

    except Exception:
        log.exception(
            "monitor: ошибка загрузки cookies в Camoucat"
        )
        return 0


async def _create_parser(
    proxy: str | None,
) -> AvitoParser:
    """Создаёт и запускает экземпляр AvitoParser."""

    parser = AvitoParser(
        proxy=proxy,
        headless=HEADLESS,
    )

    try:
        await parser.start()
        await _load_cookies(parser)

        return parser

    except Exception:
        try:
            await parser.close()
        except Exception:
            pass

        raise


async def _close_parser(
    parser: AvitoParser | None,
) -> None:
    """Безопасно закрывает браузер."""

    if parser is None:
        return

    try:
        await parser.close()

    except Exception:
        log.exception(
            "monitor: ошибка закрытия Camoucat"
        )


# ============================================================
# ЗАГРУЗКА СТРАНИЦЫ
# ============================================================


async def _fetch_items(
    parser: AvitoParser,
    url: str,
    search_id: int,
) -> tuple[str, list[ParserItem] | None]:
    """Загружает HTML и разбирает карточки объявлений."""

    timeout = _jitter(
        SCRAPE_TIMEOUT_MIN,
        SCRAPE_TIMEOUT_MAX,
    )

    log.info(
        "monitor: поиск %s — загрузка страницы (timeout=%.1f сек)",
        search_id,
        timeout,
    )

    # Сбрасываем статус предыдущей страницы.
    try:
        parser.last_status = None
    except Exception:
        pass

    # --------------------------------------------------------
    # Получение HTML
    # --------------------------------------------------------

    try:
        html = await asyncio.wait_for(
            parser.get_page_html(url),
            timeout=timeout,
        )

    except asyncio.CancelledError:
        raise

    except asyncio.TimeoutError:
        log.warning(
            "monitor: поиск %s — таймаут получения HTML",
            search_id,
        )

        return FETCH_NETWORK_ERROR, None

    except Exception as exc:
        status = _exception_status(exc)

        if _is_restricted_status(status):
            log.warning(
                "monitor: поиск %s — HTTP %s",
                search_id,
                status,
            )

            return FETCH_RESTRICTED, None

        if _is_network_error(exc):
            log.warning(
                "monitor: поиск %s — сетевая ошибка: %s",
                search_id,
                type(exc).__name__,
            )

            return FETCH_NETWORK_ERROR, None

        log.exception(
            "monitor: ошибка Camoucat при загрузке поиска %s",
            search_id,
        )

        return FETCH_ERROR, None

    # --------------------------------------------------------
    # Проверка HTTP-статуса
    # --------------------------------------------------------

    status = getattr(
        parser,
        "last_status",
        None,
    )

    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None

    if _is_restricted_status(status):
        log.warning(
            "monitor: поиск %s — получен HTTP %s",
            search_id,
            status,
        )

        return FETCH_RESTRICTED, None

    # --------------------------------------------------------
    # Проверка HTML
    # --------------------------------------------------------

    if not html:
        log.warning(
            "monitor: поиск %s — HTML не получен",
            search_id,
        )

        return FETCH_NETWORK_ERROR, None

    if _is_protection_page(html):
        log.warning(
            "monitor: поиск %s — обнаружена страница ограничения доступа",
            search_id,
        )

        return FETCH_RESTRICTED, None

    # --------------------------------------------------------
    # Разбор карточек
    # --------------------------------------------------------

    try:
        raw_items = parser.parse_items(html) or []

        items = [
            _as_item(item)
            for item in raw_items
        ]

    except Exception:
        log.exception(
            "monitor: ошибка разбора карточек поиска %s",
            search_id,
        )

        # Ошибка парсинга не является сетевой ошибкой:
        # резервный прокси здесь не запускаем.
        return FETCH_ERROR, None

    log.info(
        "monitor: поиск %s — карточек получено: %d",
        search_id,
        len(items),
    )

    return FETCH_OK, items


# ============================================================
# ОСНОВНОЙ ЗАПРОС + ОДНА РЕЗЕРВНАЯ ПОПЫТКА
# ============================================================


async def _fetch_with_one_backup(
    parser: AvitoParser,
    primary_proxy: str | None,
    proxies: list[str | None],
    url: str,
    search_id: int,
) -> tuple[str, list[ParserItem] | None]:
    """Основной запрос и максимум один резервный запрос."""

    result, items = await _fetch_items(
        parser,
        url,
        search_id,
    )

    # Ограничение доступа или внутренняя ошибка:
    # не переключаем IP для продолжения запросов.
    if result != FETCH_NETWORK_ERROR:
        return result, items

    if PROXY_FALLBACK_ATTEMPTS <= 0:
        return FETCH_NETWORK_ERROR, None

    backup_proxy = _get_backup_proxy(
        proxies,
        primary_proxy,
    )

    if backup_proxy is None:
        log.warning(
            "monitor: поиск %s — резервный прокси не найден",
            search_id,
        )

        return FETCH_NETWORK_ERROR, None

    _stats["proxy_fallback_attempts"] += 1

    log.warning(
        "monitor: поиск %s — выполняю одну резервную попытку "
        "через другой прокси из БД",
        search_id,
    )

    backup_parser: AvitoParser | None = None

    try:
        backup_parser = await _create_parser(
            backup_proxy,
        )

        backup_result, backup_items = await _fetch_items(
            backup_parser,
            url,
            search_id,
        )

        if backup_result == FETCH_OK:
            _stats["proxy_fallback_success"] += 1

            log.info(
                "monitor: поиск %s — резервная загрузка успешна",
                search_id,
            )

        elif backup_result == FETCH_RESTRICTED:
            log.warning(
                "monitor: поиск %s — резервная загрузка получила "
                "страницу ограничения доступа",
                search_id,
            )

        return backup_result, backup_items

    except asyncio.CancelledError:
        raise

    except Exception:
        log.exception(
            "monitor: поиск %s — резервная попытка не удалась",
            search_id,
        )

        return FETCH_NETWORK_ERROR, None

    finally:
        await _close_parser(backup_parser)


# ============================================================
# ПРОВЕРКА НОВЫХ ОБЪЯВЛЕНИЙ И ВОЗРАСТА
# ============================================================


async def _process_items(
    bot: Bot,
    row: dict,
    items: list[ParserItem],
) -> bool:
    """Проверяет возраст, новизну и отправляет объявления."""

    search_id = int(row["search_id"])
    tg_id = int(row["tg_id"])

    now = datetime.now(timezone.utc)

    # На первом запуске checkpoint отсутствует.
    # В этом случае всё равно проверяем published_at и возраст.
    checkpoint = _last_check.get(search_id)

    seen_ids = _seen.setdefault(
        search_id,
        set(),
    )

    all_ok = True

    sent_count = 0
    skipped_old = 0
    skipped_no_date = 0

    for item in items:
        item_id = _id(item)

        if not item_id:
            continue

        if item_id in seen_ids:
            continue

        # ----------------------------------------------------
        # Получаем дату публикации
        # ----------------------------------------------------

        published_at = _date(item)

        if published_at is None:
            # Без достоверной даты нельзя подтвердить возраст.
            # Такое объявление не отправляем.
            _remember(
                search_id,
                item_id,
            )

            skipped_no_date += 1
            continue

        # ----------------------------------------------------
        # Проверяем возраст объявления
        # ----------------------------------------------------

        age_sec = (
            now - published_at
        ).total_seconds()

        # Будущая дата или дата старше 20 минут.
        if age_sec < 0 or age_sec > MIN_AGE_SEC:
            _remember(
                search_id,
                item_id,
            )

            skipped_old += 1
            continue

        # ----------------------------------------------------
        # Проверяем, появилось ли объявление после checkpoint
        # ----------------------------------------------------

        # На первом запуске checkpoint отсутствует.
        # Тогда объявления проходят только проверку 20 минут.
        if (
            checkpoint is not None
            and published_at <= checkpoint
        ):
            _remember(
                search_id,
                item_id,
            )

            skipped_old += 1
            continue

        # ----------------------------------------------------
        # Отправка в Telegram
        # ----------------------------------------------------

        try:
            sent = await send_new_item(
                bot,
                tg_id,
                item,
            )

        except Exception:
            sent = False

            log.exception(
                "monitor: ошибка Telegram при отправке объявления %s",
                item_id,
            )

        if not sent:
            all_ok = False

            log.error(
                "monitor: объявление %s не отправлено; "
                "оставляю для следующей попытки",
                item_id,
            )

            continue

        # ----------------------------------------------------
        # Запись уведомления в PostgreSQL
        # ----------------------------------------------------

        try:
            await porster.create_notification(
                search_id=search_id,
                avito_id=item_id,
                title=str(
                    _value(
                        item,
                        "title",
                        default="",
                    ) or ""
                ),
                price=str(
                    _value(
                        item,
                        "price_string",
                        "price",
                        default="",
                    ) or ""
                ),
                url=str(
                    _value(
                        item,
                        "url",
                        default="",
                    ) or ""
                ),
            )

        except Exception:
            all_ok = False

            log.exception(
                "monitor: объявление %s отправлено, "
                "но не удалось сохранить уведомление в БД",
                item_id,
            )

        # Отправка уже произошла.
        # Запоминаем ID, чтобы не отправить объявление повторно.
        _remember(
            search_id,
            item_id,
        )

        sent_count += 1

    # Обновляем checkpoint, если обработка завершилась без ошибок.
    if all_ok:
        _last_check[search_id] = now

    # --------------------------------------------------------
    # Статистика текущего поиска
    # --------------------------------------------------------

    if sent_count:
        log.info(
            "monitor: поиск %s — отправлено новых объявлений: %d",
            search_id,
            sent_count,
        )

    if skipped_old:
        log.info(
            "monitor: поиск %s — пропущено старых "
            "или не новых объявлений: %d",
            search_id,
            skipped_old,
        )

    if skipped_no_date:
        log.warning(
            "monitor: поиск %s — пропущено объявлений "
            "без даты публикации: %d",
            search_id,
            skipped_no_date,
        )

    return all_ok


# ============================================================
# ОБРАБОТКА ОДНОГО ПОИСКА
# ============================================================


async def _process_search(
    bot: Bot,
    parser: AvitoParser,
    primary_proxy: str | None,
    proxies: list[str | None],
    row: dict,
) -> str:
    """Выполняет загрузку и обработку одного поиска."""

    search_id = int(row["search_id"])

    url = str(
        row.get("url") or ""
    ).strip()

    if not url:
        log.warning(
            "monitor: у поиска %s пустая ссылка",
            search_id,
        )

        return FETCH_OK

    result, items = await _fetch_with_one_backup(
        parser=parser,
        primary_proxy=primary_proxy,
        proxies=proxies,
        url=url,
        search_id=search_id,
    )

    if result == FETCH_RESTRICTED:
        _stats["rate_limit_events"] += 1
        _stats["avito_errors"] += 1

        return FETCH_RESTRICTED

    if result != FETCH_OK or items is None:
        _stats["avito_errors"] += 1

        return result

    await _process_items(
        bot,
        row,
        items,
    )

    return FETCH_OK


# ============================================================
# ОСНОВНОЙ ЦИКЛ МОНИТОРИНГА
# ============================================================


async def monitor_loop(bot: Bot) -> None:
    """Основной бесконечный цикл мониторинга Avito."""

    log.info(
        "monitor: запущен на Camoucat | "
        "поиски=%d-%d сек | "
        "циклы=%d-%d сек | "
        "timeout=%d-%d сек | "
        "прокси из БД=%d | "
        "резервных попыток=%d | "
        "возраст объявления не более %d сек | "
        "CAPTCHA solver выключен",
        SEARCH_PAUSE_MIN,
        SEARCH_PAUSE_MAX,
        CHECK_INTERVAL_MIN,
        CHECK_INTERVAL_MAX,
        SCRAPE_TIMEOUT_MIN,
        SCRAPE_TIMEOUT_MAX,
        PROXY_POOL_LIMIT,
        PROXY_FALLBACK_ATTEMPTS,
        MIN_AGE_SEC,
    )

    while True:
        cycle_restricted = False

        parser: AvitoParser | None = None

        try:
            # ------------------------------------------------
            # Warmup
            # ------------------------------------------------

            warmup = _jitter(
                WARMUP_MIN,
                WARMUP_MAX,
            )

            log.info(
                "monitor: warmup %.1f сек",
                warmup,
            )

            await asyncio.sleep(warmup)

            # ------------------------------------------------
            # Загружаем активные поиски
            # ------------------------------------------------

            searches = await _active_searches()

            if not searches:
                log.debug(
                    "monitor: активных поисков нет"
                )

            else:
                random.shuffle(searches)

                log.info(
                    "monitor: активных поисков: %d; порядок: %s",
                    len(searches),
                    [
                        row.get("search_id")
                        for row in searches
                    ],
                )

                # --------------------------------------------
                # Загружаем прокси из PostgreSQL
                # --------------------------------------------

                proxies = await _get_proxy_pool()

                primary_proxy = (
                    proxies[0]
                    if proxies
                    else None
                )

                # --------------------------------------------
                # Запускаем основной Camoucat
                # --------------------------------------------

                parser = await _create_parser(
                    primary_proxy,
                )

                log.info(
                    "monitor: Camoucat запущен; основной прокси: %s",
                    (
                        "без прокси"
                        if primary_proxy is None
                        else "из пула БД"
                    ),
                )

                # --------------------------------------------
                # Обрабатываем поиски
                # --------------------------------------------

                for index, row in enumerate(searches):
                    search_id = row.get("search_id")

                    try:
                        result = await asyncio.wait_for(
                            _process_search(
                                bot=bot,
                                parser=parser,
                                primary_proxy=primary_proxy,
                                proxies=proxies,
                                row=row,
                            ),
                            timeout=PROCESS_TIMEOUT,
                        )

                    except asyncio.CancelledError:
                        raise

                    except asyncio.TimeoutError:
                        _stats["avito_errors"] += 1

                        log.warning(
                            "monitor: общий таймаут поиска %s "
                            "(более %d сек)",
                            search_id,
                            PROCESS_TIMEOUT,
                        )

                        result = FETCH_NETWORK_ERROR

                    except Exception:
                        _stats["avito_errors"] += 1

                        log.exception(
                            "monitor: необработанная ошибка поиска %s",
                            search_id,
                        )

                        result = FETCH_ERROR

                    # ----------------------------------------
                    # HTTP 403/429/439
                    # ----------------------------------------

                    if result == FETCH_RESTRICTED:
                        cycle_restricted = True

                        log.warning(
                            "monitor: HTTP 403/429/439 — "
                            "прекращаю запросы в текущем цикле",
                        )

                        break

                    # ----------------------------------------
                    # Пауза между поисками
                    # ----------------------------------------

                    if index < len(searches) - 1:
                        pause = _jitter(
                            SEARCH_PAUSE_MIN,
                            SEARCH_PAUSE_MAX,
                        )

                        log.info(
                            "monitor: пауза %.1f сек "
                            "перед следующим поиском",
                            pause,
                        )

                        await asyncio.sleep(pause)

        except asyncio.CancelledError:
            log.info(
                "monitor: получена команда остановки"
            )

            raise

        except Exception:
            _stats["avito_errors"] += 1

            log.exception(
                "monitor: ошибка основного цикла"
            )

        finally:
            await _close_parser(parser)

        # ----------------------------------------------------
        # Пауза до следующего цикла
        # ----------------------------------------------------

        if cycle_restricted:
            sleep_between = _jitter(
                RATE_LIMIT_PAUSE_MIN,
                RATE_LIMIT_PAUSE_MAX,
            )

            log.warning(
                "monitor: пауза после HTTP-ограничения %.0f сек",
                sleep_between,
            )

        else:
            sleep_between = _jitter(
                CHECK_INTERVAL_MIN,
                CHECK_INTERVAL_MAX,
            )

            log.info(
                "monitor: пауза %.0f сек до следующего цикла",
                sleep_between,
            )

        await asyncio.sleep(sleep_between)


# ============================================================
# ОТЧЁТ
# ============================================================


def print_report() -> None:
    log.info("=" * 50)
    log.info("MONITOR REPORT")

    for key, value in _stats.items():
        log.info(
            "%s: %s",
            key,
            value,
        )

    log.info("=" * 50)s
