"""Релизный мониторинг Avito на Camoucat/AvitoParser.

Сохраняет интеграцию релиза с PostgreSQL и Telegram.
CAPTCHA solver отключён. Для сетевого сбоя предусмотрена ровно одна
резервная загрузка через следующий прокси из БД. HTTP 403/429/439
считаются ограничением доступа: новые запросы временно прекращаются.
"""

import asyncio
import logging
import random
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from aiogram import Bot

from vendor.avito_monitor_bot.parser.engine import AvitoParser
from .cookies import load_cookies, apply_cookies_to_parser
from logic.Tg.usersparser import send_new_item
from system.Bd import oberkared, porster
from system.Logger import get_logger
from system.conf.CONFIG import (
    MONITOR_CHECK_INTERVAL_SEC,
    MONITOR_MIN_AGE_SEC,
    MONITOR_RATE_LIMIT_BACKOFF_SEC,
    MONITOR_SCRAPE_TIMEOUT_SEC,
    MONITOR_SEARCH_PAUSE_SEC,
    MONITOR_SEEN_LIMIT,
)


log = get_logger(__name__)


# ============================================================
# НАСТРОЙКИ ИЗ ТЕСТОВОГО МОНИТОРА
# ============================================================

HEADLESS = True

# Жёсткое правило: не отправлять объявления старше 20 минут.
# Если в CONFIG задано большее значение, сохраняем более строгий предел.
MIN_AGE_SEC = max(20 * 60, int(MONITOR_MIN_AGE_SEC))
SEEN_LIMIT = int(MONITOR_SEEN_LIMIT)

SEARCH_PAUSE_MIN = max(int(MONITOR_SEARCH_PAUSE_SEC), 105)
SEARCH_PAUSE_MAX = SEARCH_PAUSE_MIN + 90

CHECK_INTERVAL_MIN = max(int(MONITOR_CHECK_INTERVAL_SEC), 720)
CHECK_INTERVAL_MAX = CHECK_INTERVAL_MIN + 360

WARMUP_MIN = 5
WARMUP_MAX = 30

SCRAPE_TIMEOUT_MIN = max(int(MONITOR_SCRAPE_TIMEOUT_SEC), 75)
SCRAPE_TIMEOUT_MAX = SCRAPE_TIMEOUT_MIN + 30
PROCESS_TIMEOUT = 300

PROXY_POOL_LIMIT = 10
PROXY_FALLBACK_ATTEMPTS = 1  # ровно один резервный запрос на сетевой сбой

# На 403/429/439 запросы не переносятся на другой IP.
# Делаем паузу и прекращаем текущий цикл.
RATE_LIMIT_PAUSE_MIN = max(180, int(MONITOR_RATE_LIMIT_BACKOFF_SEC))
RATE_LIMIT_PAUSE_MAX = RATE_LIMIT_PAUSE_MIN + 120

FETCH_OK = "ok"
FETCH_NETWORK_ERROR = "network_error"
FETCH_RESTRICTED = "restricted"


# ============================================================
# СТАТИСТИКА — ключи capcha_* оставлены для совместимости с otchet.py
# ============================================================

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


def _value(item: Any, *names: str, default: Any = None) -> Any:
    """Читает поле как из dict, так и из объекта SDK."""
    for name in names:
        if isinstance(item, dict):
            value = item.get(name)
        else:
            value = getattr(item, name, None)
        if value is not None and value != "":
            return value
    return default


class ParserItem(dict):
    """Словарь AvitoParser с доступом к полям через атрибуты для usersparser."""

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
    if isinstance(item, ParserItem):
        return item
    if isinstance(item, dict):
        return ParserItem(item)

    # На случай, если конкретная сборка парсера вернёт объект.
    data: dict[str, Any] = {}
    for key in (
        "id", "item_id", "title", "price", "price_string",
        "description", "url", "published_at", "created_at", "date",
    ):
        value = getattr(item, key, None)
        if value is not None:
            data[key] = value
    return ParserItem(data)


def _id(item: Any) -> str:
    value = _value(item, "id", "item_id")
    return str(value).strip() if value is not None else ""


def _parse_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)):
        # Unix timestamp может быть в секундах или миллисекундах.
        timestamp = float(value)
        if timestamp > 10_000_000_000:
            timestamp /= 1000
        try:
            parsed = datetime.fromtimestamp(timestamp, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _date(item: Any) -> datetime | None:
    """Поддерживаем даты из тестового/релизного форматов, если они есть."""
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


def _remember(search_id: int, item_id: str) -> None:
    ids = _seen.setdefault(search_id, set())
    ids.add(item_id)
    if len(ids) > SEEN_LIMIT:
        # Сохраняем ограниченный объём истории.
        ids.pop()


def _exception_status(exc: BaseException) -> int | None:
    current: BaseException | None = exc
    visited: set[int] = set()

    while current is not None and id(current) not in visited:
        visited.add(id(current))
        status = getattr(current, "status", None) or getattr(current, "status_code", None)
        if status is not None:
            try:
                return int(status)
            except (TypeError, ValueError):
                pass
        current = current.__cause__ or current.__context__

    match = re.search(r"(?<!\d)(403|429|439)(?!\d)", str(exc))
    return int(match.group(1)) if match else None


def _is_restricted_status(status: int | None) -> bool:
    return status in (403, 429, 439)


def _is_network_error(exc: BaseException) -> bool:
    """Оставляет резервный запрос только для сетевых ошибок, не для блокировок."""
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
    try:
        proxies = await porster.get_free_proxies(limit=PROXY_POOL_LIMIT)
    except Exception:
        log.exception("monitor: не удалось получить прокси из БД")
        return [None]

    if not proxies:
        log.warning("monitor: в БД нет прокси; резервный запрос будет недоступен")
        return [None]

    # В релизе porster возвращает список строковых proxy URL.
    result = list(proxies)
    log.info("monitor: из БД загружено прокси: %d", len(result))
    return result


def _get_backup_proxy(proxies: list[str | None], primary_proxy: str | None) -> str | None:
    """Возвращает следующий отличающийся прокси для одной резервной попытки."""
    for proxy in proxies:
        if proxy and proxy != primary_proxy:
            return proxy
    return None


# ============================================================
# CAMOUCAT / COOKIES
# ============================================================


async def _load_cookies(parser: AvitoParser) -> int:
    try:
        cookies = load_cookies()
        if not cookies:
            log.warning("monitor: cookies.json пуст или cookies не найдены")
            return 0

        result = apply_cookies_to_parser(parser, cookies)
        if hasattr(result, "__await__"):
            await result

        log.info("monitor: в Camoucat загружено cookies: %d", len(cookies))
        return len(cookies)
    except Exception:
        log.exception("monitor: ошибка загрузки cookies в Camoucat")
        return 0


async def _create_parser(proxy: str | None) -> AvitoParser:
    parser = AvitoParser(proxy=proxy, headless=HEADLESS)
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


async def _close_parser(parser: AvitoParser | None) -> None:
    if parser is None:
        return
    try:
        await parser.close()
    except Exception:
        log.exception("monitor: ошибка закрытия Camoucat")


# ============================================================
# ЗАГРУЗКА СТРАНИЦЫ
# ============================================================


async def _fetch_items(
    parser: AvitoParser,
    url: str,
    search_id: int,
) -> tuple[str, list[ParserItem] | None]:
    """Возвращает ok/items, network_error или restricted."""
    timeout = _jitter(SCRAPE_TIMEOUT_MIN, SCRAPE_TIMEOUT_MAX)
    log.info(
        "monitor: поиск %s — Camoucat загружает страницу (timeout=%.1f сек)",
        search_id,
        timeout,
    )

    # Не даём статусу от предыдущей страницы повлиять на текущую проверку.
    try:
        parser.last_status = None
    except Exception:
        pass

    try:
        html = await asyncio.wait_for(
            parser.get_page_html(url),
            timeout=timeout,
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        log.warning("monitor: поиск %s — таймаут получения HTML", search_id)
        return FETCH_NETWORK_ERROR, None
    except Exception as exc:
        status = _exception_status(exc)
        if _is_restricted_status(status):
            log.warning("monitor: поиск %s — HTTP %s", search_id, status)
            return FETCH_RESTRICTED, None
        if _is_network_error(exc):
            log.warning(
                "monitor: поиск %s — сетевая ошибка получения HTML: %s",
                search_id,
                type(exc).__name__,
            )
            return FETCH_NETWORK_ERROR, None
        log.exception("monitor: ошибка Camoucat при загрузке поиска %s", search_id)
        return FETCH_NETWORK_ERROR, None

    status = getattr(parser, "last_status", None)
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None

    if _is_restricted_status(status):
        log.warning("monitor: поиск %s — получен HTTP %s", search_id, status)
        return FETCH_RESTRICTED, None

    if not html:
        log.warning("monitor: поиск %s — HTML не получен", search_id)
        return FETCH_NETWORK_ERROR, None

    if _is_protection_page(html):
        log.warning(
            "monitor: поиск %s — обнаружена страница ограничения доступа",
            search_id,
        )
        return FETCH_RESTRICTED, None

    try:
        raw_items = parser.parse_items(html) or []
        items = [_as_item(item) for item in raw_items]
    except Exception:
        log.exception("monitor: ошибка разбора карточек поиска %s", search_id)
        return FETCH_NETWORK_ERROR, None

    log.info("monitor: поиск %s — карточек получено: %d", search_id, len(items))
    return FETCH_OK, items


async def _fetch_with_one_backup(
    parser: AvitoParser,
    primary_proxy: str | None,
    proxies: list[str | None],
    url: str,
    search_id: int,
) -> tuple[str, list[ParserItem] | None]:
    """Основной запрос и максимум один резервный запрос через другой прокси."""
    result, items = await _fetch_items(parser, url, search_id)

    # При HTTP 403/429/439 не делаем запрос с другого IP.
    if result != FETCH_NETWORK_ERROR:
        return result, items

    backup_proxy = _get_backup_proxy(proxies, primary_proxy)
    if backup_proxy is None or PROXY_FALLBACK_ATTEMPTS <= 0:
        log.warning(
            "monitor: поиск %s — резервный прокси из БД не найден",
            search_id,
        )
        return FETCH_NETWORK_ERROR, None

    _stats["proxy_fallback_attempts"] += 1
    log.warning(
        "monitor: поиск %s — одна резервная попытка через другой прокси из БД",
        search_id,
    )

    backup_parser: AvitoParser | None = None
    try:
        backup_parser = await _create_parser(backup_proxy)
        backup_result, backup_items = await _fetch_items(
            backup_parser,
            url,
            search_id,
        )
        if backup_result == FETCH_OK:
            _stats["proxy_fallback_success"] += 1
            log.info(
                "monitor: поиск %s — резервный запрос успешно получил страницу",
                search_id,
            )
        return backup_result, backup_items
    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception(
            "monitor: поиск %s — резервный запрос не удался",
            search_id,
        )
        return FETCH_NETWORK_ERROR, None
    finally:
        await _close_parser(backup_parser)


# ============================================================
# ПРОВЕРКА НОВЫХ ОБЪЯВЛЕНИЙ И ОГРАНИЧЕНИЯ 20 МИНУТ
# ============================================================


async def _process_items(
    bot: Bot,
    row: dict,
    items: list[ParserItem],
) -> bool:
    search_id = int(row["search_id"])
    tg_id = int(row["tg_id"])
    now = datetime.now(timezone.utc)
    checkpoint = _last_check.get(search_id)

    # Первый успешный запрос создаёт базу ID и не рассылает всю текущую выдачу.
    if checkpoint is None:
        ids = [_id(item) for item in items]
        valid_ids = [item_id for item_id in ids if item_id]
        _seen[search_id] = set(valid_ids[-SEEN_LIMIT:])
        _last_check[search_id] = now
        log.info(
            "monitor: поиск %s инициализирован; начальная база: %d карточек",
            search_id,
            len(_seen[search_id]),
        )
        return True

    seen_ids = _seen.setdefault(search_id, set())
    all_ok = True
    sent_count = 0
    skipped_old = 0
    skipped_no_date = 0

    for item in items:
        item_id = _id(item)
        if not item_id or item_id in seen_ids:
            continue

        published_at = _date(item)
        if published_at is None:
            # Fail closed: без даты нельзя доказать, что объявлению меньше 20 минут.
            _remember(search_id, item_id)
            skipped_no_date += 1
            continue

        age_sec = (now - published_at).total_seconds()
        if age_sec < 0 or age_sec > MIN_AGE_SEC:
            _remember(search_id, item_id)
            skipped_old += 1
            continue

        # Дополнительная защита от старых карточек, появившихся в выдаче позже.
        if published_at <= checkpoint:
            _remember(search_id, item_id)
            skipped_old += 1
            continue

        try:
            sent = await send_new_item(bot, tg_id, item)
        except Exception:
            sent = False
            log.exception(
                "monitor: ошибка Telegram при отправке объявления %s",
                item_id,
            )

        if not sent:
            all_ok = False
            log.error(
                "monitor: объявление %s не отправлено в Telegram; оставляю для повтора",
                item_id,
            )
            continue

        # Фиксируем уведомление в PostgreSQL после успешной отправки в Telegram.
        try:
            await porster.create_notification(
                search_id=search_id,
                avito_id=item_id,
                title=str(_value(item, "title", default="") or ""),
                price=str(_value(item, "price_string", "price", default="") or ""),
                url=str(_value(item, "url", default="") or ""),
            )
        except Exception:
            all_ok = False
            log.exception(
                "monitor: объявление %s отправлено, но не сохранено в БД",
                item_id,
            )

        _remember(search_id, item_id)
        sent_count += 1

    if all_ok:
        _last_check[search_id] = now

    if sent_count:
        log.info("monitor: поиск %s — отправлено новых объявлений: %d", search_id, sent_count)
    if skipped_old:
        log.info("monitor: поиск %s — пропущено старше 20 минут/не новее checkpoint: %d", search_id, skipped_old)
    if skipped_no_date:
        log.warning(
            "monitor: поиск %s — пропущено без даты публикации: %d; "
            "нельзя подтвердить возраст до 20 минут",
            search_id,
            skipped_no_date,
        )

    return all_ok


# ============================================================
# ОДИН ПОИСК: ОСНОВНОЙ CAMOUCAT + ОДИН РЕЗЕРВНЫЙ ЗАПРОС
# ============================================================


async def _process_search(
    bot: Bot,
    parser: AvitoParser,
    primary_proxy: str | None,
    proxies: list[str | None],
    row: dict,
) -> str:
    search_id = int(row["search_id"])
    url = str(row.get("url") or "").strip()

    if not url:
        log.warning("monitor: у поиска %s пустая ссылка", search_id)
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
        return FETCH_NETWORK_ERROR

    await _process_items(bot, row, items)
    return FETCH_OK


# ============================================================
# ОСНОВНОЙ ЦИКЛ МОНИТОРИНГА РЕЛИЗА
# ============================================================


async def monitor_loop(bot: Bot) -> None:
    log.info(
        "monitor: запущен на Camoucat | пауза между поисками=%d-%d сек | "
        "между циклами=%d-%d сек | scrape timeout=%d-%d сек | "
        "пул прокси из БД=%d | резервных запросов на сетевой сбой=%d | "
        "возраст объявления не более %d сек | CAPTCHA solver выключен",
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
            warmup = _jitter(WARMUP_MIN, WARMUP_MAX)
            log.info("monitor: warmup %.1f сек", warmup)
            await asyncio.sleep(warmup)

            searches = await _active_searches()
            if not searches:
                log.debug("monitor: активных поисков нет")
            else:
                random.shuffle(searches)
                log.info(
                    "monitor: активных поисков: %d; порядок: %s",
                    len(searches),
                    [row.get("search_id") for row in searches],
                )

                proxies = await _get_proxy_pool()
                primary_proxy = proxies[0] if proxies else None

                parser = await _create_parser(primary_proxy)
                log.info(
                    "monitor: Camoucat запущен; основной прокси: %s",
                    "без прокси" if primary_proxy is None else "из пула БД",
                )

                for index, row in enumerate(searches):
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
                            "monitor: общий таймаут поиска %s (>%d сек)",
                            row.get("search_id"),
                            PROCESS_TIMEOUT,
                        )
                        result = FETCH_NETWORK_ERROR
                    except Exception:
                        _stats["avito_errors"] += 1
                        log.exception(
                            "monitor: необработанная ошибка поиска %s",
                            row.get("search_id"),
                        )
                        result = FETCH_NETWORK_ERROR

                    if result == FETCH_RESTRICTED:
                        # 403/429/439: не меняем IP для продолжения запросов.
                        # Останавливаем оставшиеся поиски и выдерживаем backoff.
                        cycle_restricted = True
                        log.warning(
                            "monitor: HTTP 403/429/439 — прекращаю запросы в этом цикле",
                        )
                        break

                    if index < len(searches) - 1:
                        pause = _jitter(SEARCH_PAUSE_MIN, SEARCH_PAUSE_MAX)
                        log.info(
                            "monitor: пауза %.1f сек перед следующим поиском",
                            pause,
                        )
                        await asyncio.sleep(pause)

        except asyncio.CancelledError:
            log.info("monitor: получена команда остановки")
            raise
        except Exception:
            _stats["avito_errors"] += 1
            log.exception("monitor: ошибка цикла")
        finally:
            await _close_parser(parser)

        if cycle_restricted:
            sleep_between = _jitter(RATE_LIMIT_PAUSE_MIN, RATE_LIMIT_PAUSE_MAX)
            log.warning(
                "monitor: пауза после HTTP-ограничения %.0f сек",
                sleep_between,
            )
        else:
            sleep_between = _jitter(CHECK_INTERVAL_MIN, CHECK_INTERVAL_MAX)
            log.info(
                "monitor: пауза %.0f сек до следующего цикла",
                sleep_between,
            )

        await asyncio.sleep(sleep_between)


def print_report() -> None:
    log.info("=" * 50)
    log.info("MONITOR REPORT")
    for key, value in _stats.items():
        log.info("%s: %s", key, value)
    log.info("=" * 50)
