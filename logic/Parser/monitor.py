"""Релизный мониторинг Avito на Camoucat/AvitoParser.

Сохраняет интеграцию релиза с PostgreSQL и Telegram.
CAPTCHA solver отключён.

При сетевом сбое, тайм-ауте или отсутствии HTML выполняется ровно
одна резервная загрузка через другой прокси из PostgreSQL.
HTTP 403/429/439 обрабатываются как ограничения доступа:
текущий цикл запросов прекращается и выдерживается пауза.
При HTTP 429 дополнительно вызывается внешний API смены IP
(mobileproxy.space: GET с proxy_key в query; параметры из окружения
IP_ROTATE_URL и IP_ROTATE_API_TOKEN).

Первый запуск (один раз за жизнь процесса) отправляет ADMIN_IDS
одно тестовое объявление из первой ссылки — без записи в _seen
и без create_notification.
"""

import asyncio
import inspect
import os
import random
import re
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo

import httpx
from aiogram import Bot

from vendor.avito_monitor_bot.parser.engine import (
    AvitoParser,
    RateLimitedDuringEnrich,
)
from .cookies import load_cookies, apply_cookies_to_parser
from logic.Tg.usersparser import send_new_item
from system.Bd import oberkared, porster
from system.Logger import get_logger
from system.conf.CONFIG import (
    ADMIN_IDS,
    MONITOR_CHECK_INTERVAL_SEC,
    MONITOR_RATE_LIMIT_BACKOFF_SEC,
    MONITOR_SCRAPE_TIMEOUT_SEC,
    MONITOR_SEARCH_PAUSE_SEC,
    MONITOR_SEEN_LIMIT,
)


log = get_logger(__name__)


# ============================================================
# НАСТРОЙКИ — значения тестового монитора
# ============================================================
#
# ВАЖНО: согласование таймаутов с engine.py (Playwright).
#
# engine.py:
#   - get_page_html (список):
#       goto 45s + wait_for_selector 10s + wait_for_timeout 1.5s
#       → максимум ~56.5s на одну загрузку списка
#   - _fetch_published_at_from_item (карточка):
#       timeout_ms=30s × max_retries=1 → максимум 60s на карточку
#   - enrich_missing_dates:
#       ENRICH_BUDGET_SEC = 480s
#       MAX_CONSECUTIVE_DEAD = 3
#       MAX_CONSECUTIVE_429 = 2
#
# monitor.py:
#   - SCRAPE_TIMEOUT_MIN = max(..., 75s) → запас > 56.5s
#   - PROCESS_TIMEOUT = 600s
#     worst-case один поиск (backup-путь):
#       45s (goto timeout, primary) + 45s (goto timeout, backup)
#       + 480s (enrich) + telegram ≈ 583s < 600s
#     типичный путь (без backup):
#       56.5s (список) + 480s (enrich) + telegram ≈ 540s < 600s
#
# Значения ниже менять только вместе с engine.py.

HEADLESS = True
AVITO_TZ = ZoneInfo("Europe/Moscow")

# Жёсткое правило: всегда 20 минут, без расширения age_window.
MIN_AGE_SEC = 1200
SEEN_LIMIT = max(1, int(MONITOR_SEEN_LIMIT))

SEARCH_PAUSE_MIN = max(int(MONITOR_SEARCH_PAUSE_SEC), 105)
SEARCH_PAUSE_MAX = SEARCH_PAUSE_MIN + 90

CHECK_INTERVAL_MIN = max(int(MONITOR_CHECK_INTERVAL_SEC), 720)
CHECK_INTERVAL_MAX = CHECK_INTERVAL_MIN + 360

WARMUP_MIN = 5
WARMUP_MAX = 30

# Camoucat-таймаут вокруг engine.get_page_html.
# 75s > 56.5s (максимум Playwright внутри get_page_html) → внешний
# wait_for не срабатывает раньше Playwright.
SCRAPE_TIMEOUT_MIN = max(int(MONITOR_SCRAPE_TIMEOUT_SEC), 75)
SCRAPE_TIMEOUT_MAX = SCRAPE_TIMEOUT_MIN + 30

# Внешний бюджет на весь поиск (включая enrich).
# Должен быть > 56.5 + 480 (см. расчёт выше).
PROCESS_TIMEOUT = 600

PROXY_POOL_LIMIT = 10
PROXY_FALLBACK_ATTEMPTS = 1  # ровно одна резервная попытка при сетевом сбое

RATE_LIMIT_PAUSE_MIN = max(180, int(MONITOR_RATE_LIMIT_BACKOFF_SEC))
RATE_LIMIT_PAUSE_MAX = RATE_LIMIT_PAUSE_MIN + 120

# Максимум карточек без published_at, для которых за один цикл
# добирается дата со страницы объявления. Защита от PROCESS_TIMEOUT
# и от 429 при большом количестве карточек.
#
# Внутри engine.enrich_missing_dates действует жёсткий бюджет
# ENRICH_BUDGET_SEC = 480 с: при большом числе карточек добор
# остановится раньше ENRICH_MAX_PER_CYCLE.
ENRICH_MAX_PER_CYCLE = 30

FETCH_OK = "ok"
FETCH_NETWORK_ERROR = "network_error"
FETCH_RESTRICTED = "restricted"
FETCH_ERROR = "error"


# ============================================================
# TARGET CLOSED DETECTION
# ============================================================
#
# Playwright/Camoucat при мёртвом page/context/browser бросает
# TargetClosedError или generic Error с текстом
# "Target page, context or browser has been closed".
# Детектим оба варианта — иначе ошибка уйдёт в общую ветку
# FETCH_ERROR и резервная попытка не запустится.
#
# ВАЖНО: TargetClosedError — это НЕ сетевая ошибка. Он обрабатывается
# отдельно: как сигнал «браузер/page мёртв, нужен свежий».
# В engine.get_page_html исключение сейчас перехватывается и
# возвращается None → _fetch_items видит None → FETCH_NETWORK_ERROR →
# одна резервная попытка с новым браузером. Этот детект — страховка
# на случай, если исключение всё-таки пробьётся наружу.

_TARGET_CLOSED_MARKERS = (
    "TargetClosed",
    "TargetCrashed",
    "BrowserClosed",
    "ConnectionClosed",
)

_TARGET_CLOSED_MESSAGE_MARKERS = (
    "target closed",
    "target page, context or browser has been closed",
    "target crashed",
    "browser has been closed",
    "connection closed",
)


def _is_target_closed_error(exc: BaseException) -> bool:
    """True, если исключение означает мёртвый page/context/browser."""
    name = type(exc).__name__
    if any(marker in name for marker in _TARGET_CLOSED_MARKERS):
        return True
    message = str(exc).lower()
    return any(
        marker in message
        for marker in _TARGET_CLOSED_MESSAGE_MARKERS
    )


# ============================================================
# СМЕНА IP ПРИ 429 (mobileproxy.space, GET + proxy_key)
# ============================================================

_IP_ROTATE_URL = os.getenv("IP_ROTATE_URL", "").strip()
_IP_ROTATE_API_TOKEN = os.getenv("IP_ROTATE_API_TOKEN", "").strip()
_IP_ROTATE_TIMEOUT_SEC = 30


async def _rotate_ip_on_429(search_id: int | None = None) -> None:
    """Меняет IP прокси через mobileproxy.space при получении HTTP 429.

    Эндпоинт вызывается как:
        GET {IP_ROTATE_URL}?proxy_key={IP_ROTATE_API_TOKEN}&format=json

    Параметры берутся из переменных окружения:
      - IP_ROTATE_URL        — https://changeip.mobileproxy.space/
      - IP_ROTATE_API_TOKEN  — proxy_key из ЛК mobileproxy.space

    При отсутствии любой из них — предупреждение в лог и пропуск.
    """
    if not (_IP_ROTATE_URL and _IP_ROTATE_API_TOKEN):
        log.warning(
            "monitor: 429 — IP_ROTATE_URL/IP_ROTATE_API_TOKEN не заданы "
            "в окружении; смена IP пропущена",
        )
        return

    params = {
        "proxy_key": _IP_ROTATE_API_TOKEN,
        "format": "json",
    }

    try:
        async with httpx.AsyncClient(timeout=_IP_ROTATE_TIMEOUT_SEC) as client:
            response = await client.get(
                _IP_ROTATE_URL,
                params=params,
            )
        log.info(
            "monitor: 429 — смена IP (search=%s) status=%s body=%s",
            search_id,
            response.status_code,
            response.text[:200],
        )
    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception("monitor: 429 — ошибка вызова смены IP")


# ============================================================
# СТАТИСТИКА И СОСТОЯНИЕ
# ============================================================

# capcha_* оставлены для совместимости с существующим otchet.py.
# Никакой CAPTCHA solver не импортируется и не вызывается.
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
_seen: dict[int, "OrderedDict[str, None]"] = {}

# Состояние смены прокси по HTTP-ограничениям.
_sticky_proxy: str | None = None
_restricted_count: int = 0

# Одно тестовое сообщение админу за жизнь процесса.
_test_sent: bool = False


# ============================================================
# ОБЩИЕ ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
# ============================================================


def _jitter(min_sec: float, max_sec: float) -> float:
    return random.uniform(min_sec, max_sec)


def _value(item: Any, *names: str, default: Any = None) -> Any:
    """Читает поле из dict или объекта парсера."""
    for name in names:
        if isinstance(item, dict):
            value = item.get(name)
        else:
            value = getattr(item, name, None)
        if value is not None and value != "":
            return value
    return default


class ParserItem(dict):
    """Словарь объявления с совместимостью доступа через атрибуты."""

    def __getattr__(self, name: str) -> Any:
        aliases = {
            "item_id": "id",
            "price_string": "price",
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
    """Нормализует datetime, ISO-строку или Unix timestamp в UTC."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)):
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
        if re.fullmatch(r"\d{10,13}", raw):
            try:
                timestamp = float(raw)
                if len(raw) == 13:
                    timestamp /= 1000
                parsed = datetime.fromtimestamp(timestamp, tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                return None
        else:
            try:
                parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                return None
    else:
        return None

    # Даты без timezone, полученные с Avito, трактуем как московские.
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=AVITO_TZ)
    return parsed.astimezone(timezone.utc)


def _date(item: Any) -> datetime | None:
    """Берёт published_at из AvitoParser; остальные поля — запасные."""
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
    """FIFO-кэш виденных ID: вытесняется самый старый."""
    if not item_id:
        return
    ids = _seen.setdefault(search_id, OrderedDict())
    ids[item_id] = None
    ids.move_to_end(item_id)
    while len(ids) > SEEN_LIMIT:
        ids.popitem(last=False)


def _exception_status(exc: BaseException) -> int | None:
    """Извлекает HTTP-статус из исключения и цепочки причин."""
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
    """Только сетевые/прокси ошибки; HTTP-ограничения сюда не входят."""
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
    """Получает пул строковых proxy URL из PostgreSQL."""
    try:
        proxies = await porster.get_free_proxies(limit=PROXY_POOL_LIMIT)
    except Exception:
        log.exception("monitor: не удалось получить прокси из БД")
        return [None]

    if not proxies:
        log.warning("monitor: в БД нет прокси; резервный прокси недоступен")
        return [None]

    result: list[str | None] = []
    for proxy in proxies:
        if proxy is None:
            continue
        proxy = str(proxy).strip()
        if proxy and proxy not in result:
            result.append(proxy)

    if not result:
        log.warning("monitor: список прокси из БД пуст после проверки")
        return [None]

    log.info("monitor: из БД загружено прокси: %d", len(result))
    return result


def _get_backup_proxy(
    proxies: list[str | None],
    primary_proxy: str | None,
) -> str | None:
    """Возвращает следующий отличающийся прокси для одной сетевой попытки."""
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
        if inspect.isawaitable(result):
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
# ЗАГРУЗКА И РАЗБОР СТРАНИЦЫ
# ============================================================


async def _fetch_items(
    parser: AvitoParser,
    url: str,
    search_id: int,
) -> tuple[str, list[ParserItem] | None]:
    timeout = _jitter(SCRAPE_TIMEOUT_MIN, SCRAPE_TIMEOUT_MAX)
    log.info(
        "monitor: поиск %s — Camoucat загружает страницу (timeout=%.1f сек)",
        search_id,
        timeout,
    )

    # Статус предыдущей страницы не должен влиять на текущую.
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
            if status == 429:
                await _rotate_ip_on_429(search_id)
            log.warning("monitor: поиск %s — HTTP %s", search_id, status)
            return FETCH_RESTRICTED, None

        # TargetClosedError — мёртвый браузер/page. Это НЕ сетевая ошибка,
        # но лечится тем же способом: одна резервная попытка с новым
        # браузером (новый AvitoParser в _fetch_with_one_backup).
        # Отдельная ветка — чтобы не попасть в общий FETCH_ERROR и
        # не потерять резервную попытку.
        if _is_target_closed_error(exc):
            log.warning(
                "monitor: поиск %s — target closed (browser/page dead): %s",
                search_id,
                type(exc).__name__,
            )
            return FETCH_NETWORK_ERROR, None

        if _is_network_error(exc):
            log.warning(
                "monitor: поиск %s — сетевая ошибка: %s",
                search_id,
                type(exc).__name__,
            )
            return FETCH_NETWORK_ERROR, None
        log.exception("monitor: ошибка Camoucat при загрузке поиска %s", search_id)
        return FETCH_ERROR, None

    status = getattr(parser, "last_status", None)
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None

    if _is_restricted_status(status):
        if status == 429:
            await _rotate_ip_on_429(search_id)
        log.warning("monitor: поиск %s — получен HTTP %s", search_id, status)
        return FETCH_RESTRICTED, None

    # engine.get_page_html перехватывает исключения (в том числе
    # TargetClosedError) и возвращает None — здесь мы уже не можем
    # отличить сбой от пустой страницы. Возвращаем FETCH_NETWORK_ERROR:
    # это триггерит одну резервную попытку с новым браузером
    # (новый AvitoParser), что и нужно для восстановления после
    # мёртвого page/context/browser.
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
        return FETCH_ERROR, None

    log.info("monitor: поиск %s — карточек получено: %d", search_id, len(items))
    return FETCH_OK, items


async def _fetch_with_one_backup(
    parser: AvitoParser,
    primary_proxy: str | None,
    proxies: list[str | None],
    url: str,
    search_id: int,
) -> tuple[str, list[ParserItem] | None]:
    """Основная загрузка и максимум один failover при сетевой ошибке."""
    result, items = await _fetch_items(parser, url, search_id)

    # 403/429/439 не являются сетевым сбоем и не запускают смену IP.
    if result != FETCH_NETWORK_ERROR:
        return result, items

    if PROXY_FALLBACK_ATTEMPTS != 1:
        return FETCH_NETWORK_ERROR, None

    backup_proxy = _get_backup_proxy(proxies, primary_proxy)
    if backup_proxy is None:
        log.warning(
            "monitor: поиск %s — другой прокси для резервной попытки не найден",
            search_id,
        )
        return FETCH_NETWORK_ERROR, None

    _stats["proxy_fallback_attempts"] += 1
    log.warning(
        "monitor: поиск %s — одна резервная загрузка через следующий прокси из БД",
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
            log.info("monitor: поиск %s — резервная загрузка успешна", search_id)

        return backup_result, backup_items

    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception("monitor: поиск %s — резервная загрузка не удалась", search_id)
        return FETCH_NETWORK_ERROR, None
    finally:
        await _close_parser(backup_parser)


# ============================================================
# ТЕСТОВОЕ ОБЪЯВЛЕНИЕ АДМИНУ (ОДИН РАЗ ЗА ЖИЗНЬ ПРОЦЕССА)
# ============================================================


async def _send_test_to_admin(
    bot: Bot,
    parser: AvitoParser,
    searches: list[dict],
) -> bool:
    """
    Одна тестовая отправка: 1 объявление из 1 ссылки — всем ADMIN_IDS.

    Не пишет в _seen и не вызывает create_notification: обычный цикл
    потом независимо отправит это объявление пользователю.
    Возвращает True при успехе хотя бы одному админу.
    """
    if not ADMIN_IDS:
        log.warning("monitor: тест — ADMIN_IDS пуст, пропуск")
        return False

    candidates = [
        row for row in searches[:3]
        if str(row.get("url") or "").strip()
    ]
    if not candidates:
        log.warning("monitor: тест — нет поисков с url")
        return False

    for row in candidates:
        search_id = int(row["search_id"])
        url = str(row["url"]).strip()

        try:
            result, items = await _fetch_items(parser, url, search_id)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception(
                "monitor: тест — ошибка fetch поиска %s",
                search_id,
            )
            continue

        if result != FETCH_OK or not items:
            log.info(
                "monitor: тест — поиск %s пуст (result=%s)",
                search_id,
                result,
            )
            continue

        item = items[0]
        item_id = _id(item)
        sent_any = False

        for admin_id in sorted(ADMIN_IDS):
            try:
                sent = await send_new_item(bot, admin_id, item)
            except Exception:
                log.exception(
                    "monitor: тест — ошибка отправки админу %s",
                    admin_id,
                )
                sent = False

            if sent:
                sent_any = True
                log.info(
                    "monitor: тест — объявление %s отправлено админу %s",
                    item_id,
                    admin_id,
                )

        if sent_any:
            log.info(
                "monitor: тест — успешно (search_id=%s, item=%s)",
                search_id,
                item_id,
            )
            return True

    log.warning("monitor: тест — не удалось (все попытки пусты)")
    return False


# ============================================================
# ПРЕДФИЛЬТР КАРТОЧЕК ДО ДОБОРА ДАТЫ
# ============================================================


def _prefilter_items(
    search_id: int,
    items: list[ParserItem],
) -> list[ParserItem]:
    """
    Отсекает всё, что заведомо не будет отправлено, чтобы не гонять
    enrich_missing_dates по уже виденному и по явно старому.

    С датой и старше MIN_AGE_SEC / из будущего / <= checkpoint —
    помечается seen и в кандидаты не попадает.
    Без даты — остаётся кандидатом (возраст без даты не узнать).
    """
    seen_ids = _seen.setdefault(search_id, OrderedDict())
    now = datetime.now(timezone.utc)
    checkpoint = _last_check.get(search_id)

    candidates: list[ParserItem] = []
    skipped_seen = 0
    skipped_old = 0

    for item in items:
        item_id = _id(item)
        if not item_id or item_id in seen_ids:
            skipped_seen += 1
            continue

        published_at = _date(item)
        if published_at is not None:
            age_sec = (now - published_at).total_seconds()
            if age_sec < 0 or age_sec > MIN_AGE_SEC:
                _remember(search_id, item_id)
                skipped_old += 1
                continue
            if checkpoint is not None and published_at <= checkpoint:
                _remember(search_id, item_id)
                skipped_old += 1
                continue

        candidates.append(item)

    if skipped_seen or skipped_old:
        log.info(
            "monitor: поиск %s — prefilter seen_hit=%d old=%d candidates=%d",
            search_id,
            skipped_seen,
            skipped_old,
            len(candidates),
        )

    return candidates


async def _enrich_candidates(
    parser: AvitoParser,
    search_id: int,
    candidates: list[ParserItem],
) -> None:
    """
    Добирает published_at только для кандидатов без даты,
    и не больше ENRICH_MAX_PER_CYCLE за цикл.

    Внутри parser.enrich_missing_dates:
    - карточка: 2 попытки × 30 с = 60 с максимум;
    - общий бюджет ENRICH_BUDGET_SEC = 480 с;
    - TargetClosedError → пересоздание page без ретраев на мёртвом
      объекте; после MAX_CONSECUTIVE_DEAD (3) смертей батч прерывается;
    - серия HTTP 429 (MAX_CONSECUTIVE_429 = 3) → RateLimitedDuringEnrich
      пробрасывается наружу; _process_search вернёт FETCH_RESTRICTED,
      а monitor_loop уйдёт в RATE_LIMIT_PAUSE.
    """
    if not candidates:
        return

    no_date = [
        item for item in candidates
        if _value(item, "published_at") is None and _date(item) is None
    ]

    if not no_date:
        return

    if len(no_date) > ENRICH_MAX_PER_CYCLE:
        log.warning(
            "monitor: поиск %s — карточек без даты %d, "
            "добираю только первые %d",
            search_id,
            len(no_date),
            ENRICH_MAX_PER_CYCLE,
        )
        no_date = no_date[:ENRICH_MAX_PER_CYCLE]

    log.info(
        "monitor: поиск %s — добираю дату для %d карточек",
        search_id,
        len(no_date),
    )

    try:
        await parser.enrich_missing_dates(no_date)
    except asyncio.CancelledError:
        raise
    except RateLimitedDuringEnrich as exc:
        log.warning(
            "monitor: поиск %s — enrich прерван из-за серии HTTP %s; "
            "цикл будет остановлен с паузой RATE_LIMIT",
            search_id,
            exc.status,
        )
        # Пробрасываем наверх: _process_search вернёт FETCH_RESTRICTED.
        raise
    except Exception:
        log.exception(
            "monitor: поиск %s — ошибка enrich_missing_dates",
            search_id,
        )


# ============================================================
# НОВИЗНА, published_at И ЛИМИТ 1200 СЕКУНД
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

    seen_ids = _seen.setdefault(search_id, OrderedDict())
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
            # Не отправляем объявления, если возраст нельзя подтвердить.
            _remember(search_id, item_id)
            skipped_no_date += 1
            continue

        age_sec = (now - published_at).total_seconds()
        if age_sec < 0 or age_sec > MIN_AGE_SEC:
            _remember(search_id, item_id)
            skipped_old += 1
            continue

        # На первом запуске checkpoint отсутствует: применяется тот же
        # жёсткий предел 1200 секунд. На следующих — проверяется новизна.
        if checkpoint is not None and published_at <= checkpoint:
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
                "monitor: объявление %s не отправлено; оставляю для повтора",
                item_id,
            )
            continue

        # Записываем уведомление после успешной отправки.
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

        # Telegram уже отправил объявление — не дублируем его при следующем цикле.
        _remember(search_id, item_id)
        sent_count += 1

    if all_ok:
        _last_check[search_id] = now

    if sent_count:
        log.info(
            "monitor: поиск %s — отправлено свежих объявлений: %d",
            search_id,
            sent_count,
        )
    if skipped_old:
        log.info(
            "monitor: поиск %s — пропущено старых/не новых объявлений: %d",
            search_id,
            skipped_old,
        )
    if skipped_no_date:
        log.warning(
            "monitor: поиск %s — пропущено без published_at: %d",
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
        return result

    # 1. Предфильтр: сразу отсекаем seen и заведомо старое.
    candidates = _prefilter_items(search_id, items)

    # 2. Добор даты только для кандидатов без published_at,
    #    с ограничением ENRICH_MAX_PER_CYCLE и ENRICH_BUDGET_SEC (480 с).
    try:
        await _enrich_candidates(parser, search_id, candidates)
    except RateLimitedDuringEnrich as exc:
        # enrich прерван из-за серии 429 — трактуем весь поиск
        # как restricted, чтобы monitor_loop остановил цикл и ушёл
        # в RATE_LIMIT_PAUSE.
        _stats["rate_limit_events"] += 1
        _stats["avito_errors"] += 1
        log.warning(
            "monitor: поиск %s — enrich прерван по HTTP %s → FETCH_RESTRICTED",
            search_id,
            exc.status,
        )
        return FETCH_RESTRICTED

    # 3. Финальная фильтрация + отправка.
    await _process_items(bot, row, candidates)
    return FETCH_OK


# ============================================================
# ОСНОВНОЙ ЦИКЛ МОНИТОРИНГА
# ============================================================


async def monitor_loop(bot: Bot) -> None:
    global _sticky_proxy, _restricted_count, _test_sent
    log.info(
        "monitor: запущен на Camoucat | пауза между поисками=%d-%d сек | "
        "между циклами=%d-%d сек | scrape timeout=%d-%d сек | "
        "пул прокси=%d | резервных попыток при сетевом сбое=%d | "
        "возраст объявления не более %d сек | enrich max=%d | "
        "process timeout=%d сек | CAPTCHA solver выключен | "
        "смена IP при 429: url=%s proxy_key=%s | "
        "ADMIN_IDS=%s",
        SEARCH_PAUSE_MIN,
        SEARCH_PAUSE_MAX,
        CHECK_INTERVAL_MIN,
        CHECK_INTERVAL_MAX,
        SCRAPE_TIMEOUT_MIN,
        SCRAPE_TIMEOUT_MAX,
        PROXY_POOL_LIMIT,
        PROXY_FALLBACK_ATTEMPTS,
        MIN_AGE_SEC,
        ENRICH_MAX_PER_CYCLE,
        PROCESS_TIMEOUT,
        _IP_ROTATE_URL or "не задан",
        "задан" if _IP_ROTATE_API_TOKEN else "не задан",
        sorted(ADMIN_IDS) if ADMIN_IDS else "пусто",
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
                if _sticky_proxy and _sticky_proxy in proxies:
                    primary_proxy = _sticky_proxy
                else:
                    primary_proxy = proxies[0] if proxies else None
                    _sticky_proxy = None

                parser = await _create_parser(primary_proxy)
                log.info(
                    "monitor: Camoucat запущен; основной прокси: %s",
                    "без прокси" if primary_proxy is None else "из пула БД",
                )

                # Тест админу — один раз за жизнь процесса.
                if not _test_sent and ADMIN_IDS:
                    try:
                        if await _send_test_to_admin(bot, parser, searches):
                            _test_sent = True
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        log.exception("monitor: тест — необработанная ошибка")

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
                            "monitor: общий таймаут поиска %s (>%d сек)",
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

                    if result == FETCH_RESTRICTED:
                        _restricted_count += 1
                        if _restricted_count >= 2 and len(proxies) > 1:
                            others = [p for p in proxies if p and p != primary_proxy]
                            if others:
                                _sticky_proxy = random.choice(others)
                                _restricted_count = 0
                                log.warning(
                                    "monitor: 2 ограничения подряд — меняю прокси "
                                    "на другой из БД",
                                )
                        # При 403/429/439 прекращаем текущий цикл запросов.
                        cycle_restricted = True
                        log.warning(
                            "monitor: HTTP 403/429/439 — прекращаю запросы в этом цикле",
                        )
                        break

                    if index < len(searches) - 1:
                        pause = _jitter(
                            SEARCH_PAUSE_MIN,
                            SEARCH_PAUSE_MAX,
                        )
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
        log.info("%s: %s", key, value)
    log.info("=" * 50)
