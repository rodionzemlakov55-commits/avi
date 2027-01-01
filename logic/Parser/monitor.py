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

[PATCH 1] Карточки без published_at НЕ уходят навсегда в _seen.
            Они попадают в _pending_no_date с TTL 30 мин и ретраятся
            в следующих циклах, пока TTL не истечёт.
[PATCH 4] _load_cookies логирует fingerprint сессионных cookies
            (cssid/pow_solved/_avisc/srv_id) — видно, обновился ли
            cookies.json.
[PATCH 5] Backup-прокси используется и на FETCH_RESTRICTED, а не только
            на FETCH_NETWORK_ERROR.
[PATCH 10] При HTTP 429 после успешной ротации IP выполняется
            refresh сессии (перезапуск браузера, перезагрузка cookies,
            чистка stale-cookies, warmup) и один ретрай get_page_html.
[PATCH 11] _refresh_session_after_rotation возвращает False, если
            _warmup_fresh_session не получил свежие session cookies.
[PATCH 12] _parser_alive() + пересоздание parser в monitor_loop
            между поисками. Раньше один мёртвый parser использовался
            до конца цикла, и каждый следующий поиск падал
            TargetClosedError.
[PATCH 13] После успешной ротации IP + refresh сессии:
            (а) свежие cookies из браузерного context сохраняются в
                cookies.json, чтобы следующий _load_cookies не грузил
                старьё и 429 не возвращался после пересоздания parser;
            (б) выдерживается пауза 30 сек перед ретраем get_page_html,
                чтобы новый IP и свежая сессия «устоялись» на стороне
                Avito.
            Восстановление ограничено таймаутами браузера, cookies и warmup;
            общий PROCESS_TIMEOUT оставляет запас на повтор загрузки и enrich.
"""

import asyncio
import hashlib
import inspect
import json
import os
import random
import re
import time
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo

import httpx
from aiogram import Bot

from vendor.avito_monitor_bot.parser.engine import (
    AvitoParser,
    ParserTimeouts,
    RateLimitedDuringEnrich,
)
from . import cookies as _cookies_mod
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
# ВАЖНО: таймауты и лимиты engine.py задаются здесь и передаются
# в AvitoParser через ParserTimeouts. Значения согласованы:
#   - LIST_GOTO 60 + SELECTOR 15 + WAIT 2 = 77 с
#   - ITEM_GOTO 45 × (ITEM_MAX_RETRIES 1 + 1) = до 90 с на карточку
#   - ENRICH_MAX_PER_CYCLE 10 ограничен ENRICH_BUDGET_SEC = 720 с
#   - PROCESS_TIMEOUT = 1900 с оставляет запас на listing, recovery и enrich
#
# [PATCH 13] Ротация + refresh + пауза 30с + ретрай входят в общий
# PROCESS_TIMEOUT; каждый этап восстановления дополнительно ограничен
# отдельным таймаутом, чтобы зависший Camoucat не держал цикл бесконечно.

HEADLESS = True
AVITO_TZ = ZoneInfo("Europe/Moscow")

# Окно новизны: принимаем объявления не старше 30 минут.
MIN_AGE_SEC = 1800
SEEN_LIMIT = max(1, int(MONITOR_SEEN_LIMIT))

SEARCH_PAUSE_MIN = max(int(MONITOR_SEARCH_PAUSE_SEC), 105)
SEARCH_PAUSE_MAX = SEARCH_PAUSE_MIN + 90

CHECK_INTERVAL_MIN = max(int(MONITOR_CHECK_INTERVAL_SEC), 720)
CHECK_INTERVAL_MAX = CHECK_INTERVAL_MIN + 360

WARMUP_MIN = 5
WARMUP_MAX = 30

# Camoucat-таймаут вокруг engine.get_page_html.
SCRAPE_TIMEOUT_MIN = max(int(MONITOR_SCRAPE_TIMEOUT_SEC), 220)
SCRAPE_TIMEOUT_MAX = SCRAPE_TIMEOUT_MIN + 30

# [PATCH 9] Внешний бюджет на весь поиск (включая enrich).
PROCESS_TIMEOUT = 1900

PROXY_POOL_LIMIT = 10
PROXY_FALLBACK_ATTEMPTS = 1

RATE_LIMIT_PAUSE_MIN = max(180, int(MONITOR_RATE_LIMIT_BACKOFF_SEC))
RATE_LIMIT_PAUSE_MAX = RATE_LIMIT_PAUSE_MIN + 120

# [PATCH 9] Максимум карточек без published_at за цикл.
ENRICH_MAX_PER_CYCLE = 10

# [PATCH 1] TTL для карточек без даты.
NO_DATE_TTL_SEC = 1800  # 30 мин

# ============================================================
# ТАЙМАУТЫ ENGINE.PY (передаются в ParserTimeouts)
# ============================================================

# Увеличены только таймауты загрузки/восстановления браузера и страниц.
BROWSER_START_TIMEOUT_SEC = 60.0
CONTEXT_CREATE_TIMEOUT_SEC = 25.0
PAGE_CREATE_TIMEOUT_SEC = 20.0
PAGE_ROUTE_TIMEOUT_SEC = 10.0
BROWSER_CLOSE_TIMEOUT_SEC = 15.0
COOKIE_RELOAD_TIMEOUT_SEC = 30.0
SESSION_WARMUP_TIMEOUT_SEC = 150.0

LIST_GOTO_TIMEOUT_MS = 60_000
LIST_SELECTOR_TIMEOUT_MS = 15_000
LIST_FALLBACK_WAIT_MS = 2_000

ITEM_GOTO_TIMEOUT_MS = 45_000
ITEM_MAX_RETRIES = 1
ITEM_BASE_DELAY_SEC = 2.0
ITEM_BACKOFF_JITTER_SEC = 1.5

ENRICH_DELAY_SEC = (1.5, 3.0)
ENRICH_MAX_RETRIES = 1
ENRICH_BUDGET_SEC = 720.0
ENRICH_MAX_CONSECUTIVE_DEAD = 3
ENRICH_MAX_CONSECUTIVE_429 = 3
ENRICH_PENALTY_STEP_SEC = 5.0
ENRICH_PENALTY_CAP_SEC = 30.0
ENRICH_PENALTY_DECAY_SEC = 1.0
ENRICH_MAX_ROTATIONS = 3
ENRICH_ROTATION_WAIT_SEC = 30.0

# ============================================================
# РОТАЦИЯ IP
# ============================================================

IP_ROTATE_COOLDOWN_SEC = 30.0

# [PATCH 13] Пауза после ротации IP + refresh сессии перед ретраем.
# Новый IP + свежие session cookies должны «устояться» на стороне Avito,
# иначе ретрай снова получит 429/439.
ROTATION_WAIT_BEFORE_RETRY_SEC = 30.0

FETCH_OK = "ok"
FETCH_NETWORK_ERROR = "network_error"
FETCH_RESTRICTED = "restricted"
FETCH_ERROR = "error"


# ============================================================
# TARGET CLOSED DETECTION
# ============================================================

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
    name = type(exc).__name__
    if any(marker in name for marker in _TARGET_CLOSED_MARKERS):
        return True
    message = str(exc).lower()
    return any(marker in message for marker in _TARGET_CLOSED_MESSAGE_MARKERS)


# ============================================================
# СМЕНА IP ПРИ 429
# ============================================================

_IP_ROTATE_URL = os.getenv("IP_ROTATE_URL", "").strip()
_IP_ROTATE_API_TOKEN = os.getenv("IP_ROTATE_API_TOKEN", "").strip()
_IP_ROTATE_TIMEOUT_SEC = 30

_last_rotate_at: float = 0.0


async def _rotate_ip_on_429(search_id: int | None = None) -> bool:
    """Меняет IP через mobileproxy.space. Возвращает True при успехе.

    Учитывает лимит 30 сек между вызовами (mobileproxy).
    """
    global _last_rotate_at

    if not (_IP_ROTATE_URL and _IP_ROTATE_API_TOKEN):
        log.warning(
            "monitor: ротация IP — IP_ROTATE_URL/IP_ROTATE_API_TOKEN не заданы; пропуск",
        )
        return False

    now = time.monotonic()
    if now - _last_rotate_at < IP_ROTATE_COOLDOWN_SEC:
        log.info(
            "monitor: ротация IP пропущена (прошло %.1f сек < %.0f)",
            now - _last_rotate_at,
            IP_ROTATE_COOLDOWN_SEC,
        )
        return False

    _last_rotate_at = now

    params = {
        "proxy_key": _IP_ROTATE_API_TOKEN,
        "format": "json",
    }

    try:
        async with httpx.AsyncClient(timeout=_IP_ROTATE_TIMEOUT_SEC) as client:
            response = await client.get(_IP_ROTATE_URL, params=params)

        try:
            data = response.json()
        except ValueError:
            data = {}

        if data.get("status") == "OK":
            log.info(
                "monitor: IP изменён (search=%s) new_ip=%s rt=%s proxy_id=%s",
                search_id,
                data.get("new_ip"),
                data.get("rt"),
                data.get("proxy_id"),
            )
            return True

        log.error(
            "monitor: ротация IP не удалась (search=%s) status=%s body=%s",
            search_id,
            response.status_code,
            response.text[:200],
        )
        return False

    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception("monitor: ошибка вызова смены IP")
        return False


# ============================================================
# СТАТИСТИКА И СОСТОЯНИЕ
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
_seen: dict[int, "OrderedDict[str, None]"] = {}

# [PATCH 1] Карточки без published_at: не в _seen, а в _pending_no_date.
_pending_no_date: dict[int, dict[str, float]] = {}

_sticky_proxy: str | None = None
_restricted_count: int = 0

_test_sent: bool = False


# ============================================================
# [PATCH 1] PENDING NO-DATE
# ============================================================


def _remember_no_date(search_id: int, item_id: str) -> None:
    """Помечает карточку как «без даты» — НЕ добавляет в _seen."""
    if not item_id:
        return
    pending = _pending_no_date.setdefault(search_id, {})
    pending.setdefault(item_id, time.monotonic())


def _clear_no_date(search_id: int, item_id: str) -> None:
    """Снимает pending-метку (дата нашлась)."""
    pending = _pending_no_date.get(search_id)
    if pending:
        pending.pop(item_id, None)


def _expire_no_date(search_id: int) -> int:
    """TTL истёк — переносим в _seen (больше не пробуем)."""
    pending = _pending_no_date.get(search_id)
    if not pending:
        return 0

    now = time.monotonic()
    expired = [
        item_id for item_id, ts in pending.items()
        if now - ts > NO_DATE_TTL_SEC
    ]

    for item_id in expired:
        _remember(search_id, item_id)
        del pending[item_id]

    if expired:
        log.info(
            "monitor: поиск %s — %d карточек без published_at "
            "просрочены (>%ds) и добавлены в _seen",
            search_id,
            len(expired),
            NO_DATE_TTL_SEC,
        )
    return len(expired)


# ============================================================
# ОБЩИЕ ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
# ============================================================


def _jitter(min_sec: float, max_sec: float) -> float:
    return random.uniform(min_sec, max_sec)


def _value(item: Any, *names: str, default: Any = None) -> Any:
    for name in names:
        if isinstance(item, dict):
            value = item.get(name)
        else:
            value = getattr(item, name, None)
        if value is not None and value != "":
            return value
    return default


class ParserItem(dict):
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

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=AVITO_TZ)
    return parsed.astimezone(timezone.utc)


def _date(item: Any) -> datetime | None:
    value = _value(
        item,
        "published_at", "publishedAt", "created_at", "createdAt",
        "publication_date", "date_created", "timestamp", "date",
    )
    return _parse_datetime(value)


def _remember(search_id: int, item_id: str) -> None:
    if not item_id:
        return
    ids = _seen.setdefault(search_id, OrderedDict())
    ids[item_id] = None
    ids.move_to_end(item_id)
    while len(ids) > SEEN_LIMIT:
        ids.popitem(last=False)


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
# [PATCH 4] COOKIES FINGERPRINT
# ============================================================


def _cookies_fingerprint(cookies: list[dict]) -> str:
    """Fingerprint сессионных cookies: cssid/pow_solved/_avisc/srv_id."""
    keys = ("cssid", "cssid_exp", "pow_solved", "_avisc", "srv_id")
    parts = []
    for c in cookies:
        name = c.get("name")
        if name in keys:
            parts.append(f"{name}={c.get('value')}")
    parts.sort()
    return hashlib.md5("|".join(parts).encode()).hexdigest()[:10]


# ============================================================
# [PATCH 13] COOKIES PERSISTENCE (save fresh cookies to disk)
# ============================================================


_COOKIES_PATH_ATTRS = (
    "COOKIES_PATH",
    "COOKIES_FILE",
    "COOKIES_FILE_PATH",
    "COOKIES_JSON",
    "COOKIES_JSON_PATH",
    "COOKIE_FILE",
    "COOKIE_PATH",
    "PATH",
)


def _resolve_cookies_path() -> str | None:
    """Найти путь cookies.json из модуля .cookies.

    Порядок:
      1) module-level константы (COOKIES_PATH / COOKIES_FILE / PATH / ...);
      2) глобалы функции load_cookies (там же лежит константа);
      3) closure load_cookies — если путь замкнут внутрь фабрики.
    """
    for attr in _COOKIES_PATH_ATTRS:
        val = getattr(_cookies_mod, attr, None)
        if val:
            return str(val)

    lc = getattr(_cookies_mod, "load_cookies", None)
    if lc is not None:
        globals_dict = getattr(lc, "__globals__", {}) or {}
        for attr in _COOKIES_PATH_ATTRS:
            if attr in globals_dict and globals_dict[attr]:
                return str(globals_dict[attr])

        closure = getattr(lc, "__closure__", None) or ()
        for cell in closure:
            try:
                val = cell.cell_contents
            except ValueError:
                continue
            if isinstance(val, str) and val.endswith(".json"):
                return val

    return None


def _detect_cookies_format(path: str) -> str:
    """'list' или 'dict_cookies' — как cookies.json хранит cookies."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("cookies"), list):
            return "dict_cookies"
        if isinstance(data, list):
            return "list"
    except (FileNotFoundError, ValueError, OSError):
        pass
    return "list"


async def _get_fresh_cookies(parser: AvitoParser) -> list[dict]:
    """Достать текущие cookies из браузерного context parser'а.

    Пробует несколько API на случай разных реализаций Camoucat/Playwright:
      * parser.context.cookies() / _context / browser_context;
      * parser.export_cookies() / get_cookies() / dump_cookies() и т.п.

    Возвращает список dict-ов; пустой список — не удалось.
    """
    # 1) Playwright-style: context.cookies()
    for ctx_attr in ("context", "_context", "browser_context"):
        ctx = getattr(parser, ctx_attr, None)
        if ctx is None:
            continue
        cookies_fn = getattr(ctx, "cookies", None)
        if cookies_fn is None:
            continue
        try:
            result = cookies_fn()
            if inspect.isawaitable(result):
                result = await result
            if result:
                return [dict(c) for c in result if isinstance(c, dict)]
        except Exception:
            log.exception("monitor: parser.%s.cookies() упал", ctx_attr)

    # 2) Parser-level методы
    for method_name in (
        "export_cookies",
        "get_cookies",
        "dump_cookies",
        "current_cookies",
        "session_cookies",
    ):
        method = getattr(parser, method_name, None)
        if method is None:
            continue
        try:
            result = method()
            if inspect.isawaitable(result):
                result = await result
            if isinstance(result, list):
                return [dict(c) for c in result if isinstance(c, dict)]
            if isinstance(result, dict) and isinstance(result.get("cookies"), list):
                return [dict(c) for c in result["cookies"] if isinstance(c, dict)]
        except Exception:
            log.exception("monitor: parser.%s() упал", method_name)

    return []


async def _save_cookies(cookies: list[dict]) -> bool:
    """Сохранить свежие cookies в cookies.json.

    Порядок:
      1) Если в .cookies есть save_cookies() — делегируем (там точно
         правильный путь и формат).
      2) Иначе — пишем сами: находим путь, определяем формат
         (list / dict_cookies), пишем атомарно через .tmp + os.replace.
    """
    if not cookies:
        log.warning("monitor: _save_cookies — пустой список, пропуск")
        return False

    # 1) Делегирование
    save_fn = getattr(_cookies_mod, "save_cookies", None)
    if save_fn is not None:
        try:
            result = save_fn(cookies)
            if inspect.isawaitable(result):
                result = await result
            if result is False:
                log.warning("monitor: cookies.save_cookies() вернул False")
                return False
            log.info(
                "monitor: cookies.json обновлён через save_cookies() "
                "(%d cookies, fingerprint=%s)",
                len(cookies),
                _cookies_fingerprint(cookies),
            )
            return True
        except Exception:
            log.exception(
                "monitor: cookies.save_cookies() упал — пробую fallback",
            )

    # 2) Fallback — пишем сами
    path = _resolve_cookies_path()
    if not path:
        log.warning(
            "monitor: путь cookies.json не найден — сохранение пропущено",
        )
        return False

    try:
        cleaned: list[dict] = []
        for c in cookies:
            if not isinstance(c, dict):
                continue
            name = c.get("name")
            value = c.get("value")
            if not name or value is None:
                continue
            # Копируем, но убираем None-поля — они могут ломать load
            item = {k: v for k, v in c.items() if v is not None}
            cleaned.append(item)

        if not cleaned:
            log.warning(
                "monitor: свежие cookies пусты после нормализации — пропуск",
            )
            return False

        fmt = _detect_cookies_format(path)
        payload: Any
        if fmt == "dict_cookies":
            payload = {"cookies": cleaned}
        else:
            payload = cleaned

        tmp_path = f"{path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, path)

        log.info(
            "monitor: cookies.json обновлён (%d cookies, fingerprint=%s, "
            "format=%s, path=%s)",
            len(cleaned),
            _cookies_fingerprint(cleaned),
            fmt,
            path,
        )
        return True
    except Exception:
        log.exception("monitor: не удалось записать cookies.json")
        return False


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
    for proxy in proxies:
        if proxy and proxy != primary_proxy:
            return proxy
    return None


# ============================================================
# CAMOUCAT / COOKIES
# ============================================================


async def _save_parser_cookies(parser: AvitoParser) -> bool:
    """Persist fresh cookies after an IP rotation that happened during enrich."""
    try:
        fresh = await asyncio.wait_for(
            _get_fresh_cookies(parser),
            timeout=COOKIE_RELOAD_TIMEOUT_SEC,
        )
        if not fresh:
            log.warning("monitor: нет свежих cookies для сохранения после enrich")
            return False
        return await _save_cookies(fresh)
    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception("monitor: не удалось сохранить cookies после enrich-ротации")
        return False


async def _load_cookies(parser: AvitoParser) -> int:
    try:
        cookies = load_cookies()
        if not cookies:
            log.warning("monitor: cookies.json пуст или cookies не найдены")
            return 0

        # [PATCH 4] fingerprint — видно, обновились ли сессионные cookies.
        fingerprint = _cookies_fingerprint(cookies)
        prev = getattr(parser, "_monitor_cookies_fingerprint", None)
        try:
            parser._monitor_cookies_fingerprint = fingerprint
        except Exception:
            pass

        result = apply_cookies_to_parser(parser, cookies)
        if inspect.isawaitable(result):
            await result

        if prev == fingerprint:
            log.warning(
                "monitor: в Camoucat загружено cookies: %d "
                "(fingerprint=%s НЕ ИЗМЕНИЛСЯ — cookies.json устарел)",
                len(cookies),
                fingerprint,
            )
        else:
            log.info(
                "monitor: в Camoucat загружено cookies: %d (fingerprint=%s)",
                len(cookies),
                fingerprint,
            )
        return len(cookies)
    except Exception:
        log.exception("monitor: ошибка загрузки cookies в Camoucat")
        return 0


def _build_timeouts() -> ParserTimeouts:
    return ParserTimeouts(
        list_goto_timeout_ms=LIST_GOTO_TIMEOUT_MS,
        list_selector_timeout_ms=LIST_SELECTOR_TIMEOUT_MS,
        list_fallback_wait_ms=LIST_FALLBACK_WAIT_MS,
        item_goto_timeout_ms=ITEM_GOTO_TIMEOUT_MS,
        item_max_retries=ITEM_MAX_RETRIES,
        item_base_delay_sec=ITEM_BASE_DELAY_SEC,
        item_backoff_jitter_sec=ITEM_BACKOFF_JITTER_SEC,
        enrich_delay_sec=ENRICH_DELAY_SEC,
        enrich_max_retries=ENRICH_MAX_RETRIES,
        enrich_budget_sec=ENRICH_BUDGET_SEC,
        enrich_max_consecutive_dead=ENRICH_MAX_CONSECUTIVE_DEAD,
        enrich_max_consecutive_429=ENRICH_MAX_CONSECUTIVE_429,
        enrich_penalty_step_sec=ENRICH_PENALTY_STEP_SEC,
        enrich_penalty_cap_sec=ENRICH_PENALTY_CAP_SEC,
        enrich_penalty_decay_sec=ENRICH_PENALTY_DECAY_SEC,
        enrich_max_rotations=ENRICH_MAX_ROTATIONS,
        enrich_rotation_wait_sec=ENRICH_ROTATION_WAIT_SEC,
        browser_start_timeout_sec=BROWSER_START_TIMEOUT_SEC,
        context_create_timeout_sec=CONTEXT_CREATE_TIMEOUT_SEC,
        page_create_timeout_sec=PAGE_CREATE_TIMEOUT_SEC,
        page_route_timeout_sec=PAGE_ROUTE_TIMEOUT_SEC,
        browser_close_timeout_sec=BROWSER_CLOSE_TIMEOUT_SEC,
        cookie_reload_timeout_sec=COOKIE_RELOAD_TIMEOUT_SEC,
        session_warmup_timeout_sec=SESSION_WARMUP_TIMEOUT_SEC,
    )


async def _create_parser(proxy: str | None) -> AvitoParser:
    parser = AvitoParser(
        proxy=proxy,
        headless=HEADLESS,
        timeouts=_build_timeouts(),
        rotate_ip_callback=_rotate_ip_on_429,
        reload_cookies_callback=_load_cookies,
        save_cookies_callback=_save_parser_cookies,
    )
    try:
        await asyncio.wait_for(
            parser.start(),
            timeout=BROWSER_START_TIMEOUT_SEC + CONTEXT_CREATE_TIMEOUT_SEC + 5.0,
        )
        await asyncio.wait_for(
            _load_cookies(parser),
            timeout=COOKIE_RELOAD_TIMEOUT_SEC,
        )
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


# [PATCH 12] Проверка, что parser и его context живы.
def _parser_alive(parser: AvitoParser | None) -> bool:
    """True, если у parser есть живой (не закрытый) context.

    Используется в monitor_loop, чтобы не гонять следующие поиски
    по мёртвому браузеру после TargetClosedError: пересоздаём
    parser заранее.
    """
    if parser is None:
        return False
    ctx = getattr(parser, "context", None)
    browser = getattr(parser, "browser", None)
    if ctx is None or browser is None:
        return False
    try:
        if ctx.is_closed():
            return False
    except Exception:
        return False
    # Playwright Browser exposes is_connected(); проверяем его тоже,
    # потому что один только context.is_closed() не всегда выявляет
    # потерю browser process/transport.
    is_connected = getattr(browser, "is_connected", None)
    if callable(is_connected):
        try:
            if not is_connected():
                return False
        except Exception:
            return False
    return True


# ============================================================
# [PATCH 10/11/13] REFRESH SESSION AFTER IP ROTATION
# ============================================================


async def _refresh_session_after_rotation(parser: AvitoParser) -> bool:
    """Восстанавливает браузер и свежую сессию после смены IP.

    Каждый потенциально зависающий шаг ограничен таймаутом. Свежие
    session cookies по-прежнему обязательны: без них повторный запрос
    не выполняется.
    """
    try:
        restarted = await asyncio.wait_for(
            parser._restart_browser(
                "monitor: refresh after IP rotation",
                reload_cookies=True,
            ),
            timeout=(
                BROWSER_CLOSE_TIMEOUT_SEC * 2
                + BROWSER_START_TIMEOUT_SEC
                + CONTEXT_CREATE_TIMEOUT_SEC
                + COOKIE_RELOAD_TIMEOUT_SEC
                + 15.0
            ),
        )
        if not restarted:
            log.error(
                "monitor: browser/context не восстановлен после ротации IP"
            )
            return False

        # Удаляем cookies, привязанные к старому IP.
        try:
            await asyncio.wait_for(
                parser._clear_stale_session_cookies(),
                timeout=COOKIE_RELOAD_TIMEOUT_SEC,
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception(
                "monitor: ошибка _clear_stale_session_cookies после ротации",
            )

        # Warmup имеет собственный внутренний retry на TargetClosedError.
        try:
            warmed = await asyncio.wait_for(
                parser._warmup_fresh_session(),
                timeout=(
                    SESSION_WARMUP_TIMEOUT_SEC * 2
                    + BROWSER_START_TIMEOUT_SEC
                    + CONTEXT_CREATE_TIMEOUT_SEC
                    + COOKIE_RELOAD_TIMEOUT_SEC
                    + BROWSER_CLOSE_TIMEOUT_SEC * 2
                    + 10.0
                ),
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            warmed = False
            log.exception("monitor: ошибка _warmup_fresh_session после ротации")

        if not warmed:
            log.warning(
                "monitor: warmup не получил свежие session cookies — "
                "сессия после ротации не обновлена, ретрай отменён",
            )
            return False

        # Сохраняем именно cookies из нового browser context.
        try:
            fresh = await asyncio.wait_for(
                _get_fresh_cookies(parser),
                timeout=COOKIE_RELOAD_TIMEOUT_SEC,
            )
            if fresh:
                saved = await _save_cookies(fresh)
                if not saved:
                    log.warning(
                        "monitor: свежие cookies получены (%d), но "
                        "не сохранены в cookies.json",
                        len(fresh),
                    )
            else:
                log.warning(
                    "monitor: после warmup не удалось получить cookies "
                    "из browser context — cookies.json остался старым",
                )
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception(
                "monitor: ошибка сохранения свежих cookies после warmup",
            )

        if not _parser_alive(parser):
            log.error(
                "monitor: после warmup браузер/контекст снова недоступен"
            )
            return False

        log.info(
            "monitor: сессия обновлена после ротации IP "
            "(браузер перезапущен, cookies обновлены и сохранены)",
        )
        return True

    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception("monitor: не удалось обновить сессию после ротации")
        return False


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
        log.warning(
            "monitor: поиск %s — таймаут получения HTML; "
            "закрываю зависший parser для пересоздания перед следующим поиском",
            search_id,
        )
        try:
            await asyncio.wait_for(
                parser.close(),
                timeout=BROWSER_CLOSE_TIMEOUT_SEC * 2 + 5.0,
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception(
                "monitor: не удалось закрыть зависший parser поиска %s",
                search_id,
            )
        return FETCH_NETWORK_ERROR, None
    except Exception as exc:
        status = _exception_status(exc)
        if _is_restricted_status(status):
            # [PATCH 10] При 429 — ротация + refresh + один ретрай.
            if status == 429:
                retry_result = await _retry_after_rotation(
                    parser=parser,
                    url=url,
                    search_id=search_id,
                )
                if retry_result is not None:
                    return retry_result
            log.warning("monitor: поиск %s — HTTP %s", search_id, status)
            return FETCH_RESTRICTED, None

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
        # [PATCH 10] При 429 — ротация + refresh + один ретрай.
        if status == 429:
            retry_result = await _retry_after_rotation(
                parser=parser,
                url=url,
                search_id=search_id,
            )
            if retry_result is not None:
                return retry_result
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
        # [PATCH 10] Антибот-страница при 200 — тот же сценарий, что 429.
        retry_result = await _retry_after_rotation(
            parser=parser,
            url=url,
            search_id=search_id,
        )
        if retry_result is not None:
            return retry_result
        return FETCH_RESTRICTED, None

    try:
        raw_items = parser.parse_items(html) or []
        items = [_as_item(item) for item in raw_items]
    except Exception:
        log.exception("monitor: ошибка разбора карточек поиска %s", search_id)
        return FETCH_ERROR, None

    log.info("monitor: поиск %s — карточек получено: %d", search_id, len(items))
    return FETCH_OK, items


# [PATCH 10/13] Один ретрай после ротации IP.
async def _retry_after_rotation(
    parser: AvitoParser,
    url: str,
    search_id: int,
) -> tuple[str, list[ParserItem] | None] | None:
    """После 429/антибот-страницы: ротация → refresh сессии → пауза 30с → 1 ретрай.

    Возвращает:
        (FETCH_OK, items) — ретрай удался;
        (FETCH_NETWORK_ERROR, None) — ретрай дал сетевую ошибку/таймаут;
        None — ротация/refresh/ретрай не удались, вызывающий должен
            обработать как FETCH_RESTRICTED.
    """
    log.warning(
        "monitor: поиск %s — 429; пробую ротацию IP + ретрай",
        search_id,
    )

    # 1. Ротация IP (callback monitor'а). Внутри _try_rotate_ip
    #    дополнительно вызывается _clear_stale_session_cookies.
    rotated = False
    try:
        rotated = await parser._try_rotate_ip(search_id)
    except Exception:
        log.exception("monitor: поиск %s — _try_rotate_ip упал", search_id)
        rotated = False

    if not rotated:
        log.warning(
            "monitor: поиск %s — ротация IP не удалась/пропущена; "
            "ретрай невозможен",
            search_id,
        )
        return None

    # 2. Refresh сессии: перезапуск браузера, перезагрузка cookies,
    #    чистка stale-cookies, warmup свежей сессии Avito,
    #    [PATCH 13] сохранение свежих cookies в cookies.json.
    refreshed = await _refresh_session_after_rotation(parser)
    if not refreshed:
        log.error(
            "monitor: поиск %s — не удалось обновить сессию после ротации; "
            "ретрай невозможен",
            search_id,
        )
        return None

    # [PATCH 13] Даём новому IP + свежей сессии устояться перед ретраем.
    log.info(
        "monitor: поиск %s — пауза %.1f сек после ротации IP и refresh сессии",
        search_id,
        ROTATION_WAIT_BEFORE_RETRY_SEC,
    )
    try:
        await asyncio.sleep(ROTATION_WAIT_BEFORE_RETRY_SEC)
    except asyncio.CancelledError:
        raise

    # 3. Один ретрай get_page_html с новым IP и свежей сессией.
    timeout2 = _jitter(SCRAPE_TIMEOUT_MIN, SCRAPE_TIMEOUT_MAX)
    log.info(
        "monitor: поиск %s — ретрай после ротации (timeout=%.1f сек)",
        search_id,
        timeout2,
    )

    try:
        parser.last_status = None
    except Exception:
        pass

    try:
        html2 = await asyncio.wait_for(
            parser.get_page_html(url),
            timeout=timeout2,
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        log.warning(
            "monitor: поиск %s — ретрай после ротации: таймаут HTML; "
            "закрываю parser для безопасного пересоздания",
            search_id,
        )
        try:
            await asyncio.wait_for(
                parser.close(),
                timeout=BROWSER_CLOSE_TIMEOUT_SEC * 2 + 5.0,
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception(
                "monitor: не удалось закрыть parser после таймаута ретрая",
            )
        return FETCH_NETWORK_ERROR, None
    except Exception:
        log.exception(
            "monitor: поиск %s — ретрай после ротации: исключение",
            search_id,
        )
        return None

    status2 = getattr(parser, "last_status", None)
    try:
        status2 = int(status2) if status2 is not None else None
    except (TypeError, ValueError):
        status2 = None

    if _is_restricted_status(status2):
        log.warning(
            "monitor: поиск %s — ретрай после ротации снова HTTP %s",
            search_id,
            status2,
        )
        return None

    if not html2:
        log.warning(
            "monitor: поиск %s — ретрай после ротации: HTML не получен",
            search_id,
        )
        return FETCH_NETWORK_ERROR, None

    if _is_protection_page(html2):
        log.warning(
            "monitor: поиск %s — ретрай после ротации: снова страница "
            "ограничения доступа",
            search_id,
        )
        return None

    try:
        raw_items = parser.parse_items(html2) or []
        items = [_as_item(item) for item in raw_items]
    except Exception:
        log.exception(
            "monitor: поиск %s — ретрай после ротации: ошибка разбора",
            search_id,
        )
        return FETCH_ERROR, None

    log.info(
        "monitor: поиск %s — ретрай после ротации успешен, карточек: %d",
        search_id,
        len(items),
    )
    return FETCH_OK, items


# [PATCH 5] Backup-прокси используется и на FETCH_RESTRICTED.
async def _fetch_with_one_backup(
    parser: AvitoParser,
    primary_proxy: str | None,
    proxies: list[str | None],
    url: str,
    search_id: int,
) -> tuple[str, list[ParserItem] | None]:
    result, items = await _fetch_items(parser, url, search_id)

    if result == FETCH_OK:
        return result, items

    if result not in (FETCH_NETWORK_ERROR, FETCH_RESTRICTED):
        return result, items

    if PROXY_FALLBACK_ATTEMPTS != 1:
        return result, items

    backup_proxy = _get_backup_proxy(proxies, primary_proxy)
    if backup_proxy is None:
        log.warning(
            "monitor: поиск %s — другой прокси для резервной попытки не найден",
            search_id,
        )
        return result, items

    _stats["proxy_fallback_attempts"] += 1
    log.warning(
        "monitor: поиск %s — одна резервная загрузка через следующий "
        "прокси из БД (result=%s)",
        search_id,
        result,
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

        return result, items

    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception("monitor: поиск %s — резервная загрузка не удалась", search_id)
        return result, items
    finally:
        await _close_parser(backup_parser)


# ============================================================
# ТЕСТОВОЕ ОБЪЯВЛЕНИЕ АДМИНУ
# ============================================================


async def _send_test_to_admin(
    bot: Bot,
    parser: AvitoParser,
    searches: list[dict],
) -> bool:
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
# ПРЕДФИЛЬТР КАРТОЧЕК
# ============================================================


def _prefilter_items(
    search_id: int,
    items: list[ParserItem],
) -> list[ParserItem]:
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
            "monitor: поиск %s — карточек без даты %d, добираю только первые %d",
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
        await parser.enrich_missing_dates(no_date, search_id=search_id)
    except asyncio.CancelledError:
        raise
    except RateLimitedDuringEnrich as exc:
        log.warning(
            "monitor: поиск %s — enrich прерван из-за серии HTTP %s; "
            "цикл будет остановлен с паузой RATE_LIMIT",
            search_id,
            exc.status,
        )
        raise
    except Exception:
        log.exception(
            "monitor: поиск %s — ошибка enrich_missing_dates",
            search_id,
        )


# ============================================================
# НОВИЗНА, published_at И ЛИМИТ 1800 СЕКУНД (30 МИНУТ)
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
            # [PATCH 1] НЕ в _seen — дадим шанс в следующем цикле.
            _remember_no_date(search_id, item_id)
            skipped_no_date += 1
            continue

        # [PATCH 1] Дата нашлась — снимаем pending-метку.
        _clear_no_date(search_id, item_id)

        age_sec = (now - published_at).total_seconds()
        if age_sec < 0 or age_sec > MIN_AGE_SEC:
            _remember(search_id, item_id)
            skipped_old += 1
            continue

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
            "monitor: поиск %s — пропущено без published_at: %d "
            "(в pending до %ds)",
            search_id,
            skipped_no_date,
            NO_DATE_TTL_SEC,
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

    # [PATCH 1] TTL-просроченные no-date → в _seen, чтобы не жечь enrich вечно.
    _expire_no_date(search_id)

    candidates = _prefilter_items(search_id, items)

    try:
        await _enrich_candidates(parser, search_id, candidates)
    except RateLimitedDuringEnrich as exc:
        _stats["rate_limit_events"] += 1
        _stats["avito_errors"] += 1
        log.warning(
            "monitor: поиск %s — enrich прерван по HTTP %s → FETCH_RESTRICTED",
            search_id,
            exc.status,
        )
        return FETCH_RESTRICTED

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
        "пул прокси=%d | резервных попыток=%d | "
        "возраст <= %d сек | enrich max=%d | process timeout=%d сек | "
        "смена IP при 429: url=%s proxy_key=%s | "
        "пауза после ротации=%.0f сек | ADMIN_IDS=%s",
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
        ROTATION_WAIT_BEFORE_RETRY_SEC,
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

                    # [PATCH 12] Если parser умер на предыдущем поиске
                    # (TargetClosedError), пересоздаём Camoucat до
                    # следующего, а не долбимся в мёртвый context.
                    if not _parser_alive(parser):
                        log.warning(
                            "monitor: parser dead перед поиском %s — "
                            "пересоздаю Camoucat",
                            search_id,
                        )
                        await _close_parser(parser)
                        try:
                            parser = await _create_parser(primary_proxy)
                            log.info(
                                "monitor: Camoucat пересоздан; "
                                "основной прокси: %s",
                                "без прокси"
                                if primary_proxy is None
                                else "из пула БД",
                            )
                        except Exception:
                            log.exception(
                                "monitor: не удалось пересоздать Camoucat "
                                "перед поиском %s",
                                search_id,
                            )
                            _stats["avito_errors"] += 1
                            parser = None
                            break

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


# ============================================================
# ОТЧЁТ
# ============================================================


def print_report() -> None:
    log.info("=" * 50)
    log.info("MONITOR REPORT")
    for key, value in _stats.items():
        log.info("%s: %s", key, value)
    log.info("=" * 50)
