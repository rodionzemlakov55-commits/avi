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

[PATCH 1 — ИЗМЕНЕНО] Вся память «что уже видели» хранится в PostgreSQL
    только в таблице notifications. In-memory _seen / _last_check /
    _pending_no_date удалены.
    Первый цикл процесса принудительно делает baseline для всех поисков:
      → пользователям ничего не отправляется; тестовое объявление — только ADMIN_IDS.
    Baseline = первый успешный обход search_id без специального
      маркера в notifications: все item_ids и маркер записываются без
      отправки. Маркер создаётся даже при пустой выдаче.
    Delta = специальный маркер уже есть:
      → filter_new_candidates() отсекает уже обработанные объявления;
      → новые кандидаты идут в enrich и отправку.
    Карточки без published_at: enrich 1 раз, потом отправка как новое
    (в БД нет → отправить; есть → skip).
    Порядок отправки: create_notification (reserve) → send_new_item.
    Дублей в Telegram нет; потери возможны только при падении send.
[PATCH 4] _load_cookies логирует fingerprint сессионных cookies
            (cssid/pow_solved/_avisc/srv_id) — видно, обновился ли
            cookies.json.
[PATCH 5] Backup-прокси используется и на FETCH_RESTRICTED, а не только
            на FETCH_NETWORK_ERROR.
[PATCH 10] При HTTP 429 после успешной ротации IP выполняется
            refresh сессии (перезапуск браузера, перезагрузка cookies,
            чистка stale-cookies, warmup) и один ретрай get_page_html.
            Раньше ротация срабатывала, но ретрая не было — цикл
            останавливался с паузой ~11 минут, хотя IP уже был свежий.
[PATCH SAVE] _save_cookies сохраняет свежие cookies после успешного
            warmup (ротация IP). Раньше новые cssid/pow_solved/_avisc
            терялись при следующем рестарте — _load_cookies подтягивал
            старые, _clear_stale_session_cookies их выкидывал, и Avito
            снова отдавал 429. Теперь свежие cookies переживают рестарт.
"""

import asyncio
import hashlib
import inspect
import os
import random
import re
import signal
import time
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo

import httpx
from aiogram import Bot

try:
    import fcntl
except ImportError:  # pragma: no cover - production runs on Linux
    fcntl = None

from vendor.avito_monitor_bot.parser.engine import (
    AvitoParser,
    ParserTimeouts,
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
)


log = get_logger(__name__)


# ============================================================
# НАСТРОЙКИ МОНИТОРИНГА
# ============================================================
#
# ВАЖНО: таймауты и лимиты engine.py задаются здесь и передаются
# в AvitoParser через ParserTimeouts. Значения согласованы:
#   - LIST_GOTO 45 + SELECTOR 10 + WAIT 1.5 = 56.5 с < SCRAPE_TIMEOUT_MIN (75 с)
#   - ITEM_GOTO 30 × (ITEM_MAX_RETRIES 1 + 1) = 60 с на карточку
#   - ENRICH_MAX_PER_CYCLE 10 × 64 с ≈ 640 с < ENRICH_BUDGET_SEC 720 с
#   - ENRICH_BUDGET_SEC 720 + LISTING 105 + overhead ≈ 900 с = PROCESS_TIMEOUT
#
# Менять только вместе с SCRAPE_TIMEOUT_MIN и PROCESS_TIMEOUT.

HEADLESS = True
AVITO_TZ = ZoneInfo("Europe/Moscow")

# Жёсткое правило: всегда 20 минут, без расширения age_window.
MIN_AGE_SEC = 1200

SEARCH_PAUSE_MIN = max(int(MONITOR_SEARCH_PAUSE_SEC), 105)
SEARCH_PAUSE_MAX = SEARCH_PAUSE_MIN + 90

CHECK_INTERVAL_MIN = max(int(MONITOR_CHECK_INTERVAL_SEC), 720)
CHECK_INTERVAL_MAX = CHECK_INTERVAL_MIN + 360

WARMUP_MIN = 5
WARMUP_MAX = 30

# Camoucat-таймаут вокруг engine.get_page_html.
SCRAPE_TIMEOUT_MIN = max(int(MONITOR_SCRAPE_TIMEOUT_SEC), 75)
SCRAPE_TIMEOUT_MAX = SCRAPE_TIMEOUT_MIN + 30

# [PATCH 9] Внешний бюджет на весь поиск (включая enrich).
PROCESS_TIMEOUT = 900

PROXY_POOL_LIMIT = 10
PROXY_FALLBACK_ATTEMPTS = 1

RATE_LIMIT_PAUSE_MIN = max(180, int(MONITOR_RATE_LIMIT_BACKOFF_SEC))
RATE_LIMIT_PAUSE_MAX = RATE_LIMIT_PAUSE_MIN + 120
RESOURCE_LIMIT_PAUSE_SEC = 300

# [PATCH 9] Максимум карточек без published_at за цикл.
ENRICH_MAX_PER_CYCLE = 10

# Ресурсы контейнера: один Camoucat и не более одной активной page.
MAX_OPEN_PAGES = 1
MAX_CGROUP_PIDS_PCT = 90.0
MAX_CGROUP_MEMORY_PCT = 92.0
PROCESS_TERM_GRACE_SEC = 1.5
PROCESS_KILL_WAIT_SEC = 0.3
MONITOR_LOCK_FILE = os.getenv(
    "MONITOR_LOCK_FILE",
    "/tmp/avito_monitor_camoucat.lock",
)

# ============================================================
# ТАЙМАУТЫ ENGINE.PY (передаются в ParserTimeouts)
# ============================================================

LIST_GOTO_TIMEOUT_MS = 45_000
LIST_SELECTOR_TIMEOUT_MS = 10_000
LIST_FALLBACK_WAIT_MS = 1_500

ITEM_GOTO_TIMEOUT_MS = 30_000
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

FETCH_OK = "ok"
FETCH_NETWORK_ERROR = "network_error"
FETCH_RESTRICTED = "restricted"
FETCH_ERROR = "error"
FETCH_RESOURCE_LIMIT = "resource_limit"


class ResourceLimitError(RuntimeError):
    """Camoucat не запускается из-за критического лимита ресурсов контейнера."""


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

# [PATCH 1] Вся память «seen» хранится в notifications:
#   - реальные avito_id — baseline / обработанные / отправленные объявления;
#   - служебный avito_id — подтверждение завершения первого обхода.
# Отдельный флаг в searches не используется.
# In-memory состояние удалено. Здесь только счётчики и sticky-состояние.

_sticky_proxy: str | None = None
_restricted_count: int = 0

# Первый цикл после старта процесса — только baseline по всем поискам.
# Исключение: одно диагностическое объявление администраторам.
_initial_cycle_done: bool = False
_initial_cycle_baselined_ids: set[int] = set()
_test_sent: bool = False

# Защита от второго monitor_loop в том же процессе и от второго процесса
# приложения в том же контейнере.
_MONITOR_LOOP_LOCK = asyncio.Lock()
_MONITOR_PROCESS_LOCK_FD: int | None = None
_ACTIVE_CAMOUCAT_PARSER_ID: int | None = None

# PID -> (starttime из /proc, command line). Нужен для безопасной уборки
# именно тех процессов Camoucat, которые были запущены этим приложением.
_tracked_camoucat_processes: dict[int, tuple[str, str]] = {}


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


# ============================================================
# [PATCH SAVE] СОХРАНЕНИЕ СВЕЖИХ COOKIES
# ============================================================


async def _save_cookies(parser: AvitoParser) -> bool:
    """Сохраняет cookies текущей сессии в cookies.json.

    Вызывается из engine.py после успешного warmup (ротация IP):
    свежие cssid/pow_solved/_avisc должны пережить следующий рестарт,
    иначе _load_cookies подтянет старые, _clear_stale_session_cookies
    их выкинет, и Avito снова отдаст 429.

    Требует функцию save_cookies в модуле .cookies (см. комментарий ниже).
    """
    try:
        context = getattr(parser, "context", None)
        if context is None:
            log.warning("monitor: save_cookies — context отсутствует")
            return False

        cookies = await context.cookies()
        if not cookies:
            log.warning("monitor: save_cookies — cookies пусты")
            return False

        # Ищем функцию сохранения в модуле .cookies.
        # Если её нет — надо добавить (простейшая реализация ниже в ответе).
        try:
            from .cookies import save_cookies as save_cookies_fn
        except ImportError:
            log.error(
                "monitor: save_cookies — в модуле .cookies нет функции "
                "save_cookies; свежие cookies не сохраняются в файл",
            )
            return False

        result = save_cookies_fn(cookies)
        if inspect.isawaitable(result):
            await result

        fingerprint = _cookies_fingerprint(cookies)
        log.info(
            "monitor: cookies сохранены в cookies.json: %d (fingerprint=%s)",
            len(cookies),
            fingerprint,
        )
        return True
    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception("monitor: ошибка сохранения cookies в cookies.json")
        return False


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
    )


def _read_proc_table() -> dict[int, dict[str, Any]]:
    """Минимальный снимок /proc без внешних зависимостей вроде psutil."""
    result: dict[int, dict[str, Any]] = {}
    try:
        entries = os.scandir("/proc")
    except OSError:
        return result

    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as stat_file:
                    stat_text = stat_file.read()
                close_paren = stat_text.rfind(")")
                if close_paren < 0:
                    continue
                comm = stat_text[stat_text.find("(") + 1:close_paren]
                fields = stat_text[close_paren + 2:].split()
                if len(fields) < 20:
                    continue
                state = fields[0]
                ppid = int(fields[1])
                start_ticks = fields[19]
                try:
                    with open(f"/proc/{pid}/cmdline", "rb") as cmd_file:
                        raw_cmd = cmd_file.read()
                    cmdline = raw_cmd.replace(b"\x00", b" ").decode(
                        "utf-8", errors="replace"
                    ).strip()
                except OSError:
                    cmdline = ""
                if not cmdline:
                    cmdline = comm
                result[pid] = {
                    "pid": pid,
                    "ppid": ppid,
                    "state": state,
                    "start": start_ticks,
                    "comm": comm,
                    "cmdline": cmdline,
                }
            except (OSError, ValueError, IndexError):
                continue
    return result


def _is_camoucat_process(row: dict[str, Any]) -> bool:
    value = f"{row.get('comm', '')} {row.get('cmdline', '')}".lower()
    return "camoucat-bin" in value


def _process_descendants(root_pid: int, table: dict[int, dict[str, Any]]) -> set[int]:
    descendants = {root_pid}
    changed = True
    while changed:
        changed = False
        for pid, row in table.items():
            if pid not in descendants and row.get("ppid") in descendants:
                descendants.add(pid)
                changed = True
    descendants.discard(root_pid)
    return descendants


def _track_camoucat_processes(phase: str) -> int:
    """Запоминает Camoucat-процессы в дереве текущего Python-процесса."""
    table = _read_proc_table()
    descendants = _process_descendants(os.getpid(), table)
    found = 0
    for pid in descendants:
        row = table.get(pid)
        if row and _is_camoucat_process(row):
            _tracked_camoucat_processes[pid] = (
                str(row.get("start", "")),
                str(row.get("cmdline", ""))[:300],
            )
            found += 1
    if found:
        log.info(
            "monitor: Camoucat process tracking [%s]: найдено=%d pids=%s",
            phase,
            found,
            sorted(pid for pid in descendants if pid in _tracked_camoucat_processes),
        )
    return found


def _read_cgroup_number(paths: tuple[str, ...]) -> int | None:
    for path in paths:
        try:
            with open(path, "r", encoding="ascii") as value_file:
                value = value_file.read().strip()
            if value and value != "max":
                return int(value)
        except (OSError, ValueError):
            continue
    return None


def _container_resource_snapshot() -> dict[str, Any]:
    table = _read_proc_table()
    pids_current = _read_cgroup_number((
        "/sys/fs/cgroup/pids.current",
        "/sys/fs/cgroup/pids/pids.current",
    ))
    pids_max = _read_cgroup_number((
        "/sys/fs/cgroup/pids.max",
        "/sys/fs/cgroup/pids/pids.max",
    ))
    memory_current = _read_cgroup_number((
        "/sys/fs/cgroup/memory.current",
        "/sys/fs/cgroup/memory/memory.usage_in_bytes",
    ))
    memory_max = _read_cgroup_number((
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ))

    camoucat = [row for row in table.values() if _is_camoucat_process(row)]
    return {
        "proc_count": len(table),
        "pids_current": pids_current,
        "pids_max": pids_max,
        "memory_current": memory_current,
        "memory_max": memory_max,
        "camoucat_count": len(camoucat),
        "camoucat_pids": sorted(row["pid"] for row in camoucat),
        "camoucat_zombies": sorted(
            row["pid"] for row in camoucat if row.get("state") == "Z"
        ),
    }


def _format_limit(current: int | None, maximum: int | None, *, memory: bool = False) -> str:
    if current is None:
        return "unknown"
    current_text = f"{current / (1024 * 1024):.0f}MiB" if memory else str(current)
    if maximum is None or maximum <= 0:
        return f"{current_text}/unlimited"
    max_text = f"{maximum / (1024 * 1024):.0f}MiB" if memory else str(maximum)
    pct = current * 100.0 / maximum
    return f"{current_text}/{max_text} ({pct:.1f}%)"


def _log_container_resources(phase: str) -> dict[str, Any]:
    snap = _container_resource_snapshot()
    log.info(
        "monitor: ресурсы[%s]: pids=%s; memory=%s; proc_total=%d; "
        "camoucat=%d pids=%s; camoucat_zombies=%s",
        phase,
        _format_limit(snap["pids_current"], snap["pids_max"]),
        _format_limit(snap["memory_current"], snap["memory_max"], memory=True),
        snap["proc_count"],
        snap["camoucat_count"],
        snap["camoucat_pids"],
        snap["camoucat_zombies"],
    )
    return snap


def _resource_budget_ok(phase: str) -> bool:
    snap = _log_container_resources(phase)
    pids_current = snap["pids_current"]
    pids_max = snap["pids_max"]
    memory_current = snap["memory_current"]
    memory_max = snap["memory_max"]

    reasons: list[str] = []
    if pids_current is not None and pids_max:
        if pids_current * 100.0 / pids_max >= MAX_CGROUP_PIDS_PCT:
            reasons.append(
                f"pids {pids_current}/{pids_max} >= {MAX_CGROUP_PIDS_PCT:.0f}%"
            )
    if memory_current is not None and memory_max:
        if memory_current * 100.0 / memory_max >= MAX_CGROUP_MEMORY_PCT:
            reasons.append(
                f"memory {memory_current}/{memory_max} >= {MAX_CGROUP_MEMORY_PCT:.0f}%"
            )

    if reasons:
        log.error(
            "monitor: Camoucat не запускаю — недостаточно ресурсов [%s]: %s",
            phase,
            "; ".join(reasons),
        )
        return False
    return True


def _same_tracked_process(
    pid: int,
    expected: tuple[str, str],
    table: dict[int, dict[str, Any]],
) -> bool:
    row = table.get(pid)
    if not row or row.get("state") == "Z" or not _is_camoucat_process(row):
        return False
    expected_start, _expected_cmd = expected
    return not expected_start or str(row.get("start", "")) == expected_start


async def _terminate_camoucat_pids(
    pids: list[int],
    reason: str,
    expected: dict[int, tuple[str, str]] | None = None,
) -> None:
    """Graceful SIGTERM first, SIGKILL only for processes that remain alive."""
    if not pids:
        return
    expected = expected or {}
    table = _read_proc_table()
    term_sent: list[int] = []
    for pid in pids:
        row = table.get(pid)
        if not row or not _is_camoucat_process(row) or row.get("state") == "Z":
            continue
        identity = expected.get(pid)
        if identity and not _same_tracked_process(pid, identity, table):
            continue
        try:
            os.kill(pid, signal.SIGTERM)
            term_sent.append(pid)
        except ProcessLookupError:
            pass
        except PermissionError:
            log.warning(
                "monitor: нет прав SIGTERM для Camoucat pid=%d [%s]",
                pid,
                reason,
            )
        except OSError:
            log.exception("monitor: SIGTERM ошибка для Camoucat pid=%d", pid)

    if term_sent:
        await asyncio.sleep(PROCESS_TERM_GRACE_SEC)

    table = _read_proc_table()
    kill_sent: list[int] = []
    for pid in term_sent:
        row = table.get(pid)
        if not row or row.get("state") == "Z":
            continue
        if not _is_camoucat_process(row):
            continue
        identity = expected.get(pid)
        if identity and not _same_tracked_process(pid, identity, table):
            continue
        try:
            os.kill(pid, signal.SIGKILL)
            kill_sent.append(pid)
        except ProcessLookupError:
            pass
        except PermissionError:
            log.warning(
                "monitor: нет прав SIGKILL для Camoucat pid=%d [%s]",
                pid,
                reason,
            )
        except OSError:
            log.exception("monitor: SIGKILL ошибка для Camoucat pid=%d", pid)

    if kill_sent:
        await asyncio.sleep(PROCESS_KILL_WAIT_SEC)

    final_table = _read_proc_table()
    alive = [
        pid for pid in pids
        if pid in final_table
        and final_table[pid].get("state") != "Z"
        and _is_camoucat_process(final_table[pid])
    ]
    zombies = [
        pid for pid in pids
        if pid in final_table
        and final_table[pid].get("state") == "Z"
        and _is_camoucat_process(final_table[pid])
    ]
    log.info(
        "monitor: очистка Camoucat [%s]: найдено=%d SIGTERM=%s SIGKILL=%s "
        "осталось=%s zombies=%s",
        reason,
        len(pids),
        term_sent,
        kill_sent,
        alive,
        zombies,
    )


async def _cleanup_tracked_camoucat_processes(reason: str) -> None:
    _track_camoucat_processes(f"before-cleanup:{reason}")
    table = _read_proc_table()
    active: list[int] = []
    for pid, identity in list(_tracked_camoucat_processes.items()):
        if _same_tracked_process(pid, identity, table):
            active.append(pid)
    if active:
        log.warning(
            "monitor: после close() остались процессы Camoucat [%s]: %s; "
            "запускаю принудительную очистку",
            reason,
            sorted(active),
        )
        await _terminate_camoucat_pids(
            active,
            reason,
            expected=_tracked_camoucat_processes,
        )

    final_table = _read_proc_table()
    for pid, identity in list(_tracked_camoucat_processes.items()):
        if not _same_tracked_process(pid, identity, final_table):
            _tracked_camoucat_processes.pop(pid, None)
    _log_container_resources(f"after-cleanup:{reason}")


async def _cleanup_orphan_camoucat_processes(reason: str = "startup") -> None:
    """Удаляет Camoucat-процессы, оставшиеся сиротами от старого запуска."""
    table = _read_proc_table()
    orphans = [
        pid for pid, row in table.items()
        if row.get("ppid") == 1
        and row.get("state") != "Z"
        and _is_camoucat_process(row)
        and "/.cache/camoucat/browsers/" in str(row.get("cmdline", ""))
    ]
    zombies = [
        pid for pid, row in table.items()
        if row.get("ppid") == 1
        and row.get("state") == "Z"
        and _is_camoucat_process(row)
    ]
    if zombies:
        log.warning(
            "monitor: обнаружены уже zombie Camoucat-процессы от прежних запусков: %s; "
            "их должен забрать init процесса контейнера",
            sorted(zombies),
        )
    if orphans:
        expected = {
            pid: (str(table[pid].get("start", "")), str(table[pid].get("cmdline", ""))[:300])
            for pid in orphans
        }
        log.warning(
            "monitor: найдены осиротевшие Camoucat-процессы [%s]: %s; очищаю до старта",
            reason,
            sorted(orphans),
        )
        await _terminate_camoucat_pids(orphans, reason, expected=expected)


def _acquire_monitor_process_lock() -> int | None:
    if fcntl is None:
        log.error(
            "monitor: fcntl недоступен — нельзя гарантировать один monitor_loop "
            "на контейнере; Camoucat не запускаю",
        )
        return None
    try:
        fd = os.open(MONITOR_LOCK_FILE, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            log.critical(
                "monitor: другой процесс уже держит lock %s; второй Camoucat запрещён",
                MONITOR_LOCK_FILE,
            )
            return None
        return fd
    except OSError:
        log.exception("monitor: не удалось получить process lock %s", MONITOR_LOCK_FILE)
        return None


def _release_monitor_process_lock(fd: int | None) -> None:
    if fd is None:
        return
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        log.exception("monitor: ошибка снятия process lock")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _get_open_pages(parser: AvitoParser) -> list[Any]:
    context = getattr(parser, "context", None)
    if context is None:
        return []
    try:
        return list(context.pages)
    except Exception:
        log.exception("monitor: не удалось прочитать список открытых страниц")
        return []


async def _close_leftover_pages(parser: AvitoParser, phase: str) -> None:
    pages = _get_open_pages(parser)
    if not pages:
        log.debug(
            "monitor: pages[%s]: 0 открытых; лимит=%d",
            phase,
            MAX_OPEN_PAGES,
        )
        return

    level = log.error if len(pages) > MAX_OPEN_PAGES else log.warning
    level(
        "monitor: pages[%s]: обнаружено открытых=%d при лимите=%d; "
        "закрываю оставшиеся страницы",
        phase,
        len(pages),
        MAX_OPEN_PAGES,
    )
    closed = 0
    for page in pages:
        try:
            if not page.is_closed():
                await asyncio.wait_for(page.close(), timeout=3.0)
                closed += 1
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("monitor: не удалось закрыть оставшуюся page [%s]", phase)

    remaining = len(_get_open_pages(parser))
    log.info(
        "monitor: pages[%s]: закрыто=%d осталось=%d лимит=%d",
        phase,
        closed,
        remaining,
        MAX_OPEN_PAGES,
    )


async def _page_budget_ok(parser: AvitoParser, phase: str) -> bool:
    pages = _get_open_pages(parser)
    if len(pages) > 0:
        await _close_leftover_pages(parser, f"preflight:{phase}")
    remaining = len(_get_open_pages(parser))
    if remaining >= MAX_OPEN_PAGES:
        log.error(
            "monitor: поиск не запускаю [%s] — page budget исчерпан: %d/%d",
            phase,
            remaining,
            MAX_OPEN_PAGES,
        )
        return False
    return True


async def _create_parser(proxy: str | None) -> AvitoParser:
    global _ACTIVE_CAMOUCAT_PARSER_ID
    if _ACTIVE_CAMOUCAT_PARSER_ID is not None:
        raise RuntimeError(
            "Попытка запустить второй Camoucat до закрытия первого"
        )
    if not _resource_budget_ok("before_camoucat_start"):
        raise ResourceLimitError("Запуск Camoucat отменён: лимит ресурсов контейнера")

    parser = AvitoParser(
        proxy=proxy,
        headless=HEADLESS,
        timeouts=_build_timeouts(),
        rotate_ip_callback=_rotate_ip_on_429,
        reload_cookies_callback=_load_cookies,
        save_cookies_callback=_save_cookies,
    )
    # Резервируем единственный слот ДО первого await: параллельный вызов
    # _create_parser не сможет стартовать второй browser.
    _ACTIVE_CAMOUCAT_PARSER_ID = id(parser)
    try:
        await _cleanup_orphan_camoucat_processes("before_camoucat_start")
        await parser.start()
        _track_camoucat_processes("after_start")
        await _load_cookies(parser)
        _log_container_resources("after_camoucat_start")
        pages = len(_get_open_pages(parser))
        log.info(
            "monitor: Camoucat instance запущен: parser_id=%s active_pages=%d/%d",
            id(parser),
            pages,
            MAX_OPEN_PAGES,
        )
        return parser
    except asyncio.CancelledError:
        _track_camoucat_processes("create_cancelled")
        try:
            await asyncio.shield(parser.close())
        finally:
            await asyncio.shield(_cleanup_tracked_camoucat_processes("create_cancelled"))
            if _ACTIVE_CAMOUCAT_PARSER_ID == id(parser):
                _ACTIVE_CAMOUCAT_PARSER_ID = None
        raise
    except Exception:
        _track_camoucat_processes("create_failed")
        try:
            await parser.close()
        except Exception:
            log.exception("monitor: ошибка parser.close после неудачного старта")
        await _cleanup_tracked_camoucat_processes("create_failed")
        if _ACTIVE_CAMOUCAT_PARSER_ID == id(parser):
            _ACTIVE_CAMOUCAT_PARSER_ID = None
        raise


async def _close_parser(
    parser: AvitoParser | None,
    reason: str = "cycle_end",
) -> None:
    global _ACTIVE_CAMOUCAT_PARSER_ID
    if parser is None:
        return

    _track_camoucat_processes(f"before_close:{reason}")
    cancelled = False
    try:
        await _close_leftover_pages(parser, f"before_close:{reason}")
    except asyncio.CancelledError:
        cancelled = True
        log.warning(
            "monitor: отмена во время закрытия pages [%s]; "
            "всё равно завершаю закрытие browser",
            reason,
        )
    except Exception:
        log.exception("monitor: ошибка закрытия leftover pages [%s]", reason)

    try:
        if cancelled:
            await asyncio.shield(parser.close())
        else:
            await parser.close()
    except asyncio.CancelledError:
        cancelled = True
        try:
            await asyncio.shield(parser.close())
        except Exception:
            log.exception("monitor: повторное закрытие Camoucat после отмены не удалось")
    except Exception:
        log.exception("monitor: ошибка закрытия Camoucat [%s]", reason)
    finally:
        await asyncio.shield(_cleanup_tracked_camoucat_processes(reason))
        if _ACTIVE_CAMOUCAT_PARSER_ID == id(parser):
            _ACTIVE_CAMOUCAT_PARSER_ID = None
        log.info(
            "monitor: Camoucat закрыт [%s]; active parser cleared=%s",
            reason,
            _ACTIVE_CAMOUCAT_PARSER_ID is None,
        )

    if cancelled:
        raise asyncio.CancelledError


# ============================================================
# [PATCH 10] REFRESH SESSION AFTER IP ROTATION
# ============================================================


async def _refresh_session_after_rotation(parser: AvitoParser) -> bool:
    """Полностью закрывает старый Camoucat и только потом запускает новый."""
    global _ACTIVE_CAMOUCAT_PARSER_ID
    try:
        old_pids = _track_camoucat_processes("before_ip_rotation_close")
        log.warning(
            "monitor: IP rotation — закрываю старый Camoucat до нового запуска; "
            "tracked_processes=%d",
            old_pids,
        )
        await _close_parser(parser, reason="ip_rotation")

        if not _resource_budget_ok("after_ip_rotation_close_before_restart"):
            log.error(
                "monitor: после ротации IP новый Camoucat не запускаю — "
                "лимит ресурсов контейнера достигнут",
            )
            return False

        _ACTIVE_CAMOUCAT_PARSER_ID = id(parser)
        await _cleanup_orphan_camoucat_processes("after_ip_rotation_close")
        await parser.start()
        _track_camoucat_processes("after_ip_rotation_start")
        await _load_cookies(parser)

        try:
            await parser._clear_stale_session_cookies()
        except Exception:
            log.exception(
                "monitor: ошибка _clear_stale_session_cookies после ротации",
            )

        try:
            warmed = await parser._warmup_fresh_session()
        except Exception:
            warmed = False
            log.exception("monitor: ошибка _warmup_fresh_session после ротации")

        if not warmed:
            log.warning(
                "monitor: warmup не получил свежие session cookies — "
                "ретрай может снова дать 429/439",
            )
        else:
            log.info(
                "monitor: сессия обновлена после ротации IP; старые процессы закрыты, "
                "новый browser запущен последовательно",
            )
        _log_container_resources("after_ip_rotation_restart")
        return True

    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception("monitor: не удалось обновить сессию после ротации")
        _track_camoucat_processes("ip_rotation_failed")
        try:
            await _close_parser(parser, reason="ip_rotation_failed")
        except Exception:
            log.exception("monitor: ошибка cleanup после сбоя ротации")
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
        log.warning("monitor: поиск %s — таймаут получения HTML", search_id)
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


# [PATCH 10] Один ретрай после ротации IP.
async def _retry_after_rotation(
    parser: AvitoParser,
    url: str,
    search_id: int,
) -> tuple[str, list[ParserItem] | None] | None:
    """После 429/антибот-страницы: ротация → refresh сессии → 1 ретрай.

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
    #    чистка stale-cookies, warmup свежей сессии Avito
    #    + сохранение свежих cookies в cookies.json.
    refreshed = await _refresh_session_after_rotation(parser)
    if not refreshed:
        log.error(
            "monitor: поиск %s — не удалось обновить сессию после ротации; "
            "ретрай невозможен",
            search_id,
        )
        return None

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
            "monitor: поиск %s — ретрай после ротации: таймаут HTML",
            search_id,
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
    """Резервный прокси использует тот же parser, без второго Camoucat.

    Старый browser полностью закрывается до смены proxy и запуска нового.
    После резервной попытки primary proxy восстанавливается на том же объекте.
    """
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
        "monitor: поиск %s — резервная попытка на том же parser; "
        "сначала закрываю primary Camoucat, второй экземпляр не запускается",
        search_id,
    )
    if not _resource_budget_ok(f"before_backup_proxy_switch_search_{search_id}"):
        log.error(
            "monitor: поиск %s — backup proxy и остальные поиски цикла пропускаю "
            "из-за лимита ресурсов; primary browser будет закрыт в конце цикла",
            search_id,
        )
        return FETCH_RESOURCE_LIMIT, None

    backup_result: str = FETCH_ERROR
    backup_items: list[ParserItem] | None = None
    cancelled = False
    try:
        await _close_parser(parser, reason=f"backup_proxy_switch_search_{search_id}")
        parser.proxy = backup_proxy
        if not _resource_budget_ok(f"before_backup_proxy_start_search_{search_id}"):
            log.error(
                "monitor: поиск %s — ресурсы исчерпаны после закрытия primary; "
                "новый browser не запускаю",
                search_id,
            )
            return FETCH_RESOURCE_LIMIT, None
        global _ACTIVE_CAMOUCAT_PARSER_ID
        _ACTIVE_CAMOUCAT_PARSER_ID = id(parser)
        await _cleanup_orphan_camoucat_processes("before_backup_proxy_start")
        await parser.start()
        _track_camoucat_processes("backup_proxy_started")
        await _load_cookies(parser)
        _log_container_resources(f"backup_proxy_started_search_{search_id}")

        backup_result, backup_items = await _fetch_items(
            parser,
            url,
            search_id,
        )
        if backup_result == FETCH_OK:
            _stats["proxy_fallback_success"] += 1
            log.info(
                "monitor: поиск %s — резервная загрузка успешна через backup proxy",
                search_id,
            )
            return backup_result, backup_items

        log.warning(
            "monitor: поиск %s — резервная загрузка не удалась (result=%s)",
            search_id,
            backup_result,
        )
        return result, items

    except asyncio.CancelledError:
        cancelled = True
        raise
    except Exception:
        log.exception(
            "monitor: поиск %s — резервная загрузка на том же parser не удалась",
            search_id,
        )
        return result, items
    finally:
        # Независимо от результата полностью закрываем backup browser.
        try:
            await _close_parser(parser, reason=f"backup_proxy_finish_search_{search_id}")
        except Exception:
            log.exception("monitor: ошибка закрытия backup browser")

        # При остановке monitor_loop не запускаем новый primary browser.
        # В обычном режиме возвращаем основной proxy; одновременно всё равно
        # существует только один browser instance.
        if not cancelled:
            parser.proxy = primary_proxy
            try:
                if _resource_budget_ok(f"before_primary_proxy_restore_search_{search_id}"):
                    _ACTIVE_CAMOUCAT_PARSER_ID = id(parser)
                    await _cleanup_orphan_camoucat_processes("before_primary_proxy_restore")
                    await parser.start()
                    _track_camoucat_processes("primary_proxy_restored")
                    await _load_cookies(parser)
                    log.info(
                        "monitor: поиск %s — primary proxy восстановлен; "
                        "backup browser закрыт до запуска primary",
                        search_id,
                    )
                else:
                    log.error(
                        "monitor: поиск %s — primary browser не восстановлен "
                        "из-за лимита ресурсов; следующий цикл пропускается",
                        search_id,
                    )
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception(
                    "monitor: поиск %s — ошибка восстановления primary browser",
                    search_id,
                )
                _track_camoucat_processes("primary_restore_failed")
                await _close_parser(parser, reason="primary_restore_failed")


# ============================================================
# ENRICH
# ============================================================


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
# НОВИЗНА И ОТПРАВКА
# ============================================================


async def _process_items(
    bot: Bot,
    row: dict,
    items: list[ParserItem],
) -> bool:
    """Отправка + персистенция кандидатов (после enrich).

    Порядок: create_notification (reserve) → send_new_item.
    - create_notification вернул None → уже в notifications → skip.
    - send упал → запись в БД уже есть, повтора не будет (без дублей).
    - send успешен → запись в БД уже есть (reserve).

    Старые карточки (age > MIN_AGE_SEC) помечаются через
    add_processed_bulk (без отправки).
    """
    search_id = int(row["search_id"])
    tg_id = int(row["tg_id"])
    now = datetime.now(timezone.utc)

    all_ok = True
    sent_count = 0
    skipped_old = 0
    skipped_dup = 0

    for item in items:
        item_id = _id(item)
        if not item_id:
            continue

        published_at = _date(item)

        # --- возраст (только для карточек с датой) ---
        if published_at is not None:
            age_sec = (now - published_at).total_seconds()
            if age_sec < 0 or age_sec > MIN_AGE_SEC:
                # Слишком старая / из будущего — помечаем как обработанную,
                # не отправляем.
                try:
                    await porster.add_processed_bulk(search_id, [item_id])
                except Exception:
                    log.exception(
                        "monitor: не удалось пометить %s как обработанное",
                        item_id,
                    )
                skipped_old += 1
                continue

        # --- reserve в notifications (ON CONFLICT DO NOTHING RETURNING *) ---
        try:
            row_db = await porster.create_notification(
                search_id=search_id,
                avito_id=item_id,
                title=str(_value(item, "title", default="") or ""),
                price=str(_value(item, "price_string", "price", default="") or ""),
                url=str(_value(item, "url", default="") or ""),
            )
        except Exception:
            all_ok = False
            log.exception(
                "monitor: ошибка reserve create_notification для %s",
                item_id,
            )
            continue

        if row_db is None:
            # Уже есть в notifications → crash-recovery или гонка.
            # Ничего не отправляем.
            skipped_dup += 1
            continue

        # --- send ---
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
            # Запись в notifications уже есть (reserve).
            # Повтора не будет — приоритет «без дублей».
            log.error(
                "monitor: объявление %s не отправлено в Telegram, "
                "но запись в БД есть (повтор не будет)",
                item_id,
            )
            continue

        sent_count += 1

    if sent_count:
        log.info(
            "monitor: поиск %s — отправлено: %d",
            search_id,
            sent_count,
        )
    if skipped_old:
        log.info(
            "monitor: поиск %s — пропущено старых/из будущего: %d",
            search_id,
            skipped_old,
        )
    if skipped_dup:
        log.warning(
            "monitor: поиск %s — пропущено уже в notifications (recovery): %d",
            search_id,
            skipped_dup,
        )

    return all_ok


# ============================================================
# ПЕРВЫЙ ОБХОД: BASELINE (ТОЛЬКО ЗАПОМИНАНИЕ)
# ============================================================


async def _process_search_baseline(
    search_id: int,
    items: list[ParserItem],
) -> str:
    """Первый успешный обход поиска: сохранить снимок, ничего не отправлять.

    Функция намеренно не вызывает enrich, проверку возраста и Telegram.
    Завершение baseline фиксируется маркером в существующей таблице
    notifications через porster.mark_baseline().
    """
    all_ids = list(dict.fromkeys(_id(item) for item in items if _id(item)))

    log.info(
        "monitor: поиск %s — вызвана функция _process_search_baseline; "
        "получено карточек=%d, уникальных ID=%d",
        search_id,
        len(items),
        len(all_ids),
    )

    try:
        added = await porster.mark_baseline(search_id, all_ids)
    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception(
            "monitor: поиск %s — _process_search_baseline: ошибка mark_baseline",
            search_id,
        )
        return FETCH_ERROR

    log.info(
        "monitor: поиск %s — BASELINE завершён: объявлений=%d, "
        "добавлено записей=%d (включая маркер); отправок=0; "
        "обычный режим начнётся со следующего обхода",
        search_id,
        len(all_ids),
        added,
    )
    return FETCH_OK


# ============================================================
# ВТОРОЙ И ПОСЛЕДУЮЩИЕ ОБХОДЫ: DELTA (НОВЫЕ ОБЪЯВЛЕНИЯ)
# ============================================================


async def _process_search_delta(
    bot: Bot,
    parser: AvitoParser,
    row: dict,
    items: list[ParserItem],
) -> str:
    """Обычный обход: найти новые объявления, проверить и отправить."""
    search_id = int(row["search_id"])
    all_ids = list(dict.fromkeys(_id(item) for item in items if _id(item)))

    log.info(
        "monitor: поиск %s — вызвана функция _process_search_delta; "
        "получено карточек=%d, уникальных ID=%d",
        search_id,
        len(items),
        len(all_ids),
    )

    if not all_ids:
        log.debug("monitor: поиск %s — карточек нет", search_id)
        return FETCH_OK

    # --- DB-фильтр: оставляем только ID, которых ещё нет в notifications ---
    try:
        new_ids = await porster.filter_new_candidates(search_id, all_ids)
    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception(
            "monitor: поиск %s — ошибка filter_new_candidates",
            search_id,
        )
        return FETCH_ERROR

    if not new_ids:
        log.debug(
            "monitor: поиск %s — новых карточек нет (все в notifications)",
            search_id,
        )
        return FETCH_OK

    candidates = [item for item in items if _id(item) in new_ids]

    log.info(
        "monitor: поиск %s — кандидатов после DB-фильтра: %d (из %d)",
        search_id,
        len(candidates),
        len(items),
    )

    # --- Получение недостающих дат только для новых кандидатов ---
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

    # --- Проверка возраста, отправка и сохранение ---
    await _process_items(bot, row, candidates)
    return FETCH_OK


# ============================================================
# ТЕСТОВОЕ ОБЪЯВЛЕНИЕ АДМИНА (НЕ ЗАПИСЫВАЕТСЯ В БД)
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
            log.exception("monitor: тест — ошибка fetch поиска %s", search_id)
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
                "monitor: тест — успешно (search_id=%s, item=%s); "
                "пользовательские уведомления в первом цикле отключены",
                search_id,
                item_id,
            )
            return True

    log.warning("monitor: тест — не удалось (все попытки пусты)")
    return False


async def _process_search_initial_cycle(
    parser: AvitoParser,
    primary_proxy: str | None,
    proxies: list[str | None],
    row: dict,
) -> str:
    """Первый цикл процесса: только сохранить все текущие ID, без рассылки."""
    search_id = int(row["search_id"])
    url = str(row.get("url") or "").strip()
    if not url:
        log.warning(
            "monitor: первый цикл — у поиска %s пустая ссылка; baseline не выполнен",
            search_id,
        )
        return FETCH_ERROR

    result, items = await _fetch_with_one_backup(
        parser=parser,
        primary_proxy=primary_proxy,
        proxies=proxies,
        url=url,
        search_id=search_id,
    )
    if result != FETCH_OK or items is None:
        log.warning(
            "monitor: первый цикл — поиск %s не получил успешную выдачу (result=%s); "
            "пользовательских отправок=0",
            search_id,
            result,
        )
        return result

    log.info(
        "monitor: первый цикл — поиск %s принудительно выполняет BASELINE, "
        "независимо от старого маркера; карточек=%d",
        search_id,
        len(items),
    )
    return await _process_search_baseline(search_id, items)


# ============================================================
# ДИСПЕТЧЕР: ВЫБОР BASELINE ИЛИ DELTA
# ============================================================


async def _process_search(
    bot: Bot,
    parser: AvitoParser,
    primary_proxy: str | None,
    proxies: list[str | None],
    row: dict,
) -> str:
    """Загружает выдачу и вызывает ровно одну функцию режима поиска."""
    search_id = int(row["search_id"])
    url = str(row.get("url") or "").strip()

    if not url:
        log.warning("monitor: у поиска %s пустая ссылка", search_id)
        return FETCH_OK

    # --- Получаем выдачу ровно один раз; backup/429 остаются общими ---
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

    # --- Определяем режим только по специальному маркеру ---
    try:
        baseline_done = await porster.has_search_baseline(search_id)
    except asyncio.CancelledError:
        raise
    except Exception:
        log.exception(
            "monitor: поиск %s — ошибка проверки baseline-маркера",
            search_id,
        )
        return FETCH_ERROR

    if not baseline_done:
        log.info(
            "monitor: поиск %s — диспетчер выбрал BASELINE",
            search_id,
        )
        return await _process_search_baseline(search_id, items)

    log.info(
        "monitor: поиск %s — диспетчер выбрал DELTA",
        search_id,
    )
    return await _process_search_delta(bot, parser, row, items)


# ============================================================
# ОСНОВНОЙ ЦИКЛ МОНИТОРИНГА
# ============================================================


async def monitor_loop(bot: Bot) -> None:
    global _sticky_proxy, _restricted_count
    global _initial_cycle_done, _initial_cycle_baselined_ids
    global _test_sent, _ACTIVE_CAMOUCAT_PARSER_ID

    if _MONITOR_LOOP_LOCK.locked():
        log.critical(
            "monitor: второй monitor_loop в одном процессе запрещён; "
            "экземпляр не запускается",
        )
        return

    await _MONITOR_LOOP_LOCK.acquire()
    process_lock_fd = _acquire_monitor_process_lock()
    if process_lock_fd is None:
        _MONITOR_LOOP_LOCK.release()
        return

    try:
        log.info(
            "monitor: запущен на Camoucat | пауза между поисками=%d-%d сек | "
            "между циклами=%d-%d сек | scrape timeout=%d-%d сек | "
            "пул прокси=%d | резервных попыток=%d | возраст <= %d сек | "
            "enrich max=%d | process timeout=%d сек | max Camoucat=1 | "
            "max open pages=%d | ADMIN_IDS=%s",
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
            MAX_OPEN_PAGES,
            sorted(ADMIN_IDS) if ADMIN_IDS else "пусто",
        )
        _log_container_resources("monitor_startup")
        await _cleanup_orphan_camoucat_processes("monitor_startup")

        while True:
            cycle_restricted = False
            cycle_resource_limited = False
            parser: AvitoParser | None = None
            first_cycle = not _initial_cycle_done
            initial_cycle_ok = True

            try:
                warmup = _jitter(WARMUP_MIN, WARMUP_MAX)
                log.info(
                    "monitor: начало цикла mode=%s warmup=%.1f сек",
                    "INITIAL_BASELINE_ONLY" if first_cycle else "DELTA",
                    warmup,
                )
                await asyncio.sleep(warmup)

                searches = await _active_searches()
                if not searches:
                    log.debug("monitor: активных поисков нет")
                    if first_cycle:
                        _initial_cycle_done = True
                else:
                    random.shuffle(searches)
                    log.info(
                        "monitor: активных поисков: %d; порядок: %s; "
                        "режим=%s",
                        len(searches),
                        [row.get("search_id") for row in searches],
                        "первый цикл: только baseline" if first_cycle else "обычный delta",
                    )

                    proxies = await _get_proxy_pool()
                    if _sticky_proxy and _sticky_proxy in proxies:
                        primary_proxy = _sticky_proxy
                    else:
                        primary_proxy = proxies[0] if proxies else None
                        _sticky_proxy = None

                    if not _resource_budget_ok("before_monitor_cycle_browser"):
                        raise ResourceLimitError(
                            "Camoucat start skipped: cgroup resource threshold reached"
                        )

                    parser = await _create_parser(primary_proxy)
                    log.info(
                        "monitor: единственный Camoucat запущен; основной прокси: %s",
                        "без прокси" if primary_proxy is None else "из пула БД",
                    )

                    # Тестовая отправка только администраторам; не создаёт notification.
                    if not _test_sent and ADMIN_IDS:
                        try:
                            if await _send_test_to_admin(bot, parser, searches):
                                _test_sent = True
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            log.exception("monitor: тест админу — необработанная ошибка")
                        await _close_leftover_pages(parser, "after_admin_test")
                    elif not ADMIN_IDS and not _test_sent:
                        log.warning("monitor: тест админу невозможен — ADMIN_IDS пуст")
                        _test_sent = True

                    baseline_successes = 0
                    for index, row in enumerate(searches):
                        search_id = row.get("search_id")
                        search_id_int = int(search_id)
                        baseline_already_done = (
                            first_cycle and search_id_int in _initial_cycle_baselined_ids
                        )
                        if baseline_already_done:
                            result = FETCH_OK
                            baseline_successes += 1
                            log.info(
                                "monitor: первый цикл — поиск %s уже прошёл baseline "
                                "в этой попытке; повторно не обхожу",
                                search_id,
                            )
                        else:
                            result = None
                        try:
                            if result is not None:
                                pass
                            elif not await _page_budget_ok(parser, f"before_search_{search_id}"):
                                result = FETCH_ERROR
                            else:
                                operation = (
                                    _process_search_initial_cycle(
                                        parser=parser,
                                        primary_proxy=primary_proxy,
                                        proxies=proxies,
                                        row=row,
                                    )
                                    if first_cycle
                                    else _process_search(
                                        bot=bot,
                                        parser=parser,
                                        primary_proxy=primary_proxy,
                                        proxies=proxies,
                                        row=row,
                                    )
                                )
                                result = await asyncio.wait_for(
                                    operation,
                                    timeout=PROCESS_TIMEOUT,
                                )
                        except asyncio.CancelledError:
                            raise
                        except asyncio.TimeoutError:
                            _stats["avito_errors"] += 1
                            log.warning(
                                "monitor: общий таймаут поиска %s (>%d сек); "
                                "отправок на этом шаге не будет, если это baseline",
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
                        finally:
                            await _close_leftover_pages(
                                parser,
                                f"after_search_{search_id}",
                            )
                            _track_camoucat_processes(f"after_search_{search_id}")

                        if first_cycle:
                            if result == FETCH_OK:
                                if not baseline_already_done:
                                    _initial_cycle_baselined_ids.add(search_id_int)
                                    baseline_successes += 1
                            else:
                                initial_cycle_ok = False
                                log.warning(
                                    "monitor: первый цикл — поиск %s не завершил baseline "
                                    "(result=%s); первый цикл останется тихим и повторится",
                                    search_id,
                                    result,
                                )

                        # Снимаем pids/memory после каждого поиска. При достижении
                        # порога закрываем browser и не запускаем следующий поиск.
                        if not _resource_budget_ok(f"after_search_{search_id}"):
                            cycle_resource_limited = True
                            initial_cycle_ok = False
                            log.error(
                                "monitor: поиск %s — остановка цикла по ресурсному порогу; "
                                "оставшиеся поиски будут перенесены",
                                search_id,
                            )
                            break

                        if result == FETCH_RESOURCE_LIMIT:
                            cycle_resource_limited = True
                            initial_cycle_ok = False
                            log.error(
                                "monitor: поиск %s — прекращаю текущий цикл "
                                "из-за лимита процессов/памяти; следующие поиски не запускаю",
                                search_id,
                            )
                            break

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

                    if first_cycle:
                        if initial_cycle_ok and baseline_successes == len(searches):
                            _initial_cycle_done = True
                            _initial_cycle_baselined_ids.clear()
                            log.info(
                                "monitor: ПЕРВЫЙ ЦИКЛ ЗАВЕРШЁН: baseline успешно для %d/%d "
                                "поисков; обычная отправка пользователям начнётся "
                                "со следующего цикла; тест админу=%s",
                                baseline_successes,
                                len(searches),
                                "отправлен" if _test_sent else "не отправлен",
                            )
                        else:
                            log.warning(
                                "monitor: ПЕРВЫЙ ЦИКЛ НЕ ЗАВЕРШЁН: baseline %d/%d; "
                                "обычная отправка остаётся отключённой до успешного обхода "
                                "всех поисков",
                                baseline_successes,
                                len(searches),
                            )

            except asyncio.CancelledError:
                log.info("monitor: получена команда остановки")
                raise
            except ResourceLimitError:
                cycle_resource_limited = True
                log.exception(
                    "monitor: цикл пропущен — достигнут лимит ресурсов контейнера"
                )
            except Exception:
                _stats["avito_errors"] += 1
                log.exception("monitor: ошибка цикла")
            finally:
                await _close_parser(parser, reason="cycle_end")

            _log_container_resources("after_monitor_cycle")
            if cycle_resource_limited:
                sleep_between = RESOURCE_LIMIT_PAUSE_SEC
                log.error(
                    "monitor: пауза %.0f сек после достижения лимита ресурсов контейнера",
                    sleep_between,
                )
            elif cycle_restricted:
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

    except asyncio.CancelledError:
        raise
    finally:
        if _ACTIVE_CAMOUCAT_PARSER_ID is not None:
            log.critical(
                "monitor: monitor_loop завершает работу, но active parser id=%s; "
                "провожу последнюю очистку tracked Camoucat",
                _ACTIVE_CAMOUCAT_PARSER_ID,
            )
            await asyncio.shield(
                _cleanup_tracked_camoucat_processes("monitor_loop_final")
            )
            _ACTIVE_CAMOUCAT_PARSER_ID = None
        _release_monitor_process_lock(process_lock_fd)
        _MONITOR_LOOP_LOCK.release()


# ============================================================
# ОТЧЁТ
# ============================================================


def print_report() -> None:
    log.info("=" * 50)
    log.info("MONITOR REPORT")
    for key, value in _stats.items():
        log.info("%s: %s", key, value)
    log.info("=" * 50)
