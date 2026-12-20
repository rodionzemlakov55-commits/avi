from __future__ import annotations

import inspect
import json
import logging
import os
import tempfile

from datetime import datetime, timezone
from pathlib import Path
from typing import Any


log = logging.getLogger(__name__)

COOKIES_FILE = Path(__file__).resolve().parent / "cookies.json"


# ============================================================
# НОРМАЛИЗАЦИЯ
# ============================================================


def _as_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _normalize_domain(value: Any) -> str:
    domain = str(value or ".avito.ru").strip().lower()

    # Разрешаем только Avito и его поддомены.
    host = domain.lstrip(".")

    if host != "avito.ru" and not host.endswith(".avito.ru"):
        return ""

    return domain


def _normalize_same_site(value: Any) -> str | None:
    if value is None:
        return None

    value = str(value).strip().lower()

    mapping = {
        "strict": "Strict",
        "lax": "Lax",
        "none": "None",
        "no_restriction": "None",
    }

    return mapping.get(value)


def _normalize_expiration(cookie: dict) -> float | None:
    """Поддерживает expirationDate и expires."""

    expires = cookie.get("expirationDate")

    if expires is None:
        expires = cookie.get("expires")

    if expires is None:
        return None

    try:
        timestamp = float(expires)
    except (TypeError, ValueError):
        return None

    # Иногда timestamp передаётся в миллисекундах.
    if timestamp > 10_000_000_000:
        timestamp /= 1000

    # Нулевой или отрицательный expires означает session cookie.
    if timestamp <= 0:
        return None

    return timestamp


def _normalize_cookie(cookie: dict) -> dict | None:
    """Приводит Cookie Editor / Playwright cookie к единому формату."""

    if not isinstance(cookie, dict):
        return None

    name = cookie.get("name")
    value = cookie.get("value")

    if not name or value is None:
        return None

    domain = _normalize_domain(cookie.get("domain"))

    if not domain:
        return None

    result = {
        "name": str(name),
        "value": str(value),
        "domain": domain,
        "path": str(cookie.get("path") or "/"),
        "secure": _as_bool(cookie.get("secure", False)),
        "httpOnly": _as_bool(cookie.get("httpOnly", False)),
    }

    same_site = _normalize_same_site(cookie.get("sameSite"))

    if same_site:
        result["sameSite"] = same_site

    expiration = _normalize_expiration(cookie)

    if expiration is not None:
        result["expirationDate"] = expiration

    return result


def _is_expired(cookie: dict) -> bool:
    expiration = cookie.get("expirationDate")

    if expiration is None:
        # Session cookie.
        return False

    return float(expiration) <= datetime.now(timezone.utc).timestamp()


def _deduplicate_cookies(cookies: list[dict]) -> list[dict]:
    """Убирает дубликаты по имени, домену и пути."""

    unique: dict[tuple[str, str, str], dict] = {}

    for cookie in cookies:
        key = (
            cookie["name"],
            cookie["domain"].lower(),
            cookie["path"],
        )
        unique[key] = cookie

    return list(unique.values())


# ============================================================
# ЗАГРУЗКА ИЗ JSON
# ============================================================


def load_cookies(path: Path | None = None) -> list[dict]:
    """Читает cookies.json и исключает уже истёкшие cookies."""

    cookies_path = Path(path) if path else COOKIES_FILE

    if not cookies_path.exists():
        log.info("cookies: файл пока отсутствует")
        return []

    try:
        data = json.loads(
            cookies_path.read_text(encoding="utf-8")
        )

        # Поддержка обычного списка и формата {"cookies": [...]}.
        if isinstance(data, dict):
            data = data.get("cookies")

        if not isinstance(data, list):
            raise ValueError("Ожидался список cookies")

        normalized = []

        for cookie in data:
            item = _normalize_cookie(cookie)

            if item and not _is_expired(item):
                normalized.append(item)

        normalized = _deduplicate_cookies(normalized)

        log.info(
            "cookies: загружено действующих cookies: %d",
            len(normalized),
        )

        return normalized

    except Exception:
        log.exception(
            "cookies: ошибка чтения %s",
            cookies_path,
        )
        return []


# ============================================================
# ПОЛУЧЕНИЕ COOKIES ИЗ CURL_CFFI
# ============================================================


def cookies_from_session(session: Any) -> list[dict]:
    """Получает cookies из curl_cffi.Session."""

    result = []

    try:
        session_cookies = getattr(session, "cookies", None)

        if session_cookies is None:
            return []

        jar = getattr(
            session_cookies,
            "jar",
            session_cookies,
        )

        for cookie in jar:
            rest = getattr(cookie, "_rest", {}) or {}

            normalized = _normalize_cookie({
                "name": getattr(cookie, "name", None),
                "value": getattr(cookie, "value", None),
                "domain": getattr(cookie, "domain", None),
                "path": getattr(cookie, "path", "/"),
                "secure": getattr(cookie, "secure", False),
                "httpOnly": (
                    rest.get("HttpOnly")
                    or rest.get("httponly")
                    or False
                ),
                "sameSite": (
                    rest.get("SameSite")
                    or rest.get("samesite")
                ),
                "expires": getattr(cookie, "expires", None),
            })

            if normalized and not _is_expired(normalized):
                result.append(normalized)

    except Exception:
        log.exception("cookies: ошибка получения cookies из session")

    return _deduplicate_cookies(result)


# ============================================================
# СОХРАНЕНИЕ В JSON
# ============================================================


def save_cookies(
    cookies: list[dict],
    path: Path | None = None,
) -> int:
    """Атомарно сохраняет cookies в JSON."""

    cookies_path = Path(path) if path else COOKIES_FILE

    if not isinstance(cookies, list):
        raise TypeError("cookies: ожидался список")

    normalized = []

    for cookie in cookies:
        item = _normalize_cookie(cookie)

        if item and not _is_expired(item):
            normalized.append(item)

    normalized = _deduplicate_cookies(normalized)

    # Важная защита: не затираем существующий файл пустым списком.
    if not normalized:
        raise ValueError(
            "cookies: нет действующих cookies — файл не перезаписываем"
        )

    cookies_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=cookies_path.parent,
            prefix=f".{cookies_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)

            json.dump(
                normalized,
                temporary,
                indent=2,
                ensure_ascii=False,
            )

            temporary.flush()
            os.fsync(temporary.fileno())

        # Ограничиваем доступ к файлу сессии.
        try:
            os.chmod(temporary_path, 0o600)
        except OSError:
            pass

        # Атомарная замена старого файла.
        os.replace(
            temporary_path,
            cookies_path,
        )

        log.info(
            "cookies: сохранено действующих cookies: %d",
            len(normalized),
        )

        return len(normalized)

    except Exception:
        if temporary_path and temporary_path.exists():
            try:
                temporary_path.unlink()
            except OSError:
                pass

        raise


# ============================================================
# ПРИМЕНЕНИЕ COOKIES К CAMOUCAT
# ============================================================


async def apply_cookies_to_parser(
    parser: Any,
    cookies: list[dict],
) -> int:
    """Передаёт cookies в Camoucat через AvitoParser.load_cookies()."""

    if not cookies:
        return 0

    loader = getattr(
        parser,
        "load_cookies",
        None,
    )

    if not callable(loader):
        raise RuntimeError(
            "AvitoParser не имеет метода load_cookies()"
        )

    result = loader(cookies)

    if inspect.isawaitable(result):
        result = await result

    count = (
        result
        if isinstance(result, int) and not isinstance(result, bool)
        else len(cookies)
    )

    log.info(
        "cookies: передано в Camoucat: %d",
        count,
    )

    return count


async def load_cookies_into_parser(
    parser: Any,
) -> int:
    """Загружает cookies.json непосредственно в Camoucat."""

    cookies = load_cookies()

    if not cookies:
        log.info(
            "cookies: нет действующих cookies для загрузки"
        )
        return 0

    return await apply_cookies_to_parser(
        parser,
        cookies,
    )


# ============================================================
# ПОЛУЧЕНИЕ COOKIES ИЗ CAMOUCAT
# ============================================================


async def cookies_from_parser(parser: Any) -> list[dict]:
    """Получает актуальные cookies из браузерного контекста."""

    context = getattr(
        parser,
        "context",
        None,
    )

    if context is None:
        log.warning(
            "cookies: у AvitoParser отсутствует browser context"
        )
        return []

    getter = getattr(
        context,
        "cookies",
        None,
    )

    if not callable(getter):
        log.warning(
            "cookies: context не предоставляет метод cookies()"
        )
        return []

    try:
        result = getter()

        if inspect.isawaitable(result):
            result = await result

        if not isinstance(result, list):
            log.warning(
                "cookies: Camoucat вернул неожиданный формат cookies"
            )
            return []

        normalized = []

        for cookie in result:
            item = _normalize_cookie(cookie)

            if item and not _is_expired(item):
                normalized.append(item)

        return _deduplicate_cookies(normalized)

    except Exception:
        log.exception(
            "cookies: ошибка получения cookies из Camoucat"
        )
        return []


async def save_cookies_from_parser(
    parser: Any,
    path: Path | None = None,
) -> int:
    """Получает cookies из Camoucat и сохраняет их в cookies.json."""

    cookies = await cookies_from_parser(parser)

    if not cookies:
        log.warning(
            "cookies: Camoucat не вернул действующих cookies; "
            "старый файл оставлен без изменений"
        )
        return 0

    try:
        return save_cookies(
            cookies,
            path=path,
        )

    except Exception:
        log.exception(
            "cookies: не удалось сохранить cookies из Camoucat"
        )
        return 0
